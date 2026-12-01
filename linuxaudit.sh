#!/usr/bin/env bash
#
# linuxaudit - a read-only security baseline check for a Linux host.
#
# It inspects SSH settings, accounts, file permissions, sudo rules and a few
# system settings, and reports PASS / FAIL / SKIP for each with a fix hint.
# It never changes anything on the system.
#
# Usage: linuxaudit.sh [--root DIR] [--format text|json] [--no-color]
#
set -u
set -o pipefail

VERSION="0.1.0"
ROOT=""            # empty means the live system; --root points the audit at a copy of a filesystem
FORMAT="text"
COLOR="auto"

usage() {
  cat <<USAGE
linuxaudit $VERSION - read-only Linux security baseline check

Usage: $(basename "$0") [options]

  --root DIR        audit the files under DIR instead of the live system (for testing or offline images)
  --format FORMAT   text (default) or json
  --no-color        never use colors in text output
  --version         print the version
  -h, --help        show this help

Exit status: 0 no checks failed, 1 at least one check failed, 2 usage error.
Some checks need root (for example /etc/shadow); without it they are reported as SKIP.
USAGE
}

die_usage() { echo "linuxaudit: $1" >&2; echo "Try --help." >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --root)      [ $# -ge 2 ] || die_usage "--root needs a directory"; ROOT="$2"; shift 2 ;;
    --format)    [ $# -ge 2 ] || die_usage "--format needs text or json"; FORMAT="$2"; shift 2 ;;
    --no-color)  COLOR="never"; shift ;;
    --version)   echo "linuxaudit $VERSION"; exit 0 ;;
    -h|--help)   usage; exit 0 ;;
    *)           die_usage "unknown option: $1" ;;
  esac
done

case "$FORMAT" in text|json) ;; *) die_usage "--format must be text or json" ;; esac
ROOT="${ROOT%/}"                       # "/" becomes "" (the live system)
if [ -n "$ROOT" ] && [ ! -d "$ROOT" ]; then die_usage "--root is not a directory: $ROOT"; fi
LIVE=0; [ -z "$ROOT" ] && LIVE=1

# ---------------------------------------------------------------- result store
IDS=(); SEVS=(); STATS=(); TITLES=(); DETAILS=(); FIXES=()

# record ID SEVERITY STATUS TITLE DETAIL FIX
record() {
  IDS+=("$1"); SEVS+=("$2"); STATS+=("$3"); TITLES+=("$4"); DETAILS+=("$5"); FIXES+=("$6")
}
pass() { record "$1" "$2" PASS "$3" "$4" ""; }
fail() { record "$1" "$2" FAIL "$3" "$4" "$5"; }
skip() { record "$1" "$2" SKIP "$3" "$4" ""; }

# ------------------------------------------------------------------- helpers
# has_bits MODE MASK: true if any permission bit in MASK (octal) is set in MODE (octal)
has_bits() { (( 8#$1 & 8#$2 )); }
mode_of()  { stat -c '%a' "$1" 2>/dev/null; }
owner_of() { stat -c '%u:%g' "$1" 2>/dev/null; }

# SSH settings: the first value found wins (as in sshd), drop-in files come before the main
# file (as with the usual "Include" at the top), and anything after a "Match" line is ignored.
sshd_files() {
  local d="$ROOT/etc/ssh/sshd_config.d" f
  if [ -d "$d" ]; then for f in "$d"/*.conf; do [ -f "$f" ] && echo "$f"; done | sort; fi
  [ -f "$ROOT/etc/ssh/sshd_config" ] && echo "$ROOT/etc/ssh/sshd_config"
  return 0
}

sshd_get() {
  local key="$1" f val
  while IFS= read -r f; do
    val=$(awk -v k="$key" '
      /^[[:space:]]*#/ || NF == 0 { next }
      tolower($1) == "match"      { exit }
      tolower($1) == k            { print tolower($2); exit }' "$f")
    if [ -n "$val" ]; then printf '%s' "$val"; return 0; fi
  done < <(sshd_files)
  return 1
}

# ------------------------------------------------------------------- checks
check_ssh() {
  if [ -z "$(sshd_files)" ]; then
    local why="no sshd_config found (SSH server not installed?)"
    skip SSH-01 high   "Root cannot log in over SSH with a password" "$why"
    skip SSH-02 high   "SSH password logins are disabled (keys only)" "$why"
    skip SSH-03 high   "SSH does not allow empty passwords" "$why"
    skip SSH-04 low    "SSH X11 forwarding is off" "$why"
    skip SSH-05 medium "SSH limits login attempts per connection to 4 or fewer" "$why"
    return
  fi
  local v

  v=$(sshd_get permitrootlogin) || v="prohibit-password"
  case "$v" in
    no|prohibit-password|without-password|forced-commands-only)
      pass SSH-01 high "Root cannot log in over SSH with a password" "PermitRootLogin is $v" ;;
    *) fail SSH-01 high "Root cannot log in over SSH with a password" "PermitRootLogin is $v" \
         "Set 'PermitRootLogin no' in sshd_config and use sudo from a named account." ;;
  esac

  v=$(sshd_get passwordauthentication) || v="yes (default)"
  if [ "$v" = "no" ]; then
    pass SSH-02 high "SSH password logins are disabled (keys only)" "PasswordAuthentication is no"
  else
    fail SSH-02 high "SSH password logins are disabled (keys only)" "PasswordAuthentication is $v" \
      "Set 'PasswordAuthentication no' after confirming key login works for your admins."
  fi

  v=$(sshd_get permitemptypasswords) || v="no (default)"
  case "$v" in
    yes) fail SSH-03 high "SSH does not allow empty passwords" "PermitEmptyPasswords is yes" \
           "Set 'PermitEmptyPasswords no'." ;;
    *)   pass SSH-03 high "SSH does not allow empty passwords" "PermitEmptyPasswords is $v" ;;
  esac

  v=$(sshd_get x11forwarding) || v="no (default)"
  case "$v" in
    yes) fail SSH-04 low "SSH X11 forwarding is off" "X11Forwarding is yes" \
           "Set 'X11Forwarding no' unless you need graphical forwarding." ;;
    *)   pass SSH-04 low "SSH X11 forwarding is off" "X11Forwarding is $v" ;;
  esac

  v=$(sshd_get maxauthtries) || v="6 (default)"
  local n="${v%% *}"
  if [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -le 4 ]; then
    pass SSH-05 medium "SSH limits login attempts per connection to 4 or fewer" "MaxAuthTries is $v"
  else
    fail SSH-05 medium "SSH limits login attempts per connection to 4 or fewer" "MaxAuthTries is $v" \
      "Set 'MaxAuthTries 4' (or lower)."
  fi
}

check_accounts() {
  local f="$ROOT/etc/passwd" out
  if [ -r "$f" ]; then
    out=$(awk -F: '$3 == 0 && $1 != "root" { printf "%s ", $1 }' "$f")
    if [ -z "$out" ]; then pass ACC-01 high "Only root has UID 0" "no other UID 0 accounts"
    else fail ACC-01 high "Only root has UID 0" "extra UID 0 account(s): ${out% }" \
           "Remove or renumber these accounts. Any UID 0 account is a full administrator."; fi
  else
    skip ACC-01 high "Only root has UID 0" "$f is not readable"
  fi

  f="$ROOT/etc/shadow"
  if [ -r "$f" ]; then
    out=$(awk -F: '$2 == "" { printf "%s ", $1 }' "$f")
    if [ -z "$out" ]; then pass ACC-02 high "No account has an empty password" "no empty password fields"
    else fail ACC-02 high "No account has an empty password" "empty password: ${out% }" \
           "Lock the account (passwd -l NAME) or set a password."; fi
  else
    skip ACC-02 high "No account has an empty password" "$f is not readable (run as root)"
  fi

  f="$ROOT/etc/login.defs"
  if [ -r "$f" ]; then
    out=$(awk '$1 == "PASS_MAX_DAYS" { print $2; exit }' "$f")
    if [[ "$out" =~ ^[0-9]+$ ]] && [ "$out" -le 365 ]; then
      pass ACC-03 medium "Passwords expire within 365 days" "PASS_MAX_DAYS is $out"
    else
      fail ACC-03 medium "Passwords expire within 365 days" "PASS_MAX_DAYS is ${out:-not set}" \
        "Set 'PASS_MAX_DAYS 365' (or lower) in /etc/login.defs."
    fi
  else
    skip ACC-03 medium "Passwords expire within 365 days" "$f not found"
  fi
}

check_files() {
  local f mode
  f="$ROOT/etc/passwd"
  if [ -e "$f" ]; then
    mode=$(mode_of "$f")
    if has_bits "$mode" 022; then
      fail FILE-01 high "/etc/passwd is not writable by group or others" "mode is $mode" "chmod 644 /etc/passwd"
    elif [ "$LIVE" = 1 ] && [ "$(owner_of "$f")" != "0:0" ]; then
      fail FILE-01 high "/etc/passwd is not writable by group or others" "mode $mode but owner is $(owner_of "$f")" "chown root:root /etc/passwd"
    else
      pass FILE-01 high "/etc/passwd is not writable by group or others" "mode is $mode"
    fi
  else
    skip FILE-01 high "/etc/passwd is not writable by group or others" "file not found"
  fi

  f="$ROOT/etc/shadow"
  if [ -e "$f" ]; then
    mode=$(mode_of "$f")
    if has_bits "$mode" 027; then
      fail FILE-02 high "/etc/shadow is not readable by others or writable by group" "mode is $mode" "chmod 640 /etc/shadow (or 600)"
    elif [ "$LIVE" = 1 ] && [ "$(owner_of "$f" | cut -d: -f1)" != "0" ]; then
      fail FILE-02 high "/etc/shadow is not readable by others or writable by group" "mode $mode but owner is $(owner_of "$f")" "chown root:shadow /etc/shadow"
    else
      pass FILE-02 high "/etc/shadow is not readable by others or writable by group" "mode is $mode"
    fi
  else
    skip FILE-02 high "/etc/shadow is not readable by others or writable by group" "file not found"
  fi

  if [ -d "$ROOT/etc" ]; then
    local ww
    ww=$(find "$ROOT/etc" -xdev -type f -perm -0002 2>/dev/null | head -n 5 | tr '\n' ' ')
    if [ -z "$ww" ]; then pass FILE-03 medium "No world-writable files in /etc" "none found"
    else fail FILE-03 medium "No world-writable files in /etc" "found: ${ww% }" \
           "Remove the world-write bit (chmod o-w FILE) and find out why it was set."; fi
  else
    skip FILE-03 medium "No world-writable files in /etc" "$ROOT/etc not found"
  fi
}

check_sudo() {
  local files=() f out
  [ -r "$ROOT/etc/sudoers" ] && files+=("$ROOT/etc/sudoers")
  if [ -d "$ROOT/etc/sudoers.d" ]; then for f in "$ROOT"/etc/sudoers.d/*; do [ -f "$f" ] && files+=("$f"); done; fi
  if [ ${#files[@]} -eq 0 ]; then
    skip SUDO-01 medium "No passwordless sudo rules" "no readable sudoers files (run as root)"
    return
  fi
  out=$(grep -hE '^[^#]*NOPASSWD' "${files[@]}" 2>/dev/null | sed 's/^[[:space:]]*//' | head -n 3 | tr '\n' ';')
  if [ -z "$out" ]; then pass SUDO-01 medium "No passwordless sudo rules" "no NOPASSWD entries"
  else fail SUDO-01 medium "No passwordless sudo rules" "found: ${out%;}" \
         "Remove NOPASSWD unless a service account truly needs it, and limit it to specific commands."; fi
}

check_system() {
  local f="$ROOT/proc/sys/kernel/randomize_va_space" v
  if [ -r "$f" ]; then
    v=$(tr -d '[:space:]' < "$f")
    if [ "$v" = "2" ]; then pass SYS-01 medium "Address space randomization (ASLR) is fully enabled" "randomize_va_space is 2"
    else fail SYS-01 medium "Address space randomization (ASLR) is fully enabled" "randomize_va_space is $v" \
           "Run 'sysctl -w kernel.randomize_va_space=2' and persist it in /etc/sysctl.d/."; fi
  else
    skip SYS-01 medium "Address space randomization (ASLR) is fully enabled" "$f not readable"
  fi

  f="$ROOT/etc/apt/apt.conf.d/20auto-upgrades"
  if [ ! -d "$ROOT/etc/apt" ]; then
    skip PKG-01 medium "Automatic security updates are enabled" "not an apt-based system"
  elif [ -r "$f" ] && grep -qE 'Unattended-Upgrade[[:space:]]+"1"' "$f"; then
    pass PKG-01 medium "Automatic security updates are enabled" "unattended-upgrades is on"
  else
    fail PKG-01 medium "Automatic security updates are enabled" "20auto-upgrades missing or not enabled" \
      "Install unattended-upgrades and run 'dpkg-reconfigure -plow unattended-upgrades'."
  fi
}

# ------------------------------------------------------------------- output
jesc() {
  local s=$1
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\t'/\\t}; s=${s//$'\r'/}
  s=${s//[[:cntrl:]]/}
  printf '%s' "$s"
}

report_text() {
  local use_color=0 i c_pass="" c_fail="" c_skip="" c_off=""
  if [ "$COLOR" = auto ] && [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then use_color=1; fi
  if [ "$use_color" = 1 ]; then c_pass=$'\033[32m'; c_fail=$'\033[1;31m'; c_skip=$'\033[33m'; c_off=$'\033[0m'; fi

  echo "linuxaudit $VERSION"
  if [ "$LIVE" = 1 ]; then echo "target: this system ($(uname -n))"; else echo "target: $ROOT"; fi
  [ "$(id -u)" != 0 ] && [ "$LIVE" = 1 ] && echo "note: not running as root, so some checks may be skipped"
  echo

  local pass_n=0 fail_n=0 skip_n=0 tag
  for i in "${!IDS[@]}"; do
    case "${STATS[$i]}" in
      PASS) pass_n=$((pass_n+1)); tag="${c_pass}PASS${c_off}" ;;
      FAIL) fail_n=$((fail_n+1)); tag="${c_fail}FAIL${c_off}" ;;
      *)    skip_n=$((skip_n+1)); tag="${c_skip}SKIP${c_off}" ;;
    esac
    printf '%s  %-8s %-9s %s\n' "$tag" "${IDS[$i]}" "[${SEVS[$i]}]" "${TITLES[$i]}"
    printf '      %s\n' "${DETAILS[$i]}"
    [ -n "${FIXES[$i]}" ] && printf '      fix: %s\n' "${FIXES[$i]}"
  done

  echo
  local scored=$((pass_n + fail_n)) score="n/a"
  [ "$scored" -gt 0 ] && score="$((pass_n * 100 / scored))%"
  echo "$pass_n passed, $fail_n failed, $skip_n skipped. Score: $score of the checks that could run."
}

report_json() {
  local i n=${#IDS[@]} sep=","
  printf '{\n  "tool": "linuxaudit",\n  "version": "%s",\n  "target": "%s",\n  "results": [\n' "$VERSION" "$(jesc "${ROOT:-/}")"
  for i in "${!IDS[@]}"; do
    [ "$i" -eq $((n - 1)) ] && sep=""
    printf '    {"id":"%s","severity":"%s","status":"%s","title":"%s","detail":"%s","fix":"%s"}%s\n' \
      "$(jesc "${IDS[$i]}")" "$(jesc "${SEVS[$i]}")" "$(jesc "${STATS[$i]}")" "$(jesc "${TITLES[$i]}")" \
      "$(jesc "${DETAILS[$i]}")" "$(jesc "${FIXES[$i]}")" "$sep"
  done
  printf '  ]\n}\n'
}

# --------------------------------------------------------------------- main
check_ssh
check_accounts
check_files
check_sudo
check_system

if [ "$FORMAT" = json ]; then report_json; else report_text; fi

for s in "${STATS[@]}"; do [ "$s" = FAIL ] && exit 1; done
exit 0
