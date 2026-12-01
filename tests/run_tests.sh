#!/usr/bin/env bash
# Test harness for linuxaudit. Builds a throwaway "root filesystem" in a temp directory
# (secure by default), applies one deliberate mistake at a time, and checks that exactly
# the right check notices. Run:  bash tests/run_tests.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT="$HERE/../linuxaudit.sh"
PASSED=0; FAILED=0; TMPS=()

cleanup() { local d; for d in "${TMPS[@]:-}"; do [ -n "$d" ] && rm -rf "$d"; done; }
trap cleanup EXIT

ok()  { PASSED=$((PASSED+1)); }
bad() { FAILED=$((FAILED+1)); echo "FAIL: $1"; }

# A filesystem that should pass every check.
mkroot() {
  local r; r=$(mktemp -d); TMPS+=("$r")
  mkdir -p "$r/etc/ssh" "$r/etc/apt/apt.conf.d" "$r/etc/sudoers.d" "$r/proc/sys/kernel"
  printf 'PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nX11Forwarding no\nMaxAuthTries 3\n' > "$r/etc/ssh/sshd_config"
  printf 'root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n' > "$r/etc/passwd"
  printf 'root:!:19000:0:99999:7:::\nalice:$6$abc:19000:0:90:7:::\n' > "$r/etc/shadow"
  printf '# login.defs\nPASS_MAX_DAYS 90\n' > "$r/etc/login.defs"
  printf 'root ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n' > "$r/etc/sudoers"
  echo 2 > "$r/proc/sys/kernel/randomize_va_space"
  printf 'APT::Periodic::Unattended-Upgrade "1";\n' > "$r/etc/apt/apt.conf.d/20auto-upgrades"
  chmod 644 "$r/etc/passwd"; chmod 640 "$r/etc/shadow"; chmod 440 "$r/etc/sudoers"
  echo "$r"
}

# status_of ROOT ID -> PASS, FAIL or SKIP, read from the JSON output
status_of() {
  "$AUDIT" --root "$1" --format json | grep "\"id\":\"$2\"" | sed 's/.*"status":"\([A-Z]*\)".*/\1/'
}

# t DESCRIPTION ID EXPECTED_STATUS 'shell commands that modify $R'
t() {
  local desc=$1 id=$2 want=$3 mutation=$4 R got
  R=$(mkroot)
  (cd "$R" && chmod -R u+w . && eval "$mutation")
  got=$(status_of "$R" "$id")
  if [ "$got" = "$want" ]; then ok; else bad "$desc: $id expected $want, got '$got'"; fi
}

# ---- the baseline passes everything
R=$(mkroot)
out=$("$AUDIT" --root "$R" --format json)
if echo "$out" | grep -q '"status":"FAIL"'; then bad "secure baseline should have no failures"; echo "$out" | grep FAIL; else ok; fi
"$AUDIT" --root "$R" >/dev/null; [ $? -eq 0 ] && ok || bad "exit status 0 when nothing fails"

# ---- SSH
t "root login allowed"            SSH-01 FAIL 'sed -i "s/^PermitRootLogin.*/PermitRootLogin yes/" etc/ssh/sshd_config'
t "root login by key only"        SSH-01 PASS 'sed -i "s/^PermitRootLogin.*/PermitRootLogin prohibit-password/" etc/ssh/sshd_config'
t "root login unset uses safe default" SSH-01 PASS 'sed -i "/^PermitRootLogin/d" etc/ssh/sshd_config'
t "password auth on"              SSH-02 FAIL 'sed -i "s/^PasswordAuthentication.*/PasswordAuthentication yes/" etc/ssh/sshd_config'
t "password auth unset (default is yes)" SSH-02 FAIL 'sed -i "/^PasswordAuthentication/d" etc/ssh/sshd_config'
t "empty passwords allowed"       SSH-03 FAIL 'sed -i "s/^PermitEmptyPasswords.*/PermitEmptyPasswords yes/" etc/ssh/sshd_config'
t "x11 forwarding on"             SSH-04 FAIL 'sed -i "s/^X11Forwarding.*/X11Forwarding yes/" etc/ssh/sshd_config'
t "max auth tries 6"              SSH-05 FAIL 'sed -i "s/^MaxAuthTries.*/MaxAuthTries 6/" etc/ssh/sshd_config'
t "max auth tries 4 is fine"      SSH-05 PASS 'sed -i "s/^MaxAuthTries.*/MaxAuthTries 4/" etc/ssh/sshd_config'
t "max auth tries unset (default 6)" SSH-05 FAIL 'sed -i "/^MaxAuthTries/d" etc/ssh/sshd_config'
t "commented-out setting ignored" SSH-02 FAIL 'printf "#PasswordAuthentication no\n" > etc/ssh/sshd_config'
t "keys are case-insensitive"     SSH-01 PASS 'printf "permitrootlogin NO\n" > etc/ssh/sshd_config'
t "first value wins"              SSH-02 PASS 'printf "PasswordAuthentication no\nPasswordAuthentication yes\n" > etc/ssh/sshd_config'
t "Match block does not override global" SSH-02 PASS 'printf "PasswordAuthentication no\nMatch User bob\n  PasswordAuthentication yes\n" > etc/ssh/sshd_config'
t "setting only inside Match is not global" SSH-02 FAIL 'printf "Match User bob\n  PasswordAuthentication no\n" > etc/ssh/sshd_config'
t "drop-in file takes precedence" SSH-02 PASS 'mkdir etc/ssh/sshd_config.d; echo "PasswordAuthentication no" > etc/ssh/sshd_config.d/10-harden.conf; sed -i "s/^PasswordAuthentication.*/PasswordAuthentication yes/" etc/ssh/sshd_config'
t "no sshd_config is a skip"      SSH-02 SKIP 'rm etc/ssh/sshd_config'

# ---- accounts
t "second UID 0 account"          ACC-01 FAIL 'echo "toor:x:0:0::/root:/bin/sh" >> etc/passwd'
t "UID 0 name with a quote"       ACC-01 FAIL 'echo "ev\"il:x:0:0::/root:/bin/sh" >> etc/passwd'
t "empty password"                ACC-02 FAIL 'echo "bob::19000:0:90:7:::" >> etc/shadow'
t "locked accounts are fine"      ACC-02 PASS 'echo "bob:!:19000:0:90:7:::" >> etc/shadow'
t "password never expires"        ACC-03 FAIL 'sed -i "s/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 99999/" etc/login.defs'
t "PASS_MAX_DAYS 365 is fine"     ACC-03 PASS 'sed -i "s/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/" etc/login.defs'
t "PASS_MAX_DAYS 366 fails"       ACC-03 FAIL 'sed -i "s/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 366/" etc/login.defs'
t "PASS_MAX_DAYS missing"         ACC-03 FAIL 'printf "# nothing here\n" > etc/login.defs'
t "commented PASS_MAX_DAYS ignored" ACC-03 FAIL 'printf "#PASS_MAX_DAYS 30\n" > etc/login.defs'

# ---- file permissions
t "passwd group-writable"         FILE-01 FAIL 'chmod 664 etc/passwd'
t "passwd world-writable"         FILE-01 FAIL 'chmod 666 etc/passwd'
t "passwd 600 is fine"            FILE-01 PASS 'chmod 600 etc/passwd'
t "shadow world-readable"         FILE-02 FAIL 'chmod 644 etc/shadow'
t "shadow group-writable"         FILE-02 FAIL 'chmod 660 etc/shadow'
t "shadow 600 is fine"            FILE-02 PASS 'chmod 600 etc/shadow'
t "shadow 000 is fine"            FILE-02 PASS 'chmod 000 etc/shadow'
t "world-writable file in etc"    FILE-03 FAIL 'echo x > etc/bad.conf; chmod 666 etc/bad.conf'
t "missing passwd is a skip"      FILE-01 SKIP 'rm etc/passwd'

# ---- sudo
t "NOPASSWD in sudoers"           SUDO-01 FAIL 'echo "bob ALL=(ALL) NOPASSWD: ALL" >> etc/sudoers'
t "NOPASSWD in a drop-in"         SUDO-01 FAIL 'echo "bob ALL=(ALL) NOPASSWD: ALL" > etc/sudoers.d/bob'
t "commented NOPASSWD ignored"    SUDO-01 PASS 'echo "# bob ALL=(ALL) NOPASSWD: ALL" >> etc/sudoers'

# ---- system
t "ASLR off"                      SYS-01 FAIL 'echo 0 > proc/sys/kernel/randomize_va_space'
t "ASLR partial"                  SYS-01 FAIL 'echo 1 > proc/sys/kernel/randomize_va_space'
t "auto updates disabled"         PKG-01 FAIL 'printf "APT::Periodic::Unattended-Upgrade \"0\";\n" > etc/apt/apt.conf.d/20auto-upgrades'
t "auto updates file missing"     PKG-01 FAIL 'rm etc/apt/apt.conf.d/20auto-upgrades'
t "non-apt system is a skip"      PKG-01 SKIP 'rm -rf etc/apt'

# ---- output and exit codes
R=$(mkroot); echo 'PermitRootLogin yes' > "$R/etc/ssh/sshd_config"
"$AUDIT" --root "$R" >/dev/null; [ $? -eq 1 ] && ok || bad "exit status 1 when a check fails"

R=$(mkroot); echo 'ev"il:x:0:0::/root:/bin/sh' >> "$R/etc/passwd"
json=$("$AUDIT" --root "$R" --format json)
if command -v python3 >/dev/null; then
  echo "$json" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["results"])==14' 2>/dev/null \
    && ok || bad "JSON output must be valid and contain 14 results even with quotes in the data"
fi

"$AUDIT" --bogus >/dev/null 2>&1; [ $? -eq 2 ] && ok || bad "unknown option exits 2"
"$AUDIT" --format xml >/dev/null 2>&1; [ $? -eq 2 ] && ok || bad "bad format exits 2"
"$AUDIT" --root /no/such/dir >/dev/null 2>&1; [ $? -eq 2 ] && ok || bad "bad root exits 2"
"$AUDIT" --version | grep -q "^linuxaudit " && ok || bad "--version prints the version"
"$AUDIT" --help | grep -q "Usage:" && ok || bad "--help prints usage"

echo
echo "$PASSED passed, $FAILED failed"
[ "$FAILED" -eq 0 ]
