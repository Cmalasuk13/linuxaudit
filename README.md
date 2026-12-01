# linuxaudit

[![CI](https://github.com/Cmalasuk13/linuxaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Cmalasuk13/linuxaudit/actions)

A single-file Bash script that checks a Linux server against a short list of common hardening practices and tells you,
for each one, whether it passes, what it found, and how to fix it. It is **read-only**: it never changes anything.

I wrote it to practice the checks a sysadmin or security analyst runs by hand when they first look at a server: who can log
in, how, what the key files' permissions are, and whether basic protections are on.

## Quick start

```bash
git clone https://github.com/Cmalasuk13/linuxaudit.git
cd linuxaudit

bash demo.sh                      # audits a deliberately weak fake server, safe to run anywhere
sudo ./linuxaudit.sh              # audit this machine (root lets it read /etc/shadow and sudoers)
./linuxaudit.sh --format json     # machine-readable output
```

Without `sudo` it still runs, but checks that need root are reported as `SKIP` instead of guessing.

## What it checks

| ID | Severity | Check |
|---|---|---|
| SSH-01 | high | Root cannot log in over SSH with a password |
| SSH-02 | high | SSH password logins are disabled (keys only) |
| SSH-03 | high | SSH does not allow empty passwords |
| SSH-04 | low | SSH X11 forwarding is off |
| SSH-05 | medium | SSH allows at most 4 login attempts per connection |
| ACC-01 | high | Only `root` has UID 0 |
| ACC-02 | high | No account has an empty password |
| ACC-03 | medium | Passwords expire within 365 days (`PASS_MAX_DAYS`) |
| FILE-01 | high | `/etc/passwd` is not writable by group or others |
| FILE-02 | high | `/etc/shadow` is not readable by others or writable by group |
| FILE-03 | medium | No world-writable files in `/etc` |
| SUDO-01 | medium | No passwordless (`NOPASSWD`) sudo rules |
| SYS-01 | medium | ASLR (address space randomization) is fully on |
| PKG-01 | medium | Automatic security updates are enabled (apt systems) |

## Example output

```
FAIL  SSH-01   [high]    Root cannot log in over SSH with a password
      PermitRootLogin is yes
      fix: Set 'PermitRootLogin no' in sshd_config and use sudo from a named account.
FAIL  ACC-01   [high]    Only root has UID 0
      extra UID 0 account(s): backup
      fix: Remove or renumber these accounts. Any UID 0 account is a full administrator.
PASS  SSH-03   [high]    SSH does not allow empty passwords
      PermitEmptyPasswords is no (default)

1 passed, 13 failed, 0 skipped. Score: 7% of the checks that could run.
```

(From `demo.sh`, which audits a fake server built to fail.)

Exit status is `0` when nothing failed, `1` when at least one check failed, and `2` for a usage error, so it works in
scripts and CI.

## Options

| Option | Meaning |
|---|---|
| `--root DIR` | audit the files under `DIR` instead of the live system (an extracted image, a backup, a test fixture) |
| `--format text\|json` | output format (default text) |
| `--no-color` | disable colors |

## How it works

- **Reads real config the way the real program does.** For SSH, the first value found wins, drop-in files in
  `sshd_config.d/` are read before the main file, anything after a `Match` line is ignored (it only applies to some users),
  keys are case-insensitive, and comments are skipped. When a setting is missing, the check judges the program's real
  default, not "no setting means fine". For example, `PasswordAuthentication` defaults to `yes`, so leaving it out is a fail.
- **Honest about what it could not check.** A file it cannot read (usually because it is not running as root) is `SKIP`,
  and the score only counts checks that ran. It never reports a pass it could not verify.
- **`--root` makes it testable.** Every path is built from a root prefix, so the tests run the whole script against fake
  filesystems in a temp folder and never touch the real system.
- **Safe JSON.** Values from files (a username with a quote in it, for example) are escaped, and a test confirms the output
  still parses.

## Tests

```bash
bash tests/run_tests.sh
```

The harness builds a "secure" fake server, then applies one deliberate mistake at a time (a setting flipped, a permission
loosened, a rogue account added) and checks that exactly the right check notices. It also covers the tricky parsing cases:
commented-out lines, `Match` blocks, drop-in precedence, missing settings and boundary values (`PASS_MAX_DAYS` 365 passes, 366
fails). I also verified the tests by breaking the script on purpose and confirming they fail.

## Limitations

- Linux only, GNU `stat` and `find`, and Bash 4+.
- The update check understands apt (Debian and Ubuntu) only.
- It is a baseline, not a full benchmark. It does not replace tools such as Lynis or OpenSCAP, and passing it does not mean a
  server is secure.
- The SSH check reads the config files, not the running daemon. `sshd -T` shows the effective settings if you can run it.

## Roadmap

- [ ] `sshd -T` support for the effective SSH settings
- [ ] dnf/yum update check
- [ ] Firewall, listening-port and kernel-parameter checks
- [ ] `--fix-hints` output as a ready-to-review shell script (never auto-applied)

## License

MIT
