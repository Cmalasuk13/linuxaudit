#!/usr/bin/env bash
# Builds a deliberately weak server image in a temp folder and audits it, so you can see
# what linuxaudit reports without touching your real system.   bash demo.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R=$(mktemp -d); trap 'rm -rf "$R"' EXIT
mkdir -p "$R/etc/ssh" "$R/etc/apt" "$R/etc/sudoers.d" "$R/proc/sys/kernel"

printf 'PermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\n' > "$R/etc/ssh/sshd_config"
printf 'root:x:0:0:root:/root:/bin/bash\nbackup:x:0:0::/var/backups:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/bash\n' > "$R/etc/passwd"
printf 'root:!:19000:0:99999:7:::\nalice:::19000:0:99999:7:::\n' > "$R/etc/shadow"
printf 'PASS_MAX_DAYS 99999\n' > "$R/etc/login.defs"
printf 'root ALL=(ALL:ALL) ALL\ndeploy ALL=(ALL) NOPASSWD: ALL\n' > "$R/etc/sudoers"
echo 0 > "$R/proc/sys/kernel/randomize_va_space"
chmod 666 "$R/etc/passwd"; chmod 644 "$R/etc/shadow"

"$HERE/linuxaudit.sh" --root "$R" --no-color
status=$?
echo
echo "(exit status $status; 1 means at least one check failed)"
