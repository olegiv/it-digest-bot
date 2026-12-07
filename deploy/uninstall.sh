#!/usr/bin/env bash
#
# Stop and remove it-digest-bot from the server. Leaves /etc/it-digest/
# (config + secrets) and /var/lib/it-digest/ (SQLite DB) in place so
# you can re-install without losing history — the operator deletes
# those manually if wanted.
#
# Usage:
#   ./deploy/uninstall.sh                  # uses DEPLOY_HOST, prompts
#   ./deploy/uninstall.sh <host>           # explicit host, prompts
#   ./deploy/uninstall.sh --yes            # DEPLOY_HOST, no prompt
#   ./deploy/uninstall.sh <host> --yes     # explicit host, no prompt

set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# uninstall.sh's argv is [host] [--yes] OR [--yes] when DEPLOY_HOST is set.
# Disambiguate: if $1 starts with --, it's the flag; otherwise it's host.
HOST_ARG=""
YES=""
for arg in "$@"; do
  case $arg in
    --yes) YES=--yes ;;
    --*) echo "unknown flag: $arg" >&2; exit 1 ;;
    *) HOST_ARG=$arg ;;
  esac
done
HOST=$(resolve_host "$HOST_ARG") || exit 1

cat <<EOF
Uninstall plan for $HOST:
  - stop + disable the watch, daily and backup timers
  - remove /etc/systemd/system/it-digest-*.{service,timer} and the
    it-digest-notify@.service alert template
  - systemctl daemon-reload + reset-failed
  - delete user + group 'it-digest'
  - remove /usr/local/bin/digest (+ .prev/.failed) and
    /usr/local/bin/it-digest-backup

Preserved (remove by hand if you want):
  - /etc/it-digest/          (config + env secrets)
  - /var/lib/it-digest/      (SQLite state.db + posts history)
  - /var/backups/it-digest/  (daily database backups)
EOF

if [[ $YES != --yes ]]; then
  read -r -p "Proceed? [y/N] " reply
  [[ $reply =~ ^[Yy]$ ]] || { echo "aborted"; exit 1; }
fi

ssh "$HOST" bash <<'REMOTE'
set -euo pipefail
timers="it-digest-watch.timer it-digest-daily.timer it-digest-backup.timer"
# shellcheck disable=SC2086 # the timer list is split on purpose
systemctl stop $timers 2>/dev/null || true
# shellcheck disable=SC2086
systemctl disable $timers 2>/dev/null || true
rm -f /etc/systemd/system/it-digest-watch.service \
      /etc/systemd/system/it-digest-watch.timer \
      /etc/systemd/system/it-digest-daily.service \
      /etc/systemd/system/it-digest-daily.timer \
      /etc/systemd/system/it-digest-backup.service \
      /etc/systemd/system/it-digest-backup.timer \
      /etc/systemd/system/it-digest-notify@.service
rm -rf /etc/systemd/system/it-digest-backup.service.d
systemctl daemon-reload
systemctl reset-failed 'it-digest-*' 2>/dev/null || true
if id it-digest &>/dev/null; then
  userdel it-digest
  echo "removed user:  it-digest"
fi
if getent group it-digest >/dev/null; then
  groupdel it-digest 2>/dev/null || true
  echo "removed group: it-digest"
fi
rm -f /usr/local/bin/digest /usr/local/bin/digest.prev /usr/local/bin/digest.failed \
      /usr/local/bin/digest.new /usr/local/bin/it-digest-backup
echo "binaries + units + user gone. /etc/it-digest, /var/lib/it-digest and /var/backups/it-digest preserved."
REMOTE

cat <<EOF

To fully purge (destroys config, DB and backups):
  ssh "$HOST" 'rm -rf /etc/it-digest /var/lib/it-digest /var/backups/it-digest'
EOF
