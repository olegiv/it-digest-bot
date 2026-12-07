#!/usr/bin/env bash
#
# Pull a consistent SQLite snapshot of state.db from the server.
#
# Uses sqlite3's .backup command on the server (WAL-aware, locks the
# DB briefly, safe while services run) and copies the result into a
# local backups/ dir with an ISO-8601 UTC timestamp.
#
# Requires sqlite3 on the server (`apt-get install sqlite3` on Ubuntu).
#
# Usage:
#   ./deploy/backup.sh                  # uses DEPLOY_HOST from deploy.env
#   ./deploy/backup.sh <host>           # explicit (overrides env)

set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
HOST=$(resolve_host "${1:-}") || exit 1

LOCAL_DIR="backups"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
LOCAL_FILE="$LOCAL_DIR/state-$STAMP.db"
REMOTE_DB="/var/lib/it-digest/state.db"

mkdir -p "$LOCAL_DIR"

# The snapshot goes into a fresh private directory (mktemp -d: mode 0700,
# owned by it-digest), not a predictable /tmp name, so no other user on
# the server can read the copy of the database or plant a file in its
# place. Removed on exit, also when a step fails.
REMOTE_TMPDIR=$(ssh "$HOST" "sudo -u it-digest mktemp -d /tmp/it-digest-backup.XXXXXXXXXX")
if [[ ! $REMOTE_TMPDIR =~ ^/tmp/it-digest-backup\.[A-Za-z0-9]{10}$ ]]; then
  echo "error: unexpected remote temp dir: $REMOTE_TMPDIR" >&2
  exit 1
fi
REMOTE_TMP="$REMOTE_TMPDIR/state.db"
cleanup() {
  echo "==> Removing remote temp"
  ssh "$HOST" "sudo -u it-digest rm -rf '$REMOTE_TMPDIR'" || echo "warning: could not remove $REMOTE_TMPDIR on $HOST" >&2
}
trap cleanup EXIT

echo "==> Snapshotting $REMOTE_DB via sqlite3 .backup"
ssh "$HOST" "sudo -u it-digest sqlite3 '$REMOTE_DB' \".backup '$REMOTE_TMP'\""

echo "==> Copying to $LOCAL_FILE"
# Read as it-digest, the directory's owner: scp would read as the SSH login
# user, which cannot enter the directory unless it is root.
ssh "$HOST" "sudo -u it-digest cat '$REMOTE_TMP'" > "$LOCAL_FILE"
chmod 600 "$LOCAL_FILE"

echo ""
echo "Backup saved:"
ls -lh "$LOCAL_FILE"
