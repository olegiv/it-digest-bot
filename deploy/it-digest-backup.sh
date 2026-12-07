#!/usr/bin/env bash
#
# Server-side daily backup: snapshot /var/lib/it-digest/state.db via
# SQLite's .backup command, gzip it, and prune files older than
# IT_DIGEST_BACKUP_KEEP_DAYS (default 14). Installed to
# /usr/local/bin/it-digest-backup and invoked by the
# it-digest-backup.service systemd unit on a daily timer.
#
# To change the retention, give the unit the variable with a drop-in on
# the server (it survives deploys, which only sync the unit files):
#   sudo systemctl edit it-digest-backup.service
#     [Service]
#     Environment=IT_DIGEST_BACKUP_KEEP_DAYS=30
#
# Runs as the it-digest user; both the source DB and /var/backups/it-digest/
# must be writable by that user (install.sh sets this up). Requires the
# sqlite3 CLI on the host.

set -euo pipefail

DB=/var/lib/it-digest/state.db
DIR=/var/backups/it-digest
KEEP_DAYS=${IT_DIGEST_BACKUP_KEEP_DAYS:-14}
if [[ ! $KEEP_DAYS =~ ^[1-9][0-9]*$ ]]; then
  echo "error: IT_DIGEST_BACKUP_KEEP_DAYS must be a whole number of days, got '$KEEP_DAYS'" >&2
  exit 1
fi

if [[ ! -r $DB ]]; then
  echo "error: $DB is not readable" >&2
  exit 1
fi
if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "error: sqlite3 not installed — apt-get install sqlite3" >&2
  exit 1
fi

# Sweep any leftover uncompressed .db files from a prior run that was
# interrupted between sqlite3 .backup and gzip — those are dead weight.
find "$DIR" -maxdepth 1 -type f -name 'state-*.db' -delete

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$DIR/state-$STAMP.db"

# Open the source DB read-only: ProtectSystem=strict in the service unit
# mounts the filesystem read-only, and sqlite3's default is read-write —
# so the default open fails even though we never mutate the source here.
sqlite3 -readonly "$DB" ".backup '$OUT'"
gzip "$OUT"

find "$DIR" -maxdepth 1 -type f -name 'state-*.db.gz' -mtime +"$KEEP_DAYS" -delete

count=$(find "$DIR" -maxdepth 1 -type f -name 'state-*.db.gz' | wc -l | tr -d ' ')
# Count only database archives, without entering private rollback directories.
bytes=$(find "$DIR" -maxdepth 1 -type f -name 'state-*.db.gz' -printf '%s\n' | awk '{total += $1} END {printf "%.0f\n", total}')
echo "saved $OUT.gz; kept $count backups, ${bytes:-0} bytes total"
