#!/usr/bin/env bash
#
# Swap /usr/local/bin/digest with the .prev backup left by deploy.sh.
# Intended for reverting a broken deploy without re-building from source.
#
# After rollback:
#   /usr/local/bin/digest        — the prior binary (now active)
#   /usr/local/bin/digest.failed — the broken one (kept for inspection)
#
# Usage:
#   ./deploy/rollback.sh                # uses DEPLOY_HOST from deploy.env
#   ./deploy/rollback.sh <host>         # explicit (overrides env)
#   FORCE=1 ./deploy/rollback.sh        # skip the config compatibility check
#
# Before swapping, the previous binary must accept the live config
# (`digest config-check`): an older build rejects settings it does not
# know, such as a [watch] section, and every timer run would then fail.

set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
HOST=$(resolve_host "${1:-}") || exit 1

REMOTE_BIN=/usr/local/bin/digest
REMOTE_CONFIG=/etc/it-digest/config.toml
# Only 0 or 1 reaches the remote script.
[[ ${FORCE:-0} == 1 ]] && FORCE=1 || FORCE=0

# shellcheck disable=SC2087 # the local paths and FORCE are expanded on purpose
ssh "$HOST" bash <<REMOTE
set -euo pipefail
if [[ ! -x ${REMOTE_BIN}.prev ]]; then
  echo 'error: ${REMOTE_BIN}.prev does not exist — nothing to roll back to' >&2
  echo '  (deploy.sh only creates .prev when an existing binary is present)' >&2
  exit 1
fi
# config-check only reads the file and contacts nothing, so placeholder
# tokens are enough.
if [[ ${FORCE} != 1 ]] && ! check=\$(TELEGRAM_BOT_TOKEN=rollback-check ANTHROPIC_API_KEY=rollback-check \
    ${REMOTE_BIN}.prev config-check --config ${REMOTE_CONFIG} 2>&1); then
  echo 'error: the previous binary rejects ${REMOTE_CONFIG}:' >&2
  printf '%s\n' "\$check" | sed 's/^/  /' >&2
  echo '  Fix the config for that binary (for example remove the whole [watch] section)' >&2
  echo '  and rerun, or rerun with FORCE=1 to roll back anyway.' >&2
  exit 1
fi
mv ${REMOTE_BIN} ${REMOTE_BIN}.failed
mv ${REMOTE_BIN}.prev ${REMOTE_BIN}
echo 'rolled back:'
${REMOTE_BIN} -version
REMOTE

cat <<EOF

The prior binary is now active. The failed one is preserved at
${REMOTE_BIN}.failed on $HOST for inspection. Run 'make deploy'
again with a fixed source to replace it.
EOF
