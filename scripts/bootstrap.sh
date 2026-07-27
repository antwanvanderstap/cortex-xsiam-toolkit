#!/usr/bin/env bash
# One-time setup for macOS / Linux.
#   - creates ~/.xsoar/credentials.yaml from the template (if absent)
#   - locks it down to 0600
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
XSOAR_DIR="${HOME}/.xsoar"
CREDS="${XSOAR_DIR}/credentials.yaml"
TEMPLATE="${REPO_ROOT}/config/credentials.example.yaml"

echo "▸ Ensuring ${XSOAR_DIR} exists"
mkdir -p "${XSOAR_DIR}"
chmod 700 "${XSOAR_DIR}"

if [[ -f "${CREDS}" ]]; then
  echo "▸ ${CREDS} already exists — leaving it untouched"
else
  echo "▸ Creating ${CREDS} from template"
  cp "${TEMPLATE}" "${CREDS}"
fi
chmod 600 "${CREDS}"
echo "▸ Permissions on credentials set to 0600"

cat <<EOF

✓ Bootstrap complete.

Next:
  1. Edit your credentials:   \$EDITOR ${CREDS}
  2. Create the virtualenv:   make venv
  3. Verify connectivity:     make test
EOF
