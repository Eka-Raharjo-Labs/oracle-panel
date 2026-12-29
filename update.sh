#!/usr/bin/env bash
#
# update.sh - Update the server panel from git and restart the service
# Version: 1.1.0 (2026-12-29)
#
# Purpose:
#   Pull the latest panel code (fast-forward only), syntax-check it,
#   restart the systemd service, and verify the health endpoint.
#   Run from the checkout, normally ~/srv/panel:
#     cd ~/srv/panel && ./update.sh
#
# The git pull runs as the checkout owner; the service restart uses sudo.
# Local modifications abort the update instead of being overwritten.

set -euo pipefail

readonly SERVICE_NAME="oracle-panel.service"
readonly ENV_FILE="/etc/oracle-panel.env"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() {
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$*"
}

fail() {
    log "ERROR: $*" >&2
    exit 1
}

cd "${SCRIPT_DIR}"

command -v git >/dev/null 2>&1 || fail "git not found."
git rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || fail "${SCRIPT_DIR} is not a git checkout. Clone first: git clone https://github.com/Eka-Raharjo-Labs/oracle-panel.git ~/srv/panel"

# Scripts are published without executable bits; ignore mode-only diffs.
git config core.fileMode false || true
if [[ -n "$(git -c core.fileMode=false status --porcelain)" ]]; then
    git -c core.fileMode=false status --short
    fail "Working tree has local changes. Commit, stash, or discard them before updating."
fi

before="$(git rev-parse --short HEAD)"
log "Current version: $(git log -1 --format='%h %s')"
log "Pulling latest changes (fast-forward only)."
git pull --ff-only
chmod +x update.sh install-panel-oracle-batam-1.sh 2>/dev/null || true
after="$(git rev-parse --short HEAD)"

if [[ "${before}" == "${after}" ]]; then
    log "Already up to date (${after}). Restarting anyway to pick up config changes."
else
    log "Updated ${before} -> ${after}."
fi

python3 -m py_compile panel.py || fail "panel.py failed the syntax check; not restarting."
rm -rf __pycache__

log "Restarting ${SERVICE_NAME}."
sudo systemctl restart "${SERVICE_NAME}"

bind="127.0.0.1"
port="8080"
if [[ -r "${ENV_FILE}" ]] || sudo test -r "${ENV_FILE}"; then
    bind="$(sudo grep -E '^PANEL_BIND=' "${ENV_FILE}" | cut -d= -f2- || echo "${bind}")"
    port="$(sudo grep -E '^PANEL_PORT=' "${ENV_FILE}" | cut -d= -f2- || echo "${port}")"
fi

log "Verifying health endpoint at http://${bind}:${port}/healthz"
healthy=0
for _ in $(seq 1 15); do
    if curl -fsS --max-time 2 "http://${bind}:${port}/healthz" >/dev/null 2>&1; then
        healthy=1
        break
    fi
    sleep 1
done

if [[ "${healthy}" -ne 1 ]]; then
    sudo systemctl status "${SERVICE_NAME}" --no-pager || true
    fail "Panel did not become healthy after update. Inspect with: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
fi

log "Done. Panel updated and healthy at http://${bind}:${port}"
