#!/usr/bin/env bash
#
# install-panel-oracle-batam-1.sh - Install the server panel as a systemd service
# Version: 2.0.0 (2026-12-29)
#
# Purpose:
#   First-time install of panel.py (single-file Python 3 stdlib app) on a
#   Docker host. The panel monitors the host and containers and can redeploy
#   Compose projects under ~/srv. Manual CLI deploys keep working unchanged.
#
# Recommended flow (public repo, no account or deploy key needed):
#   git clone https://github.com/Eka-Raharjo-Labs/oracle-panel.git ~/srv/panel
#   sudo bash ~/srv/panel/install-panel-oracle-batam-1.sh
#   # later updates: cd ~/srv/panel && ./update.sh
#
# What it does:
#   1. Uses the git checkout at ~/srv/panel when this script runs from there
#      (so `git pull` updates the panel). Otherwise copies panel.py there.
#   2. Creates /etc/oracle-panel.env (mode 600) with a PBKDF2 password hash
#      and a random session secret. The password is prompted interactively,
#      never echoed, and never stored in plaintext.
#   3. Binds to the Tailscale IP when detected (asks first on a terminal),
#      otherwise 127.0.0.1. Override with PANEL_BIND in the environment.
#      Never bind to 0.0.0.0: controlling Docker is root-equivalent.
#   4. Audit log lives in ~/srv/panel-data/, outside the git checkout, so
#      updates never dirty the working tree. An old ~/srv/panel/audit.log
#      is migrated automatically.
#   5. Writes and enables the oracle-panel.service systemd unit and
#      verifies the health endpoint.
#
# Re-running keeps the existing password, secret, and bind address.
# Use --reset-password to set a new admin password.
#
# Usage:
#   sudo bash install-panel-oracle-batam-1.sh [--reset-password]

set -euo pipefail

readonly PANEL_USER="${PANEL_USER:-ubuntu}"
readonly PANEL_HOME="$(getent passwd "${PANEL_USER}" | cut -d: -f6)"
readonly PANEL_DIR="${PANEL_HOME}/srv/panel"
readonly DATA_DIR="${PANEL_HOME}/srv/panel-data"
readonly ENV_FILE="/etc/oracle-panel.env"
readonly UNIT_FILE="/etc/systemd/system/oracle-panel.service"
readonly SERVICE_NAME="oracle-panel.service"
readonly PANEL_PORT="${PANEL_PORT:-8080}"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

RESET_PASSWORD=0

log() {
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$*"
}

fail() {
    log "ERROR: $*" >&2
    exit 1
}

usage() {
    echo "Usage: sudo bash install-panel-oracle-batam-1.sh [--reset-password]"
}

for arg in "$@"; do
    case "${arg}" in
        --reset-password) RESET_PASSWORD=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "Unknown argument: ${arg}" ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    fail "Run this script with sudo: sudo bash install-panel-oracle-batam-1.sh"
fi

command -v python3 >/dev/null 2>&1 || fail "python3 not found."
command -v systemctl >/dev/null 2>&1 || fail "systemctl not found."
id "${PANEL_USER}" >/dev/null 2>&1 || fail "User ${PANEL_USER} does not exist."
[[ -n "${PANEL_HOME}" ]] || fail "Cannot determine home directory for ${PANEL_USER}."
[[ -f "${SCRIPT_DIR}/panel.py" ]] \
    || fail "panel.py not found next to this script (${SCRIPT_DIR}). Clone the repo first: git clone https://github.com/Eka-Raharjo-Labs/oracle-panel.git ~/srv/panel"

if ! id -nG "${PANEL_USER}" | tr ' ' '\n' | grep -qx docker; then
    log "WARNING: user ${PANEL_USER} is not in the docker group; container features will fail."
    log "Fix with: sudo usermod -aG docker ${PANEL_USER} && sudo systemctl restart ${SERVICE_NAME}"
fi

# --- Install files ---------------------------------------------------------
install -d -o "${PANEL_USER}" -g "${PANEL_USER}" -m 0755 \
    "${PANEL_HOME}/srv" "${PANEL_DIR}" "${DATA_DIR}"
if [[ "${SCRIPT_DIR}" == "${PANEL_DIR}" ]]; then
    log "Running from the git checkout at ${PANEL_DIR}; updates via ./update.sh."
else
    log "Installing panel.py to ${PANEL_DIR}."
    install -o "${PANEL_USER}" -g "${PANEL_USER}" -m 0644 \
        "${SCRIPT_DIR}/panel.py" "${PANEL_DIR}/panel.py"
fi
python3 -m py_compile "${PANEL_DIR}/panel.py" \
    || fail "Installed panel.py failed the syntax check."
rm -rf "${PANEL_DIR}/__pycache__"

# The publishing route cannot preserve executable bits in git, so scripts
# land as 100644. Restore +x locally and tell git to ignore mode changes
# in this checkout so updates never trip over a dirty tree.
chmod +x "${PANEL_DIR}/update.sh" "${PANEL_DIR}/install-panel-oracle-batam-1.sh" 2>/dev/null || true
if [[ -d "${PANEL_DIR}/.git" ]]; then
    sudo -u "${PANEL_USER}" git -C "${PANEL_DIR}" config core.fileMode false || true
fi

# Migrate a pre-v2 audit log out of the checkout.
if [[ -f "${PANEL_DIR}/audit.log" && ! -f "${DATA_DIR}/audit.log" ]]; then
    log "Migrating audit log to ${DATA_DIR}/audit.log."
    install -o "${PANEL_USER}" -g "${PANEL_USER}" -m 0644 \
        "${PANEL_DIR}/audit.log" "${DATA_DIR}/audit.log"
    rm -f "${PANEL_DIR}/audit.log"
fi

# --- Bind address ----------------------------------------------------------
detect_tailscale_ip() {
    if command -v tailscale >/dev/null 2>&1; then
        tailscale ip -4 2>/dev/null | head -n 1 && return 0
    fi
    ip -4 addr show 2>/dev/null \
        | grep -oE 'inet 100\.[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 | cut -d' ' -f2
}

choose_bind() {
    if [[ -n "${PANEL_BIND:-}" ]]; then
        echo "${PANEL_BIND}"
        return
    fi
    local ts_ip
    ts_ip="$(detect_tailscale_ip || true)"
    if [[ -n "${ts_ip}" ]]; then
        if [[ -t 0 ]]; then
            local answer
            read -r -p "Tailscale IP ${ts_ip} detected. Bind the panel to it? [Y/n] " answer
            if [[ "${answer}" =~ ^[Nn] ]]; then
                echo "127.0.0.1"
                return
            fi
        fi
        echo "${ts_ip}"
        return
    fi
    echo "127.0.0.1"
}

# --- Environment file ------------------------------------------------------
if [[ -f "${ENV_FILE}" && "${RESET_PASSWORD}" -eq 0 ]]; then
    log "Keeping existing ${ENV_FILE} (use --reset-password to change the password)."
    # Keep bind/port from the existing file for the health check.
    PANEL_BIND="$(grep -E '^PANEL_BIND=' "${ENV_FILE}" | cut -d= -f2- || true)"
    PANEL_BIND="${PANEL_BIND:-127.0.0.1}"
    EXISTING_PORT="$(grep -E '^PANEL_PORT=' "${ENV_FILE}" | cut -d= -f2- || true)"
    HEALTH_PORT="${EXISTING_PORT:-${PANEL_PORT}}"
    # Point the audit log outside the checkout if an old env file lacks it
    # or still references the in-checkout location.
    if grep -qE '^PANEL_AUDIT_LOG=.*/srv/panel/audit\.log$' "${ENV_FILE}"; then
        sed -i "s|^PANEL_AUDIT_LOG=.*|PANEL_AUDIT_LOG=${DATA_DIR}/audit.log|" "${ENV_FILE}"
        log "Updated PANEL_AUDIT_LOG to ${DATA_DIR}/audit.log."
    elif ! grep -qE '^PANEL_AUDIT_LOG=' "${ENV_FILE}"; then
        echo "PANEL_AUDIT_LOG=${DATA_DIR}/audit.log" >> "${ENV_FILE}"
    fi
else
    PANEL_BIND="$(choose_bind)"
    HEALTH_PORT="${PANEL_PORT}"
    if [[ "${PANEL_BIND}" == "0.0.0.0" ]]; then
        fail "Refusing to bind to 0.0.0.0. The panel controls Docker (root-equivalent); bind to 127.0.0.1 or a Tailscale/VPN address."
    fi
    log "Setting the panel admin password."
    while true; do
        read -r -s -p "Admin password (min. 12 characters): " password_one
        echo
        read -r -s -p "Repeat admin password: " password_two
        echo
        if [[ "${password_one}" != "${password_two}" ]]; then
            log "Passwords do not match. Try again."
            continue
        fi
        if [[ "${#password_one}" -lt 12 ]]; then
            log "Password is too short. Use at least 12 characters."
            continue
        fi
        break
    done
    password_hash="$(printf '%s' "${password_one}" | python3 "${PANEL_DIR}/panel.py" hash-password)"
    unset password_one password_two
    session_secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

    umask 077
    cat > "${ENV_FILE}" <<EOF
PANEL_BIND=${PANEL_BIND}
PANEL_PORT=${PANEL_PORT}
PANEL_PASSWORD_HASH=${password_hash}
PANEL_SESSION_SECRET=${session_secret}
PANEL_SRV_DIR=${PANEL_HOME}/srv
PANEL_AUDIT_LOG=${DATA_DIR}/audit.log
PANEL_DOCKER_SOCK=/var/run/docker.sock
EOF
    chmod 0600 "${ENV_FILE}"
    chown root:root "${ENV_FILE}"
    log "Wrote ${ENV_FILE} (mode 600, password stored as PBKDF2 hash only)."
fi

if ! ip -4 addr show | grep -q "inet ${PANEL_BIND}/"; then
    log "WARNING: ${PANEL_BIND} is not assigned on this host. Is Tailscale up?"
    log "The panel binds to that address and will fail to start until it exists."
fi

# --- systemd unit ----------------------------------------------------------
log "Writing systemd unit ${UNIT_FILE}."
cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=Server panel (monitoring and Compose deploy)
After=network-online.target docker.service tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=${PANEL_USER}
Group=${PANEL_USER}
SupplementaryGroups=docker
WorkingDirectory=${PANEL_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=/usr/bin/python3 ${PANEL_DIR}/panel.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=${PANEL_HOME}/srv ${DATA_DIR}
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}" >/dev/null
systemctl restart "${SERVICE_NAME}"

log "Verifying health endpoint."
healthy=0
for _ in $(seq 1 15); do
    if curl -fsS --max-time 2 "http://${PANEL_BIND}:${HEALTH_PORT}/healthz" >/dev/null 2>&1; then
        healthy=1
        break
    fi
    sleep 1
done

if [[ "${healthy}" -ne 1 ]]; then
    systemctl status "${SERVICE_NAME}" --no-pager || true
    fail "Panel did not become healthy. Inspect with: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
fi

log "Done. Panel is running at http://${PANEL_BIND}:${HEALTH_PORT}"
if [[ "${PANEL_BIND}" == "127.0.0.1" ]]; then
    log "Bound to localhost only. Reach it via SSH tunnel or set PANEL_BIND to your Tailscale IP in ${ENV_FILE}."
else
    log "Reachable only from your private network. Sign in with the admin password you just set."
fi
log "Update later with: cd ${PANEL_DIR} && ./update.sh"
log "Audit log: ${DATA_DIR}/audit.log"
