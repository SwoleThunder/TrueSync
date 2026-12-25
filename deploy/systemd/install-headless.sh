#!/usr/bin/env bash
set -euo pipefail

# Configurable installation paths (override via environment variables for custom setups)
TRUESYNC_USER="${TRUESYNC_USER:-truesync}"
TRUESYNC_GROUP="${TRUESYNC_GROUP:-$TRUESYNC_USER}"
TRUESYNC_BIN="${TRUESYNC_BIN:-/usr/local/bin/truesync}"
TRUESYNC_CONFIG_DIR="${TRUESYNC_CONFIG_DIR:-/etc/truesync}"
TRUESYNC_DATA_DIR="${TRUESYNC_DATA_DIR:-/var/lib/truesync}"
TRUESYNC_SYNC_DIR="${TRUESYNC_SYNC_DIR:-/var/lib/truesync/sync}"
TRUESYNC_SYSTEMD_DIR="${TRUESYNC_SYSTEMD_DIR:-/etc/systemd/system}"
TRUESYNC_SOURCE_BIN="${TRUESYNC_SOURCE_BIN:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: run this installer with sudo or as root." >&2
  exit 1
fi

# 1. Build or locate the TrueSync binary
TMP_BIN=""
cleanup() {
  if [[ -n "${TMP_BIN}" && -f "${TMP_BIN}" ]]; then
    rm -f "${TMP_BIN}"
  fi
}
trap cleanup EXIT

if [[ -n "${TRUESYNC_SOURCE_BIN}" ]]; then
  if [[ ! -x "${TRUESYNC_SOURCE_BIN}" ]]; then
    echo "Error: TRUESYNC_SOURCE_BIN (${TRUESYNC_SOURCE_BIN}) is not executable." >&2
    exit 1
  fi
  SRC_BIN="${TRUESYNC_SOURCE_BIN}"
else
  if ! command -v go >/dev/null 2>&1; then
    echo "Error: Go toolchain not found. Install Go or pass TRUESYNC_SOURCE_BIN=/path/to/vault." >&2
    exit 1
  fi
  TMP_BIN="$(mktemp /tmp/truesync-build.XXXXXX)"
  VERSION="$(git -C "${REPO_ROOT}" describe --tags --always --dirty 2>/dev/null || echo "dev")"
  echo "Building TrueSync (${VERSION})..."
  (cd "${REPO_ROOT}" && CGO_ENABLED=0 go build -ldflags="-s -w -X 'github.com/zkvault/vault/internal/config.Version=${VERSION}'" -o "${TMP_BIN}" ./cmd/vault)
  SRC_BIN="${TMP_BIN}"
fi

# 2. Create dedicated system user & group if absent
if ! getent group "${TRUESYNC_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${TRUESYNC_GROUP}"
fi
if ! id -u "${TRUESYNC_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${TRUESYNC_GROUP}" --home-dir "${TRUESYNC_DATA_DIR}" --shell /usr/sbin/nologin "${TRUESYNC_USER}"
fi

# 3. Install binary and create locked-down directories
install -m 0755 "${SRC_BIN}" "${TRUESYNC_BIN}"
install -d -m 0750 -o root -g "${TRUESYNC_GROUP}" "${TRUESYNC_CONFIG_DIR}"
install -d -m 0700 -o "${TRUESYNC_USER}" -g "${TRUESYNC_GROUP}" "${TRUESYNC_DATA_DIR}" "${TRUESYNC_DATA_DIR}/vault" "${TRUESYNC_DATA_DIR}/temp" "${TRUESYNC_SYNC_DIR}"

# 4. Seed .env from .env.example if not already present (never overwrite existing config)
ENV_FILE="${TRUESYNC_CONFIG_DIR}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  cp "${REPO_ROOT}/.env.example" "${ENV_FILE}"
  sed -i \
    -e "s|^VAULT_STORAGE_PATH=.*|VAULT_STORAGE_PATH=${TRUESYNC_DATA_DIR}/vault|" \
    -e "s|^VAULT_TEMP_PATH=.*|VAULT_TEMP_PATH=${TRUESYNC_DATA_DIR}/temp|" \
    -e "s|^VAULT_SYNC_PATH=.*|VAULT_SYNC_PATH=${TRUESYNC_SYNC_DIR}|" \
    -e "s|^VAULT_KEYFILE_PATH=.*|VAULT_KEYFILE_PATH=${TRUESYNC_DATA_DIR}/vault/vault.key|" \
    -e "s|^VAULT_PASSPHRASE_FILE=.*|VAULT_PASSPHRASE_FILE=${TRUESYNC_CONFIG_DIR}/passphrase|" \
    -e "s|^SERVE_IDLE_LOCK_MINUTES=.*|SERVE_IDLE_LOCK_MINUTES=0|" \
    "${ENV_FILE}"
  chown root:"${TRUESYNC_GROUP}" "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
  echo "Created starter config: ${ENV_FILE}"
else
  echo "Preserved existing config: ${ENV_FILE}"
fi

# 5. Render and install systemd unit files
for unit in truesync-serve.service truesync-watch.service; do
  sed \
    -e "s|__TRUESYNC_USER__|${TRUESYNC_USER}|g" \
    -e "s|__TRUESYNC_GROUP__|${TRUESYNC_GROUP}|g" \
    -e "s|__TRUESYNC_BIN__|${TRUESYNC_BIN}|g" \
    -e "s|__TRUESYNC_CONFIG_DIR__|${TRUESYNC_CONFIG_DIR}|g" \
    -e "s|__TRUESYNC_DATA_DIR__|${TRUESYNC_DATA_DIR}|g" \
    -e "s|__TRUESYNC_SYNC_DIR__|${TRUESYNC_SYNC_DIR}|g" \
    "${SCRIPT_DIR}/${unit}" > "${TRUESYNC_SYSTEMD_DIR}/${unit}"
  chmod 0644 "${TRUESYNC_SYSTEMD_DIR}/${unit}"
done

systemctl daemon-reload

cat <<SUMMARY_EOF

TrueSync headless installation complete!
  Binary     : ${TRUESYNC_BIN}
  Config     : ${ENV_FILE}
  Data Dir   : ${TRUESYNC_DATA_DIR}
  Sync Dir   : ${TRUESYNC_SYNC_DIR}

Next steps:
  1. Edit ${ENV_FILE} with your S3/R2/B2/RustFS settings (or join via: sudo -u ${TRUESYNC_USER} ${TRUESYNC_BIN} link join --keyfile ${TRUESYNC_DATA_DIR}/vault/vault.key)
  2. For unattended headless boot, save your vault.key passphrase to ${TRUESYNC_CONFIG_DIR}/passphrase (chmod 0640, group ${TRUESYNC_GROUP})
  3. Enable and start services:
       sudo systemctl enable --now truesync-serve.service
       sudo systemctl enable --now truesync-watch.service   # optional background folder sync
  4. View logs:
       journalctl -u truesync-serve -f
SUMMARY_EOF
