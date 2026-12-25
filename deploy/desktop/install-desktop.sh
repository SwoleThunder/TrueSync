#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

INSTALL_BIN_DIR="${DESKTOP_BIN_DIR:-${HOME}/.local/bin}"
CONFIG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/truesync"
DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/truesync"
APP_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
ICON_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/icons/hicolor/scalable/apps"

# Build fresh desktop binary
"${SCRIPT_DIR}/build-linux.sh"

mkdir -p "${INSTALL_BIN_DIR}" "${CONFIG_DIR}" "${DATA_DIR}/vault" "${DATA_DIR}/temp" "${APP_DIR}" "${ICON_DIR}"

install -m 0755 "${REPO_ROOT}/bin/truesync-desktop" "${INSTALL_BIN_DIR}/truesync-desktop"
install -m 0644 "${SCRIPT_DIR}/truesync.svg" "${ICON_DIR}/truesync.svg"

# Seed portable user config without overwriting an existing one
ENV_FILE="${CONFIG_DIR}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  cp "${REPO_ROOT}/.env.example" "${ENV_FILE}"
  sed -i \
    -e "s|^VAULT_STORAGE_PATH=.*|VAULT_STORAGE_PATH=${DATA_DIR}/vault|" \
    -e "s|^VAULT_TEMP_PATH=.*|VAULT_TEMP_PATH=${DATA_DIR}/temp|" \
    -e "s|^VAULT_KEYFILE_PATH=.*|VAULT_KEYFILE_PATH=${DATA_DIR}/vault/vault.key|" \
    -e "s|^S3_ENDPOINT=.*|S3_ENDPOINT=127.0.0.1:9000|" \
    "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
  echo "Created desktop config: ${ENV_FILE}"
else
  echo "Preserved existing desktop config: ${ENV_FILE}"
fi

# Install XDG desktop entry so TrueSync appears in the Linux application menu
cat <<DESKTOP_EOF > "${APP_DIR}/truesync.desktop"
[Desktop Entry]
Type=Application
Name=TrueSync
Comment=Zero-Knowledge Encrypted Sync & Media Vault
Exec=env TRUESYNC_ENV_FILE=${ENV_FILE} ${INSTALL_BIN_DIR}/truesync-desktop
Icon=truesync
Terminal=false
Categories=Utility;Network;FileTools;
StartupWMClass=truesync
DESKTOP_EOF

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "${APP_DIR}" 2>/dev/null || true
fi

cat <<SUMMARY_EOF

TrueSync Desktop installed!
  Binary   : ${INSTALL_BIN_DIR}/truesync-desktop
  Config   : ${ENV_FILE}
  Launcher : ${APP_DIR}/truesync.desktop

Launch from your application menu as "TrueSync" or run:
  TRUESYNC_ENV_FILE="${ENV_FILE}" ${INSTALL_BIN_DIR}/truesync-desktop

Note for NVIDIA/Wayland laptops: if WebKitGTK shows a blank window, launch with:
  WEBKIT_DISABLE_DMABUF_RENDERER=1 TRUESYNC_ENV_FILE="${ENV_FILE}" ${INSTALL_BIN_DIR}/truesync-desktop
SUMMARY_EOF
