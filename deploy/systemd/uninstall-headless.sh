#!/usr/bin/env bash
set -euo pipefail

TRUESYNC_BIN="${TRUESYNC_BIN:-/usr/local/bin/truesync}"
TRUESYNC_SYSTEMD_DIR="${TRUESYNC_SYSTEMD_DIR:-/etc/systemd/system}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: run this uninstaller with sudo or as root." >&2
  exit 1
fi

for unit in truesync-serve.service truesync-watch.service; do
  systemctl disable --now "${unit}" 2>/dev/null || true
  rm -f "${TRUESYNC_SYSTEMD_DIR}/${unit}"
done

rm -f "${TRUESYNC_BIN}"
systemctl daemon-reload

echo "Removed TrueSync binary and systemd services."
echo "Note: /etc/truesync and /var/lib/truesync were preserved so your vault.key and config are never deleted accidentally."
