#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

OUT_DIR="${DESKTOP_OUT_DIR:-${REPO_ROOT}/bin}"
OUT_BIN="${OUT_DIR}/truesync-desktop"
BUILD_TAGS="${DESKTOP_BUILD_TAGS:-desktop,production,webkit2_41}"
VERSION="$(git -C "${REPO_ROOT}" describe --tags --always --dirty 2>/dev/null || echo "dev")"

mkdir -p "${OUT_DIR}"

echo "Building TrueSync Desktop (${VERSION}) with tags: ${BUILD_TAGS}"
(
  cd "${REPO_ROOT}"
  CGO_ENABLED=1 go build \
    -tags "${BUILD_TAGS}" \
    -ldflags="-s -w -X 'github.com/zkvault/vault/internal/config.Version=${VERSION}'" \
    -o "${OUT_BIN}" \
    ./cmd/truesync-desktop
)

echo "Built native desktop binary: ${OUT_BIN}"
