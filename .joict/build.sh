#!/usr/bin/env bash
# The same binaries as upstream's release workflow, versioned as our release.
set -euo pipefail
src=$(cd "$1" && pwd)
out=$(mkdir -p "$2" && cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
release="$(tr -d '[:space:]' < "$here/base")-joict$(tr -d '[:space:]' < "$here/patch-level")"
cd "$src"
ldflags="-s -w -X main.version=${release}"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} go build -trimpath -ldflags="$ldflags" -o "$out/ah-mcp-${target%/*}-${target#*/}" .
done
cp ah-mcp.service "$out/ah-mcp.service"
