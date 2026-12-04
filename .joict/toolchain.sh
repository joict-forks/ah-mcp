#!/usr/bin/env bash
# Go version from upstream's go.mod.
set -euo pipefail
echo "go=$(sed -n 's/^go \([0-9.]*\)$/\1/p' "$1/go.mod")"
