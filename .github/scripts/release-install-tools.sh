#!/usr/bin/env bash
# Installs the hash-pinned wheel and cross-compilation tools of the uv
# dependency group `release` into the Python on PATH.
set -euo pipefail

cd "$(dirname "$0")/../../crates/exarch-python"
requirements=$(mktemp)
uv export --locked --no-emit-project --only-group release -o "$requirements"
uv pip install --system --require-hashes --no-build -r "$requirements"
