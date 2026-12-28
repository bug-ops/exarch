#!/usr/bin/env bash
# Puts the built addons into the npm package, packs it and gates the tarball.
# Usage: release-pack-npm.sh <downloaded-bindings-dir>
# Appends `tarball=<path>` to $GITHUB_OUTPUT when it is set.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <downloaded-bindings-dir>" >&2
  exit 2
fi
bindings=$(cd "$1" && pwd)

cd "$(dirname "$0")/../../crates/exarch-node"
for platform_dir in "$bindings"/bindings-*; do
  cp -v "$platform_dir"/*.node .
done
cp -v "$bindings/bindings-linux-x86_64/index.d.ts" .
ls -lh ./*.node index.js index.d.ts

pack_dir=$(mktemp -d)
pnpm pack --pack-destination "$pack_dir"
tarball=$(ls "$pack_dir"/*.tgz)
node scripts/check-package.mjs "$tarball"
echo "tarball=$tarball" >>"${GITHUB_OUTPUT:-/dev/null}"
