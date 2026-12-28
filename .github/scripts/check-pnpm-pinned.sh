#!/usr/bin/env bash
# Run right after pnpm/action-setup. The action installs pnpm from its own
# committed lockfile and creates $PNPM_HOME/bin only when it then updates itself
# to another version, which nothing in this repository would have checked.
set -euo pipefail

if [[ -z ${PNPM_HOME:-} ]]; then
  echo "::error::PNPM_HOME is not set; run this after pnpm/action-setup" >&2
  exit 1
fi
if [[ -e $PNPM_HOME/bin ]]; then
  echo "::error::pnpm updated itself; packageManager in crates/exarch-node/package.json must name the version the pinned pnpm/action-setup ships" >&2
  exit 1
fi
