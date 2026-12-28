#!/usr/bin/env bash
# Fails when an ELF file needs a glibc newer than the release baseline.
# Usage: check-glibc-floor.sh <max-version> <file>...
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <max-version> <file>..." >&2
  exit 2
fi
max=$1
shift

status=0
for file in "$@"; do
  # The version needs are what the dynamic loader enforces; readelf reads every architecture.
  sections=$(readelf --version-info --wide "$file")
  needed=$(grep -oE 'Name: GLIBC_[A-Za-z0-9_.]+' <<<"$sections" | sed 's/^Name: GLIBC_//' | sort -uV) || true
  if [[ -z $needed ]]; then
    echo "::error::$file: no glibc version requirement was read" >&2
    status=1
    continue
  fi
  highest=$(tail -n1 <<<"$needed")
  # A non-numeric requirement such as GLIBC_ABI_DT_RELR comes from a newer glibc.
  if grep -qvE '^[0-9.]+$' <<<"$needed" || [[ $(printf '%s\n' "$highest" "$max" | sort -V | tail -n1) != "$max" ]]; then
    echo "::error::$file needs GLIBC_$(tr '\n' ' ' <<<"$needed")(baseline $max)" >&2
    status=1
  else
    echo "$file: needs at most GLIBC_$highest (baseline $max)"
  fi
done
exit "$status"
