#!/usr/bin/env bash
# Publishes the GitHub release of a tag with exactly the given assets. A
# published release may be immutable, so it stays a draft until every asset is
# attached, and a rerun leaves a published one untouched and only checks it.
# Nothing is ever deleted.
# Usage: release-publish-github.sh <tag> <title> <notes-file> <asset>...
# Needs GH_TOKEN and GH_REPO.
set -euo pipefail

if [[ $# -lt 4 ]]; then
  echo "usage: $0 <tag> <title> <notes-file> <asset>..." >&2
  exit 2
fi
tag=$1
title=$2
notes=$3
shift 3
assets=("$@")

verify_assets() {
  local expected actual
  expected=$(printf '%s\n' "${assets[@]##*/}" | LC_ALL=C sort)
  actual=$(gh release view "$tag" --json assets --jq '.assets[].name' | LC_ALL=C sort)
  if [[ $expected != "$actual" ]]; then
    echo "::error::release $tag does not hold the expected assets; missing (<) and unexpected (>) names follow" >&2
    diff <(echo "$expected") <(echo "$actual") | grep '^[<>]' >&2 || true
    exit 1
  fi
}

# The list endpoint, unlike releases/tags/<tag>, returns drafts too.
state=$(TAG=$tag gh api --paginate "repos/$GH_REPO/releases?per_page=100" \
  --jq '.[] | select(.tag_name == env.TAG) | .draft')
case "$state" in
  "")
    gh release create "$tag" --verify-tag --draft --title "$title" --notes-file "$notes"
    ;;
  true) ;;
  false)
    verify_assets
    echo "release $tag is already published with the expected assets"
    exit 0
    ;;
  *)
    echo "::error::more than one release exists for $tag; delete the stray drafts" >&2
    exit 1
    ;;
esac

gh release upload "$tag" --clobber "${assets[@]}"
gh release edit "$tag" --title "$title" --notes-file "$notes"
verify_assets
gh release edit "$tag" --verify-tag --draft=false
