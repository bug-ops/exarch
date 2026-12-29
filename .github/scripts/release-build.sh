#!/usr/bin/env bash
# Builds one kind of release artifact for one target. release-build.yml runs it
# for a release and for the pull request dry run; on Linux it also runs in a
# container, to check a build before a tag.
# Every artifact embeds its dependency list (cargo-auditable) and has no
# build-machine paths (trim-paths).
# Usage: release-build.sh <cli|node|wheels> <target>
#   wheels: PYTHON_314T and PYTHON_315T may name the free-threaded interpreters;
#           MUSL_IMAGE builds the musllinux wheels inside that image.
set -euo pipefail

# The oldest glibc the Linux gnu artifacts run on (RHEL 8, Debian 11, Ubuntu 20.04).
GLIBC_FLOOR=2.28

if [[ $# -ne 2 || ! $1 =~ ^(cli|node|wheels)$ ]]; then
  echo "usage: $0 <cli|node|wheels> <target>" >&2
  exit 2
fi
kind=$1
target=$2

root=$(cd "$(dirname "$0")/../.." && pwd)
check_floor="$root/.github/scripts/check-glibc-floor.sh"

# The target as cargo-zigbuild takes it: a gnu target carries the baseline.
zig_target() {
  case "$target" in
    *-linux-gnu) echo "$target.$GLIBC_FLOOR" ;;
    *) echo "$target" ;;
  esac
}

# napi would otherwise run an unpinned `cargo install cargo-zigbuild`.
require_zigbuild() {
  command -v cargo-zigbuild >/dev/null || {
    echo "error: cargo-zigbuild is not installed (uv dependency group 'release')" >&2
    exit 1
  }
}

# maturin and napi cannot run `cargo auditable`, so this sets what it sets before
# calling Cargo. CARGO_AUDITABLE_ORIG_ARGS is internal to cargo-auditable: keep
# its version pinned in release-build.yml; check_dependency_list proves the result.
export_release_env() {
  local name=cargo-auditable wrapper
  if [[ ${OS:-} == Windows_NT ]]; then name=cargo-auditable.exe; fi
  wrapper=$(command -v "$name") || {
    echo "error: cargo-auditable is not installed" >&2
    exit 1
  }
  if [[ ${OS:-} == Windows_NT ]]; then wrapper=$(cygpath -w "$wrapper"); fi
  export RUSTC_WORKSPACE_WRAPPER=$wrapper
  export CARGO_AUDITABLE_ORIG_ARGS='{"offline":false,"locked":false,"frozen":false,"config":[]}'
  # Needs Cargo 1.101; Cargo 1.100, the MSRV, rejects the variable.
  export CARGO_PROFILE_RELEASE_TRIM_PATHS=object
}

check_dependency_list() {
  local python
  python=$(command -v python || command -v python3)
  "$python" "$root/.github/scripts/check-dependency-list.py" "$@"
}

# The file napi writes for the target.
addon_name() {
  local arch=x64
  if [[ $target == aarch64-* ]]; then arch=arm64; fi
  case "$target" in
    *-linux-gnu) echo "exarch-rs.linux-$arch-gnu.node" ;;
    *-linux-musl) echo "exarch-rs.linux-$arch-musl.node" ;;
    *-apple-darwin) echo "exarch-rs.darwin-$arch.node" ;;
    *-windows-msvc) echo "exarch-rs.win32-$arch-msvc.node" ;;
    *)
      echo "error: no addon name for $target" >&2
      return 1
      ;;
  esac
}

build_cli() {
  cd "$root"
  if [[ $target == *-linux-* ]]; then
    require_zigbuild
    cargo zigbuild -p exarch-cli --release --target "$(zig_target)"
  else
    cargo build -p exarch-cli --release --target "$target"
  fi
  local binary="target/$target/release/exarch"
  if [[ $target == *-windows-* ]]; then binary+=.exe; fi
  check_dependency_list "$binary"
  if [[ $target == *-linux-gnu ]]; then
    "$check_floor" "$GLIBC_FLOOR" "$binary"
  fi
}

build_node() {
  cd "$root/crates/exarch-node"
  if [[ $target == *-linux-* ]]; then
    require_zigbuild
    pnpm run build --target "$(zig_target)" --cross-compile
  else
    pnpm run build --target "$target"
  fi
  local addon
  addon=$(addon_name)
  check_dependency_list "$addon"
  if [[ $target == *-linux-gnu ]]; then
    "$check_floor" "$GLIBC_FLOOR" "./$addon"
  fi
}

check_wheel_floor() {
  local wheel=$1 unpacked
  unpacked=$(mktemp -d)
  unzip -q "$wheel" '*.so' -d "$unpacked"
  find "$unpacked" -name '*.so' -exec "$check_floor" "$GLIBC_FLOOR" {} +
  rm -rf "$unpacked"
}

build_native_wheels() {
  local args=(--release --strip --out wheels --target "$target")
  if [[ $target == *-linux-gnu ]]; then
    args+=(--zig --compatibility "manylinux_${GLIBC_FLOOR/./_}")
  fi
  maturin build "${args[@]}" -i python3.11
  maturin build "${args[@]}" -i "${PYTHON_314T:-python3.14t}"
  maturin build "${args[@]}" -i "${PYTHON_315T:-python3.15t}" \
    --no-default-features --features pyo3/extension-module,abi3t
  check_dependency_list wheels/*.whl
  if [[ $target == *-linux-gnu ]]; then
    local wheel
    for wheel in wheels/*manylinux*_"${target%%-*}".whl; do
      check_wheel_floor "$wheel"
    done
  fi
}

# The image digest is the multi-arch index digest of the tag, resolved with
# `docker buildx imagetools inspect`. Dependabot does not update it; bump by hand.
# The host's cargo-auditable is mounted into the image: static on an x86_64 host,
# on an aarch64 host dynamically linked and in need of glibc 2.34 in the image.
build_musl_wheels() {
  local auditable_bin maturin_bin kind_of_bin requirements
  auditable_bin=$(readlink -f "$(command -v cargo-auditable)")
  maturin_bin=$(readlink -f "$(command -v maturin)")
  kind_of_bin=$(file "$maturin_bin")
  echo "$kind_of_bin"
  grep -Eq 'statically linked|static-pie linked' <<<"$kind_of_bin"
  requirements=$(mktemp)
  uv export --locked --no-emit-project --only-group release-musl -o "$requirements"
  docker run --rm \
    -e TARGET="$target" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e WORKSPACE="$root" \
    -e RUSTC_WORKSPACE_WRAPPER=/usr/local/bin/cargo-auditable \
    -e CARGO_AUDITABLE_ORIG_ARGS -e CARGO_PROFILE_RELEASE_TRIM_PATHS \
    -v "$auditable_bin:/usr/local/bin/cargo-auditable:ro" \
    -v "$root:$root" \
    -v "$maturin_bin:/usr/local/bin/maturin:ro" \
    -v "$requirements:/tmp/release-musl-requirements.txt:ro" \
    -w "$root/crates/exarch-python" \
    "$MUSL_IMAGE" bash -euo pipefail -c '
      fix_owner() {
        chown -R "$HOST_UID:$HOST_GID" "$WORKSPACE/target" "$WORKSPACE/crates/exarch-python/wheels" \
          || echo "warning: chown of build outputs failed" >&2
      }
      trap fix_owner EXIT
      rm -rf "$RUSTUP_HOME/toolchains"
      rustup toolchain install stable --profile minimal
      rustup default stable
      rustup target add "$TARGET"
      python3 -m pip install --user --require-hashes --only-binary :all: -r /tmp/release-musl-requirements.txt
      export PATH="$PATH:$HOME/.local/bin"
      args=(--release --strip --out wheels --target "$TARGET" --compatibility musllinux_1_2)
      maturin build "${args[@]}" -i python3.11
      maturin build "${args[@]}" -i python3.14t
      maturin build "${args[@]}" -i python3.15t --no-default-features --features pyo3/extension-module,abi3t
    '
  check_dependency_list wheels/*.whl
}

export_release_env

case "$kind" in
  cli) build_cli ;;
  node) build_node ;;
  wheels)
    cd "$root/crates/exarch-python"
    if [[ -n ${MUSL_IMAGE:-} ]]; then
      build_musl_wheels
    else
      build_native_wheels
    fi
    ;;
esac
