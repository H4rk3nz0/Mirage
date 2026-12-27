#!/usr/bin/env bash
# Build local release archives into ./dist/. Linux and Windows use cross
# (Docker/Podman); macOS clients and the host GUI use Cargo. The client
# includes TUN support by default; enable it at runtime with tun_enabled.
# Skip unavailable builders, but return failure for any attempted target
# that fails. Each archive is replaced only after a complete successful build.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(awk '
  /^\[/ { workspace = /^\[workspace\.package\][[:space:]]*$/ }
  workspace && /^version[[:space:]]*=[[:space:]]*"/ { split($0, parts, "\""); print parts[2]; exit }
' Cargo.toml)"
if [[ ! "$VERSION" =~ ^[0-9][0-9A-Za-z.+-]*$ ]]; then
  echo "Cannot read workspace.package.version from Cargo.toml" >&2
  exit 1
fi

# Refresh local workspace versions once before cross builds read the lockfile.
cargo tree --workspace --depth 0
DIST=dist
mkdir -p "$DIST"
stage=$(mktemp -d "$DIST/.mirage-build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
if ! command -v docker >/dev/null 2>&1; then
  export CROSS_CONTAINER_ENGINE="${CROSS_CONTAINER_ENGINE:-podman}"
fi

TARGETS=(
  "x86_64-unknown-linux-musl        both    cross"
  "aarch64-unknown-linux-musl       both    cross"
  "armv7-unknown-linux-musleabihf   both    cross"
  "x86_64-pc-windows-gnu            client  cross"
  "x86_64-apple-darwin              client  cargo"
  "aarch64-apple-darwin             client  cargo"
)
host=$(rustc -vV | sed -n 's/^host: //p')
host=${host%$'\r'}
[[ -n "$host" ]] || { echo "Cannot identify rustc host" >&2; exit 1; }
case "$host" in
  *-linux-gnu*|*-apple-darwin|*-windows-*) TARGETS+=("$host gui cargo") ;;
  *) echo "SKIP desktop GUI - unsupported host $host" ;;
esac

bundle_wintun() {
  local target=$1 out=$2 arch
  local sha=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
  local zip="$stage/wintun.zip"
  local -a digest=(sha256sum)
  case "$target" in
    x86_64-*) arch=amd64 ;;
    aarch64-*) arch=arm64 ;;
    i686-*) arch=x86 ;;
    *) echo "Unknown Wintun architecture for $target" >&2; return 1 ;;
  esac
  if ! command -v sha256sum >/dev/null 2>&1; then digest=(shasum -a 256); fi
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 \
    https://www.wintun.net/builds/wintun-0.14.1.zip -o "$zip" || return 1
  echo "$sha  $zip" | "${digest[@]}" -c - || return 1
  unzip -p "$zip" "wintun/bin/$arch/wintun.dll" > "$out/wintun.dll" || return 1
  [[ -s "$out/wintun.dll" ]]
}

build_target() {
  local target=$1 role=$2 builder=$3
  local base="mirage-$VERSION-$target" ext="" suffix=tar.gz bin
  local src="${CARGO_TARGET_DIR:-target}/$target/release"
  local -a bins=(mirage-client)
  local -a args=(build --release --locked --target "$target" -p mirage-client)
  case "$role" in
    both)
      args+=(-p mirage-bridge)
      bins+=(mirage-bridge mirage-keygen mirage-publish mirage-setup)
      ;;
    gui)
      args+=(-p mirage-client-gui)
      bins+=(mirage-client-gui)
      base+="-gui"
      ;;
  esac
  if [[ -n "${CLIENT_FEATURES:-}" && "$CLIENT_FEATURES" != tun ]]; then
    args+=(--features "$CLIENT_FEATURES")
  fi
  for bin in "${bins[@]}"; do args+=(--bin "$bin"); done
  if [[ "$builder" == cargo && "$target" != "$host" ]]; then
    rustup target add "$target" || return 1
  fi
  "$builder" "${args[@]}" || return 1

  local out="$stage/$base"
  mkdir "$out" || return 1
  if [[ "$target" == *-windows-* ]]; then ext=.exe; suffix=zip; fi
  for bin in "${bins[@]}"; do
    if [[ ! -f "$src/$bin$ext" || ! -s "$src/$bin$ext" ]]; then
      echo "Missing or empty binary: $src/$bin$ext" >&2
      return 1
    fi
    cp "$src/$bin$ext" "$out/" || return 1
  done
  if [[ "$suffix" == zip ]]; then
    bundle_wintun "$target" "$out" || return 1
    (cd "$stage" && zip -qr "$base.zip" "$base") || return 1
  else
    tar -czf "$stage/$base.tar.gz" -C "$stage" "$base" || return 1
  fi
  [[ -s "$stage/$base.$suffix" ]] || return 1
  mv -f "$stage/$base.$suffix" "$DIST/" || return 1
  echo "   -> $DIST/$base.$suffix"
}

built=0
failed=0
for row in "${TARGETS[@]}"; do
  read -r target role builder <<<"$row"
  if [[ "$target" == *-apple-darwin && "$host" != *-apple-darwin ]]; then
    echo "SKIP $target - Apple targets build only on macOS"
    continue
  fi
  if ! command -v "$builder" >/dev/null 2>&1; then
    echo "SKIP $target - '$builder' not found"
    continue
  fi
  echo "==> building $target ($role)"
  if build_target "$target" "$role" "$builder"; then
    built=$((built + 1))
  else
    echo "FAILED $target ($role) - no new archive published" >&2
    failed=$((failed + 1))
  fi
done

echo "Published $built archive(s) in ./$DIST/; $failed build(s) failed."
if (( failed || !built )); then exit 1; fi
