#!/usr/bin/env bash
# Both Android workflows run on Linux x86_64.
set -euo pipefail

for ndk in "${ANDROID_NDK_LATEST_HOME:-}" "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}"; do
  [[ -n "$ndk" ]] || continue
  tools="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
  if [[ ! -s "$ndk/source.properties" ]]; then
    echo "::warning::Skipping incomplete Android NDK at $ndk (missing source.properties)"
    continue
  fi
  for tool in clang llvm-ar llvm-readelf; do
    if [[ ! -x "$tools/$tool" ]]; then
      echo "::warning::Skipping incomplete Android NDK at $ndk (missing $tool)"
      continue 2
    fi
  done
  echo "Using Android NDK at $ndk"
  printf 'ANDROID_NDK_HOME=%s\nANDROID_NDK_ROOT=%s\n' "$ndk" "$ndk" >> "$GITHUB_ENV"
  exit 0
done

echo "::error::No complete Linux Android NDK found. Check ANDROID_NDK_LATEST_HOME, ANDROID_NDK_HOME and ANDROID_NDK_ROOT on the runner."
exit 1
