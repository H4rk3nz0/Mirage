#!/usr/bin/env bash
# Check the libraries the app will actually consume, before uploading a kit.
set -euo pipefail
export LC_ALL=C

fail() {
  echo "::error::$*" >&2
  exit 1
}

case "${1:-}" in
  android)
    abi=${2:?missing Android ABI}
    library=${3:?missing Android shared library}
    [[ -s "$library" ]] || fail "Missing or empty Android library: $library"
    case "$abi" in
      arm64-v8a) class=ELF64; machine=AArch64 ;;
      armeabi-v7a) class=ELF32; machine=ARM ;;
      x86_64) class=ELF64; machine="Advanced Micro Devices X86-64" ;;
      *) fail "Unknown Android ABI: $abi" ;;
    esac
    readelf="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
    info=$("$readelf" -h --dyn-syms --wide "$library") || fail "Cannot inspect $library"
    if ! grep -Eq "^[[:space:]]*Class:[[:space:]]+${class}[[:space:]]*$" <<<"$info" ||
       ! grep -Eq "^[[:space:]]*Machine:[[:space:]]+${machine}[[:space:]]*$" <<<"$info" ||
       ! grep -Eq '^[[:space:]]*Type:[[:space:]]+DYN[[:space:]]' <<<"$info"; then
      fail "$library is not a shared library for $abi"
    fi
    # Only defined, public JNI functions in the dynamic symbol table count.
    exports=$(awk '$4 == "FUNC" && $5 == "GLOBAL" && $6 == "DEFAULT" && $7 ~ /^[0-9]+$/ {print $8}' <<<"$info")
    for method in nativeStart nativeStop; do
      symbol="Java_dev_mirage_vpn_MirageVpn_$method"
      grep -Eq "^$symbol(@@[^ ]+)?$" <<<"$exports" ||
        fail "$library does not export $symbol"
    done
    ;;
  ios)
    framework=${2:?missing XCFramework directory}
    [[ -s "$framework/Info.plist" ]] || fail "Missing or empty $framework/Info.plist"
    for slice in ios-arm64 ios-arm64-simulator; do
      library="$framework/$slice/libmirage_mobile_ffi.a"
      header="$framework/$slice/Headers/mirage.h"
      [[ -s "$library" ]] || fail "Missing or empty iOS library: $library"
      [[ -s "$header" ]] || fail "Missing or empty iOS header: $header"
      cmp bindings/ios/mirage.h "$header" || fail "Missing or outdated header: $header"
      sdk=iphoneos
      if [[ "$slice" == *-simulator ]]; then sdk=iphonesimulator; fi
      xcrun --sdk "$sdk" clang -x c -std=c11 -fsyntax-only "$header"
      # Darwin prefixes C symbols with _. Ignore undefined references.
      exports=$(xcrun nm -gU "$library" | awk '/ _mirage_vpn_/ {print $NF}') ||
        fail "Cannot inspect $library"
      for name in start_packet_flow start_fd push_packet stop version; do
        grep -Fxq "_mirage_vpn_$name" <<<"$exports" ||
          fail "$library does not export mirage_vpn_$name"
      done
    done
    ;;
  *) fail "Expected android ABI LIBRARY or ios XCFRAMEWORK" ;;
esac
