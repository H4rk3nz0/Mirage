# Offline mobile kit checks

Use the source checkout that produced the kit, including matching line endings.
Run commands from the repository root. The archive checker uses Python 3.9+
and the standard library. It reads archives without extracting or running them.

## Before packaging

On the Android build host with the Linux NDK selected in `ANDROID_NDK_HOME`,
check each shared library's ELF class, machine, type and two public JNI exports.

```sh
for abi in arm64-v8a armeabi-v7a x86_64; do
  bash .github/scripts/check_mobile_artifact.sh android "$abi" \
    "jniLibs/$abi/libmirage_mobile_ffi.so" || exit 1
done
```

On the iOS build host with Xcode, check the device and simulator headers
against `bindings/ios/mirage.h`, run the SDK-specific C syntax checks and
verify the five defined C exports in each static library.

```sh
bash .github/scripts/check_mobile_artifact.sh ios Mirage.xcframework
```

## After packaging

Set `TAG` to the build tag. Run the corresponding command while the files
checked above are still in place. Keep the archive and those files unchanged
during verification.

```sh
python3 .github/scripts/check_mobile_contract.py android "mirage-${TAG}-android.tar.gz" --checked-root .
python3 .github/scripts/check_mobile_contract.py ios "mirage-${TAG}-ios-xcframework.zip" --checked-root .
```

The checker reuses the release manifest and archive integrity checks. It
compares the packaged Kotlin or Swift files, iOS headers and integration
guide byte for byte with this checkout. It checks that the XCFramework's
XML or binary plist identifies exactly one arm64 iOS device library and one
arm64 iOS simulator library with the expected paths and platform variants.

`--checked-root` points to the parent of the original `jniLibs` or
`Mirage.xcframework` directory. Each packaged library must match its original
SHA-256 digest at the same relative path. This catches changes and swapped
libraries during packaging. Omitting the option allows an archive-only review
on another host and explicitly leaves native library bytes unchecked.

## Local regression tests

```sh
python3 -m unittest discover -s .github/scripts -p test_mobile_contract.py -v
```

These tests use temporary archives and placeholder libraries. The separate
mobile tests in `test_build_health.py` use stub SDK commands. Native export
evidence requires actual build-host checks. Plist validation alone cannot
identify a Mach-O binary's target platform. Signing, installation, device
operation and store acceptance require separate evidence.

## Packet callbacks on the build host

Run the Rust tests with the locked dependencies available locally.

```sh
cargo test --locked --offline -p mirage-mobile-ffi packet_flow
```

The fixture connects a two-packet queue to the same outbound callback
task that the mobile host uses. Each round fills the queue, rejects a
third packet, reads the two accepted packets in order and checks the
reply bytes. The tests run four rounds per shutdown path.

One path stops the runtime directly. The other cancels the task while
the device is open, waits for it to finish and checks that further sends
fail. Both require the callback channel to be empty and disconnected
after stop. A five-second deadline bounds delivery and cancellation.

The test device runs in memory. These checks leave client construction,
the JNI and C entry points, OS routing, background transitions and host
callbacks that block on application code untested.
