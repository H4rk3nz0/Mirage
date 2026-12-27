# Build provenance

Open **Record offline build provenance** in a successful [release workflow](../.github/workflows/release.yml) packaging job to see its JSON report. Each desktop job covers one Rust target. The Android and iOS reports group three ABI builds and two Apple slices respectively. The job log retains the report under the run's normal retention policy. The collector writes only to standard output. No report is added to the packages, [release inventory](release-inventory.md), checksum list or attestations.

Use this record to investigate differences between builds. Compare the commit, lockfile digest, tool versions and per-target inputs before comparing product hashes. Matching products with different archive hashes can warrant checking packaging tools, file order, timestamps and permissions. A single report cannot demonstrate reproducibility or establish who built a file.

## Fields and limits

| Schema 1 field | Evidence |
|---|---|
| `git_commit`, `cargo_lock_sha256` | The checkout's HEAD must match the release validation job. The digest covers the exact lockfile bytes in that checkout, including line endings. |
| `toolchain` | Rust release, compiler commit, host triple, LLVM and Cargo versions reported by the job's active tools after building. The collector assumes the same tools were on the build path. |
| `recipe` | The release commands request the locked release profile, Cargo defaults and no explicit features. A workflow test checks these declared inputs. |
| `targets` | A row per Rust triple. Each row records the observations below. |
| `mirage_feature_sets` | Distinct enabled feature lists from each Mirage package's target release binary and library fingerprints. `[[]]` means one observed configuration with no features. Dependencies can activate features. |
| `requested_native_links` | Deduplicated `rustc-link-lib` requests from target release build scripts. The report counts scanned outputs and omitted directives whose syntax falls outside the accepted library names and kinds. |
| `product_sha256` | Byte digests of the CLI or GUI executables, Android JNI libraries or iOS static libraries before archiving. |
| `platform` | Observed platform-specific inputs. Unavailable optional version or tool probes return `null`. |

Apple jobs query Xcode and the active macOS, device or simulator SDK. Android reads the selected NDK revision and probes cargo-ndk. Windows records the verified Wintun archive and DLL hashes, exported SDK and MSVC version numbers when available, and installed x64 SDK candidates under the standard Windows Kits directory. An installed candidate alone cannot identify the selected SDK.

Linux GUI jobs record host glibc and hashes for appimagetool and its runtime. Native musl records the installed musl development package version. ARM musl jobs hash the configured target C compiler if it resolves to an executable. The report does not cover every linker input, third-party crate feature, system library, compiler flag or installer tool. A link request alone cannot establish what ended up in an executable.

## Compare Windows desktop builds

Use a trusted, unchanged checkout, the pinned compiler, the x64 MSVC
environment and cached dependencies. Check the active SDK and compiler
before each run. Start with two unused Cargo target directories and
two unused product directories. Each product directory must contain
only the two executables. Keep the original files separate from any
installer, signing or driver packaging steps.

```powershell
$target = 'x86_64-pc-windows-msvc'
foreach ($run in 'first', 'second') {
    $cache = Join-Path $env:TEMP "mirage-cargo-$run"
    $pair = Join-Path $env:TEMP "mirage-products-$run"
    if ((Test-Path $cache) -or (Test-Path $pair)) { throw 'Use new folders' }
    cargo build --offline --locked --release --target $target --target-dir $cache -p mirage-client-gui -p mirage-client --bin mirage-client-gui --bin mirage-client -j 1
    if ($LASTEXITCODE) { throw 'Build failed' }
    New-Item -ItemType Directory -Path $pair | Out-Null
    foreach ($exe in 'mirage-client-gui.exe', 'mirage-client.exe') {
        Copy-Item -LiteralPath "$cache\$target\release\$exe" -Destination $pair
    }
}
python .github/scripts/compare_windows_products.py "$env:TEMP\mirage-products-first" "$env:TEMP\mirage-products-second"
```

Use Cargo's checked-in release profile for this comparison. Remove local
profile and Rust flag overrides from the build environment first. Record
any deviation alongside the results. The two inputs should have the same
source, lockfile and toolchain. The script reads the executables without
running them. It checks x64 header and section bounds, reports sizes and
SHA-256 values and counts all differing bytes, including unmatched tails.
It also counts differences outside the four-byte COFF timestamp field
when that field occurs at the same offset. A timestamp can carry a
linker-generated value. It is insufficient to date a build.

Exit 0 requires both file pairs to match exactly. Exit 1 means at least
one differs, even if the timestamp accounts for every changed byte.
Exit 2 means the inputs are invalid. The script rejects the same directory
twice and hard links to the same file. Check the build records to confirm
that the runs were independent. The digest covers the original file in full.

## Windows ZIP metadata

The [Windows ZIP writer](../.github/scripts/windows_archive.py) builds
both layouts from the release manifest. It sorts the flat member names,
sets the ZIP timestamp to midnight on 1 January 1980 and stores regular
file modes 0755 for programs and 0644 for the DLL. It uses DEFLATE level
9 and records the zlib runtime version. Compare identical input bytes
with the same Python and compression versions before attributing a ZIP
difference to its contents.

The writer compares every packed file to its build output and then links
the verified ZIP into place on the same volume. A pre-existing output is
preserved. The destination filesystem must support hard links. The
desktop workflow also runs its independent archive check. Existing MSI,
package inventory and attestation checks still apply.

Use a staging directory that contains the intended, verified Wintun DLL
and the original programs for the chosen layout. These commands create
new local ZIPs. They do not start the programs, load the DLL or upload files.

```powershell
python .github/scripts/windows_archive.py gui --checked-root $guiRoot --output desktop.zip
python .github/scripts/windows_archive.py cli --checked-root $cliRoot --output command-line.zip
```

## Recorded Windows comparison

The [checkpoint 12 report](measurements/windows-rebuilds.json) covers
two builds of the checkpoint 11 source archive. Each used its own
empty Cargo target directory. The archive digest identifies the local
source. A hosted commit and a publisher attestation remain unverified.
The packaging tests used Python 3.12.16, zlib 1.4 and PowerShell 7.7.0.

Both copies of each program had the same length and section offsets.
The client differed in the headers and `.rdata`. The GUI also differed
in `.text` and `.reloc`. The section hashes cover each section's raw bytes
on disk, including alignment padding. A difference count measures bytes
at matching offsets. It cannot tell how many source statements changed.

All four programs contained local build paths. Each GUI included a
reference to its own Cargo target directory. The report records presence
flags and section digests without storing private paths. The directory
strings explain some variation. They do not account for every difference.
Keep the original comparison binaries private.

Run these checks from the repository root to compare the saved product
records with the archive inputs and exercise the comparison tools.

```sh
python3 -B -m unittest discover -s .github/scripts -p "test_windows_*.py" -v
```

The tests check the saved measurements for consistency. Repeating the
binary comparison requires both sets of original executables or two
fresh builds of the same source.

## Portable preview 13

The five preview programs use the default features, release optimization,
16 codegen units, LTO off, incremental compilation off and no debug
symbols. The x64 MSVC linker received `/DEBUG:NONE` and `/Brepro`. This
profile differs from the clean release comparison above.

For a local build, set `$vendor` to the offline dependency directory and
`$out` to a new absolute Cargo target directory. Run from the workspace
root in a fresh PowerShell session with Rust 1.87.0, MSVC 14.52.36725
and Windows SDK 10.0.28000.0 available.

```powershell
$env:CARGO_INCREMENTAL = "0"
$env:CARGO_PROFILE_RELEASE_LTO = "off"
$env:CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "16"
$env:CARGO_PROFILE_RELEASE_DEBUG = "0"
$env:CARGO_TARGET_DIR = $out
$flags = @("-D", "warnings", "-C", "link-arg=/DEBUG:NONE", "-C", "link-arg=/Brepro")
$roots = @(@($env:USERPROFILE, "/build"), @($vendor, "/vendor"),
           @($out, "/out"), @((Get-Location).Path, "/src"))
foreach ($pair in $roots) {
    $flags += "--remap-path-prefix=$($pair[0])=$($pair[1])"
    $flags += "--remap-path-prefix=$($pair[0].Replace('\','/'))=$($pair[1])"
}
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
cargo build -j 2 --locked --offline --release --target x86_64-pc-windows-msvc -p mirage-client-gui -p mirage-client -p mirage-bridge --bin mirage-client-gui --bin mirage-client --bin mirage-bridge --bin mirage-setup --bin mirage-keygen
```

All five executables passed a byte check for the local user profile,
Windows user and temporary directories, and the build folder names.
The check ignored case, normalized path separators and removed NUL
bytes to catch common wide strings. It covers known path markers only.

### Repeat the five-program comparison

The [second Windows build](measurements/rebuild-13-windows.json) used
the same host, source, lockfile, compiler, SDK and preview settings.
Before comparing, the verifier matched all 673 source files to the
checkpoint 13 archive. The first target directory also held test builds.
The second started empty and used one Cargo job instead of two.
Rust ran out of memory compiling the GUI and Cargo returned 101.
The next attempt produced the GUI before the runner disconnected
during client compilation. No exit code survived that interruption.
Both retries reused completed dependencies in the same target directory
with the original settings.

To compare your own builds, repeat the command above with a fresh target
directory and `-j 1`. Recreate the path mappings for the new directory.
Copy just the five executables from each output to separate, empty
folders and run the comparison from checkpoint 14.

```powershell
python .github/scripts/compare_windows_products.py --portable $first $second
```

Exit 0 means all five pairs match exactly. Exit 1 reports differences.
Exit 2 means the inputs could not be compared. Without `--portable`
the checker expects only the GUI and client.

| Program | First size (bytes) | Second size (bytes) | Differing bytes | Outside COFF timestamp |
|---|---:|---:|---:|---:|
| `mirage-bridge.exe` | 22,499,840 | 22,499,840 | 0 | 0 |
| `mirage-client-gui.exe` | 13,649,920 | 13,649,920 | 1,836,175 | 1,836,171 |
| `mirage-client.exe` | 24,733,696 | 24,733,696 | 0 | 0 |
| `mirage-keygen.exe` | 864,768 | 864,768 | 0 | 0 |
| `mirage-setup.exe` | 843,264 | 843,264 | 0 | 0 |

The verifier repacked the five new executables with the original six
supporting files, entry order, permissions and timestamps. It used
DEFLATE level 8 with Python 3.12.16 and zlib 1.4. The ZIP differed
from preview 13.

Only the GUI differed. Repacking the second set with the original GUI
restored the exact preview ZIP. All four command-line programs matched
byte for byte, including their COFF timestamps.

Slint generated two different Rust files of 21,324,139 bytes each.
All 99 character entries had different glyph indices. Matching by
character and pixel size gave identical metrics and pixels for all
792 glyph records. This confirms an ordering difference before linking.
Other parts of the generated code could also affect the executable.

The checkpoint 14 evidence archive contains two offline checks. Pass
the first and second generated `app.rs` to `compare-slint.py`. To run
`repack.py`, supply the original portable ZIP, the directory with the
second set of programs and `rebuild-13-windows.json`, in that order.

This comparison covers one host and one preview profile. It leaves
the default release results above unchanged. The ZIP test holds
supporting files and metadata fixed. It cannot verify an installer,
a publisher or a build on a second machine.

## Offline checks

Run the fixture suite from the source root with Python 3.11 or newer.

```sh
python3 -B -m unittest discover -s .github/scripts -p test_build_provenance.py -v
```

The tests create placeholder products and simulate version probes. They require no Cargo build, SDK, network access or release credentials.

To inspect an existing clean packaging job locally, run the [collector](../.github/scripts/build_provenance.py) in the same checkout with the same tools and selected SDK, while the packaging inputs are still present. Supply the independently validated full commit ID and the matching job arguments.

```sh
python3 .github/scripts/build_provenance.py cli --commit "$EXPECTED_SHA" --target x86_64-unknown-linux-musl
```

Use `gui` for a desktop installer job. For `android` or `ios`, omit `--target` and retain all slices. The collector checks expected products, required toolchain fields and root package fingerprints. It reads Cargo 1.87's internal release records under `target/<triple>/release`. Recheck the parser when upgrading Cargo. Reused target directories can include stale features and link requests. Hosted jobs cache downloaded dependencies only. The report excludes raw build script text, command output, paths and environment dumps.
