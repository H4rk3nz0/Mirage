# Platform checks and recovery

This matrix records evidence available on 27 December 2026 for the
0.2.0-alpha.3 engineering previews. An empty hardware test record remains
pending even when a package, fixture or cross-build passes.

| Platform and build | Functional evidence | Upgrade and recovery | Still required |
|---|---|---|---|
| Windows x64, build 29648, portable previews 3 and 4 | Matched GUI and daemon version commands, local validation, rejected malformed files | Rehearsed both directions using four synthetic configs and one saved profile. Mixed GUI rejected. Failed replacement restored prior files. | Interactive import and first launch, native clipboard, high contrast, installer and removal |
| Windows x64, build 29648, preview 5 | Compiled desktop keyboard tests, 18 synthetic frames at 100% or 200%, local CLI, file checks and supervision | See the redacted portable upgrade report beside the preview. Each reader and writer combination has a separate row. | Native access checks, packaging and device-dependent operations |
| Windows x64, build 29648, preview 8 | Synthetic first launch and profile import through Slint callbacks, offline CLI, portable ZIP and local MSI inspection | Portable 5 to 8 to 5 including failed replacement, read-only file and Windows permissions. MSI action order checked in the database. | Native install, interrupted upgrade, uninstall and repair across users, interactive GUI, clipboard and driver tests |
| Windows x64, build 29648, [preview 10](measurements/desktop-10.json) | 54 GUI tests passed, 18 render matches, four unchanged command-line binaries, local MSI and shortcut ownership checks | Two identical portable 8 to 10 to 8 runs, with a failed replacement included in each. Both retained synthetic files and their permissions. | Process-wide counts still drift. Native launch, clipboard, installer, cross-user repair and driver checks remain pending. |
| Windows x64, build 29648, [preview 13](measurements/desktop-13.json) | All five programs rebuilt. 59 GUI tests passed. All 18 software renders matched preview 10. MSI payload and shortcut ownership checks passed. | Two identical runs upgraded 10 to 13 and restored 10. Both recovered from a failed replacement and retained the synthetic files and permissions. | The earlier worker still failed the process-wide check. Native installation, interactive launch, clipboard, cross-user repair and drivers remain untested. |
| Windows x64, build 29648, [preview 14](measurements/desktop-14.json) | The setup wizard rendered correctly in Command Prompt with virtual terminal processing off and on. Redirected prompts were plain text. | Both runs upgraded 13 to 14, rejected the old wizard in the new package and restored 13 with the synthetic files and permissions intact. | Native installation, interactive desktop use, system clipboard, repair and drivers |
| Windows x64, build 29648, [preview 16](measurements/desktop-16.json) | File profile recovery and late reader checks passed. All 18 headless renders matched preview 13. | Two 14 to 16 portable rehearsals checked a failed replacement, successful upgrade, rollback, file contents and permissions. | See the [process counts](supervisor-observation.md#desktop-reader-ownership). Interactive installation, clipboard, driver and repair checks remain pending. |
| Linux CLI, x86-64 musl, [preview 14](measurements/linux-14.json) | Cross-compiled all five programs on Windows. Each file has an executable ELF64 entry point and requires no dynamic loader or shared library. | Pending | Native launch, configuration checks, replacement and removal |
| Linux CLI, x86-64 musl, [previews 14 and 16](linux-cli-checks.md), Alpine 3.23.8 under QEMU | All five help commands and four version commands passed. Both wizards cancelled at the address prompt with plain output and empty working directories. | Two diskless boots per archive. Each pair of reports matched. | Physical host, interactive terminal, configuration checks, replacement and removal |
| Linux desktop, x86-64 | Synthetic tar payload tests only | Pending | AppImage, Debian package, user directories, desktop permissions, replacement and removal |
| macOS, x86-64 and arm64 | Synthetic tar payload tests for each target | Pending | Mount, copy, launch, privacy permissions, profile restore and removal on each architecture |
| Android, arm64-v8a, armeabi-v7a and x86_64 | Synthetic ABI, JNI and kit tests on Windows | Pending | NDK-built libraries, host app, suspend/resume and repeated shutdown |
| iOS, arm64 device and simulator | Synthetic slice, header, export and archive checks on Windows | Pending | Xcode-built slices, simulator and device host apps, callback shutdown |
| Constrained Linux ARM host | No board run | Pending | Record board model, RAM, OS and build, cold start, idle and peak memory and sustainable stream count |

## Check Command Prompt output

If you see `←[38;5;` in the menu, run `set NO_COLOR=1` in the same
Command Prompt window and restart the wizard. Preview 14 checks the
console output mode before printing colour codes. It leaves the mode
alone. Redirected output, `TERM=dumb` and `NO_COLOR` also select plain text.

Run this check from the source directory with a trusted local build.
Use an absolute path to the executable.

```powershell
$setup = (Resolve-Path .\target\release\mirage-setup.exe).Path
python -I -B tools/console_smoke.py $setup
python -I -B tools/console_smoke.py --direct $setup
```

Each command opens two hidden consoles, one with virtual terminal
processing off and one with it on. The test reads the menu, chooses
option 1 and closes input at the address prompt. The wizard exits with
code 1 on cancellation. The test returns 0 if the prompts are readable,
the mode is correct and the temporary directories remain empty.

The [direct run](measurements/console-15-windows.json) also checks that
the wizard leaves the console mode unchanged on exit. On Windows build
29648, `cmd.exe /d /q /v:off /c exit /b 1` enabled virtual terminal
processing on exit even without the wizard. The shell test therefore
checks the mode while the menu is on screen.

Preview 13 printed escape codes when processing was off. Preview 14
passed twice in each mode. The Windows build now reads the mode through
`winapi-util` 0.1.11, already present in the lockfile. Reverting the
wizard to preview 13 restores the old behaviour.

## Rehearse the portable Windows upgrade

Use Python 3.11 or later from the source root. Use only trusted packages.
The rehearsal executes extracted programs and checks the supplied file
digests before starting them. The previous package digests for previews
3 through 5 are pinned in the script. Supply later digests independently
from the preview notes. A digest alone cannot identify the publisher.

```powershell
python tools/rehearse_desktop_upgrade.py ..\Mirage-milestone-5-windows-x64.zip ..\Mirage-milestone-8-windows-x64.zip --candidate-sha256 $candidateDigest
python tools/rehearse_desktop_upgrade.py ..\Mirage-milestone-8-windows-x64.zip ..\Mirage-milestone-10-windows-x64.zip --previous-sha256 $preview8Digest --candidate-sha256 $preview10Digest
python tools/rehearse_desktop_upgrade.py ..\Mirage-milestone-10-windows-x64.zip ..\Mirage-milestone-13-windows-x64.zip --previous-sha256 $preview10Digest --candidate-sha256 $preview13Digest
python tools/rehearse_desktop_upgrade.py ..\Mirage-milestone-13-windows-x64.zip ..\Mirage-milestone-14-windows-x64.zip --previous-sha256 $preview13Digest --candidate-sha256 $preview14Digest
python tools/rehearse_desktop_upgrade.py ..\Mirage-milestone-14-windows-x64.zip ..\Mirage-milestone-16-windows-x64.zip --previous-sha256 $preview14Digest --candidate-sha256 $preview16Digest
```

To verify the archived evidence without launching any preview, run
`python .github/scripts/check_portable_evidence.py`. The check links
the earlier compatibility results to the client and bridge binaries,
then compares package identities and all reader, writer and recovery
rows for previews 4, 5, 8, 10, 13, 14 and 16. Checkpoint 9 changed the lockfile.
Preview 10 rebuilt the GUI and carried over the four other programs
unchanged. Preview 13 rebuilt the entire set with [path remapping](build-provenance.md#portable-preview-13).
Preview 14 replaced only the wizard. The rehearsal swaps that executable
to simulate an incomplete upgrade when the GUI is unchanged. Preview 16
updates both the desktop and the wizard. The mixed package check replaces
the new GUI with the old one before verifying the staged folder.
The checker matches the 18 screen digests across previews 10, 13 and 16 and
checks the [new CLI results](version-compatibility.md#preview-13) against
the historical cases. It also verifies the recorded causes of all five
earlier supervisor failures. A successful evidence check means the
records agree. The process counts still failed the stability test.

The rehearsal stages and restores the portable directories under a fresh
temporary root. It checks each archive member, the two daemon versions and
the GUI version, then validates files generated by each build with each
reader. Good pairs must agree, malformed files must fail, and rollback
must preserve the prior reports, profile and configuration bytes. Failure
returns a fixed diagnostic. The JSON output contains result codes, hashes,
counts and build labels. The synthetic profile check covers bytes on disk.
The report also covers file modes, Windows attributes, owner, group and
discretionary access control lists. The test compares descriptors in memory
and records only the outcome. A read-only client file stays read-only.
At each checkpoint the CLI rejects an unsupported invite and the script
checks the two app folders and working directory for an unexpected Wintun
DLL. Effective account access and installed drivers are separate checks.

For a real rollback, close the preview and put the previous bundle back as
a unit. Keep the original configuration and profile store. Run the prior
offline checks before starting a session. If the new build requires a change,
use the [migration preview](configuration.md#preview-a-configuration-migration)
on a working copy. Never overwrite an original signed configuration in place.

## Check profile recovery

Run the test from the source root with the normal GUI build dependencies.

```sh
cargo test --locked -p mirage-client-gui profile_rehearsal::profile_import_and_recovery -- --exact
cargo test --locked -p mirage-client-gui previews::keyboard::keyboard_recovers_the_full_profile_name_at_double_scale -- --exact
```

A child test process redirects its profile directories to a new temporary
home. It runs production callbacks with a headless Slint window, beginning
with an empty picker. It imports a 0.1.8-alpha.1 format file profile,
selects Keep existing by keyboard, then replaces the saved row. It checks
that malformed data and a newer field in a different row block edits and
leave the file, last visible row and draft intact. It restores the saved
bytes, removes the profile and recovers the old store. The two synthetic
files are placeholders. No client process starts.

The rehearsal also replaces the file while confirmation is open. Two
rows now have the same name. Attempts to replace, remove or edit one
leave the file, picker and draft intact. Restoring the original file
lets the user retry the pending replacement.

The keyboard test opens twelve profiles with a long common prefix on a
420 × 550 logical viewport at twice that physical resolution. It scrolls
to the final Edit action, verifies the complete name and path, then types
into the focused field. Native focus, system scaling and translated
controls still require a desktop session.

Saving a profile rewrites the list. Previous readers ignored unfamiliar
fields and could erase them from unrelated rows. Preview 8 refuses to load
the list if it cannot preserve all fields. If this happens, keep the
original file, use the app that saved it or restore a known good backup.
Avoid editing a newer store with an older app. A one-off configuration
file remains independent of the saved list.

## Inspect a Windows installer

Use trusted local builds, Python 3.11 or later and WiX v3. Follow the
Windows GUI job in `.github/workflows/release.yml` through the Light step
in a fresh build directory. Keep the original executables and verified
Wintun DLL together under `$src`. Use the actual release archive and MSI
paths for `$zip` and `$msi`. The numeric MSI version below is specific to
`0.2.0-alpha.3`.

```powershell
python .github/scripts/check_desktop_archive.py x86_64-pc-windows-msvc $zip --checked-root $src
python .github/scripts/check_desktop_msi.py $msi --version 0.2.3 --checked-root $src --dark "$wix\dark.exe"
```

The ZIP here is the three-file release layout. Use the portable rehearsal
above for the eleven-file engineering previews. The archive check runs on
Linux and macOS tarballs too. It compares against the supplied target's
original files, so the build job still owns architecture selection.

The MSI check reads the database without installing the product. It
verifies the upgrade range, downgrade guard, install directory, components,
shortcut, file IDs, sizes and action order. The shortcut component must
own the sole registry row. Its key path must identify the integer
`installed=1` under `HKCU\Software\Mirage`. The file components cannot
claim this marker. WiX extracts the embedded
cabinet into a temporary folder for SHA-256 comparison. In a scratch copy
of the originals, change one byte of the GUI without changing its length.
Both checks must fail. Never run the altered copy.

The [WiX upgrade schedule](https://docs.firegiant.com/wix3/xsd/wix/majorupgrade/)
places removal after transaction initialization so installation failure
can roll back the old product. Windows Installer removes the shortcut.
No explicit cleanup targets the shared Programs folder. The existing
per-user shortcut marker still needs multi-user repair and removal tests.
Check an actual upgrade between distinct MSI versions on a disposable
system with rollback enabled. A database check cannot establish that
recovery works on that system.

## Native acceptance record

For each target, record the test date, OS build, architecture, build identity,
installation method and privilege level. Use disposable synthetic data.
Keep driver-free and driver-dependent results separate.

1. Install in a clean user account. Confirm the GUI and client versions.
   Import a synthetic file and check it offline. Verify bad input is
   actionable and leaves the previous profile usable.
2. Test Tab, Shift+Tab, Enter, Space and Escape, focus after scrolling,
   system high contrast, 200% display scale and long labels. Use the native
   clipboard check only on a disposable desktop. It overwrites the clipboard.
3. Start and stop the local fixture, cancel a pending check, replace the
   package and simulate failure. Compare profile bytes and access permissions
   before and after rollback. Confirm removal leaves only the expected files.
4. On mobile, run the [kit checks](mobile-contract.md), then separately
   test the host app. Record starts, stops, background transitions, callbacks
   after shutdown and surviving tasks. Keep device and simulator results apart.

Retain the failure count and the exact failed step. Do not include operator
addresses, local paths, profile names, invitations or credentials in the record.
