# Linux x86-64 command-line checks

Previews 14 and 16 use the same client, bridge, key generator and publisher.
Preview 16 replaces `mirage-setup`. The [build record](measurements/linux-14.json)
covers the static ELF files. The [guest results](measurements/linux-guest-16.json)
cover two fresh boots per archive on 27 December 2026. Each pair of reports
matched exactly.

The Windows cross-build used Rust 1.87.0, Zig 0.13.0 and the locked
dependencies for `x86_64-unknown-linux-musl`. The release profile used
default features, 16 codegen units and no LTO. The tests used Python
3.12.16 and QEMU 11.2.0 with software emulation.

## Prepare the guest

On Windows x64, put verified copies of these files in a writable temporary
directory. Pass that directory as `--inputs`. The [runner](../tools/linux_guest.py)
checks the SHA-256 of the emulator executable, kernel and minirootfs.

| Path under `--inputs` | Source |
|---|---|
| `qemu/` | Extract the Windows x64 package `qemu-w64-setup-20261218.exe` here. Keep `qemu-system-x86_64.exe`, its DLLs and the `share/` directory together. |
| `boot/vmlinuz-virt` | Extract this file from `alpine-virt-3.23.8-x86_64.iso`. |
| `alpine.tar.gz` | Rename `alpine-minirootfs-3.23.8-x86_64.tar.gz` and leave it compressed. |

The runner builds an in-memory filesystem with BusyBox, the musl loader
and the supplied programs. The guest boots Linux `6.18.60-0-virt` with
512 MiB of RAM, no disk and no network adapter. Each boot has a 90-second
timeout.

## Repeat the checks

Run PowerShell from the source root. These commands assume that the
archives and prepared `guest` directory sit beside the source directory.
Use trusted copies of both previews. Check preview 16 first, then extract
its wizard for the comparison with preview 14.

```powershell
$guest = '..\guest'
$old = '..\Mirage-milestone-14-linux-x86_64-musl.tar.gz'
$new = '..\Mirage-milestone-16-linux-x86_64-musl.tar.gz'
$record = Get-Content docs/measurements/linux-guest-16.json -Raw | ConvertFrom-Json
python -B tools/linux_guest.py $new --inputs $guest --archive-sha256 $record.preview_16.archive_sha256
if ($LASTEXITCODE) { throw 'Preview 16 failed' }

$dir = New-Item -ItemType Directory -Path (Join-Path $guest ([guid]::NewGuid()))
tar -xzf $new -C $dir.FullName mirage-setup
if ($LASTEXITCODE) { throw 'Cannot extract setup' }
python -B tools/linux_guest.py $old --inputs $guest `
    --archive-sha256 $record.preview_14_with_new_setup.archive_sha256 `
    --candidate (Join-Path $dir.FullName mirage-setup) --candidate-sha256 $record.preview_16_setup.sha256
if ($LASTEXITCODE) { throw 'Preview 14 comparison failed' }
```

Preview 16 passes ten checks. All five programs print help and four
print `0.2.0-alpha.3`. The publisher has no version option. The wizard
reads option 1 from a pipe, reaches the bridge bind prompt and exits
with code 1 at end of input. Every check requires plain output and
empty working and temporary directories.

The preview 14 comparison adds three checks for the preview 16 wizard.
Omit both candidate arguments to test preview 14 alone. The report
contains digests and check results. It omits console text.

To check the saved reports and parser without QEMU, run

```sh
python -B -m unittest discover -s .github/scripts -p test_linux_preview.py -v
```

These runs cover command startup and redirected input under emulation.
They leave native installation, interactive terminal colours, desktop
launch, live connections and hardware performance untested.
