# Installing the Mirage desktop app

The desktop runs `mirage-client-gui` and `mirage-client` as separate programs.
Keep both from the same build. Choose a desktop package for your system
from [Releases](../../releases), or [build both programs](#build-it-yourself)
from the same source directory.

## Before installing

Alpha installers are unsigned. For a published release, download the
matching `SHA256SUMS.txt` and check the archive before opening it.
In a shell with GNU Coreutils and the GitHub CLI, run the commands below
from the download directory. Replace `FILE` with the downloaded filename
and `OWNER/REPO` with the repository you trust.

```sh
sha256sum --check --ignore-missing SHA256SUMS.txt
gh attestation verify FILE --repo OWNER/REPO
```

Check that your filename appears with `OK` and that the
[attestation](https://cli.github.com/manual/gh_attestation_verify)
matches the expected release workflow. Private engineering previews
have separate [test records](platform-evidence.md) and no publisher
attestation.

## Linux

- **AppImage** - `mirage-<version>-x86_64.AppImage`. Make the file
  executable and run it without installing it.
  ```sh
  chmod +x mirage-*-x86_64.AppImage
  ./mirage-*-x86_64.AppImage
  ```
  Requires an X11 or Wayland desktop session.

- **Debian/Ubuntu package** - install the downloaded `mirage-<version>-amd64.deb`.
  ```sh
  sudo apt install ./mirage-*-amd64.deb
  ```
  Installs `mirage-client-gui` and `mirage-client` to `/usr/bin` and adds a
  "Mirage" entry to your applications menu.

## macOS

Choose the disk image ending in `aarch64-apple-darwin.dmg` for Apple
silicon or `x86_64-apple-darwin.dmg` for Intel. Open it and drag
**Mirage** to Applications.

## Windows

The `mirage-<version>-x86_64.msi` installer places Mirage under
`Program Files\Mirage`, adds a Start menu shortcut and includes
`wintun.dll` for VPN mode.

For a portable preview, extract the complete folder into a new directory.
Run `mirage-client-gui.exe` there. To create configuration files in Command
Prompt, run `mirage-setup.exe`. If an older wizard prints colour codes,
set `NO_COLOR=1` in that window before restarting it.

## Keep a file profile across upgrades

Use **Browse** to select the configuration file, then **Check file**.
Saving the profile records its full path. Moving the desktop folder
leaves the selection intact. If you move the configuration itself, edit
the profile and select its new location.

Older profiles can contain relative paths. Before switching folders or
shortcuts, edit each such profile, select the original file with **Browse**
and save it. Opening the list does not rewrite the entries. Keep the
previous application folder and a private backup of the profiles for
rollback.

## Build it yourself

From the source directory containing `Cargo.lock`, build the desktop
and its client together.

```sh
cargo build --release --locked -p mirage-client-gui -p mirage-client --bin mirage-client-gui --bin mirage-client
```

Run the GUI from `target/release` unless you chose another output directory.
See the [build guide](building.md) for platform requirements.
