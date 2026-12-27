# Release inventory

`release-inventory.json` records the workspace version, declared Rust minimum, optional Git commit, exact SHA-256 of `Cargo.lock`, locked registry packages and release package digests. It helps maintainers compare a set of packages with a specific checkout. The check runs offline using Python 3.11 or later.

## Check a complete release locally

Use a checkout of the release commit. Put only the 19 published package files in a clean `release-artifacts/` directory. Keep the inventory, checksum file and other metadata in the parent directory. GitHub's generated source archives are separate downloads.

```sh
python3 .github/scripts/release_inventory.py verify release-artifacts release-inventory.json --commit "$(git rev-parse HEAD)"
```

The command compares every package name, size and SHA-256, then checks the saved inventory against the workspace and lockfile. It exits with status zero on a match. Extra, missing, empty or changed files fail the check. The commit argument requires a full hexadecimal Git ID. If omitted during verification, only the recorded ID's format is checked. A checkout with different line endings in `Cargo.lock` has a different digest.

For an individual download, use the [installation guide](install.md). The inventory check requires the complete package set.

## Prepare an inventory

Start with the complete package directory and a new output filename. The [release validator](../.github/scripts/validate_release.py) checks archive contents and installer formats. The [inventory tool](../.github/scripts/release_inventory.py) reuses its package list and reads file bytes without extracting or executing them.

```sh
set -eu
commit=$(git rev-parse HEAD)
python3 .github/scripts/validate_release.py "$RELEASE_TAG" release-artifacts
python3 .github/scripts/release_inventory.py create release-artifacts release-inventory.json --commit "$commit"
python3 .github/scripts/release_inventory.py verify release-artifacts release-inventory.json --commit "$commit"
```

Set `RELEASE_TAG` to the workspace version prefixed with `v`. For a local snapshot without a Git checkout, omit the commit argument and the `git` command. Creation records a null commit in that case. After verification, move the inventory alongside the packages before generating `SHA256SUMS.txt`. This includes the inventory in the checksum list without asking it to hash itself.

## Interpret the contents

Schema version 1 uses UTF-8 JSON with sorted keys, two-space indentation, LF line endings and a final newline. Verification compares this encoding byte for byte. Creation refuses to overwrite an existing file. No timestamps, local paths, environment variables or source URLs are included.

| Field | Meaning |
|---|---|
| `workspace_version`, `rust_version` | Values declared under `workspace.package` in `Cargo.toml`. The actual compiler patch level can vary. |
| `git_commit` | Caller-supplied full Git commit in lowercase, or null. |
| `cargo_lock_sha256` | Digest of the complete lockfile, including local package entries. |
| `registry_packages` | Registry dependencies sorted by name and version, each with the checksum from the lockfile. |
| `assets` | Release packages sorted by filename with `size_bytes` and `sha256`. |

The registry list spans all targets and features represented in the lockfile. It excludes path and Git dependencies, operating system libraries, external SDKs and separately bundled components. A package's presence in the lockfile does not establish inclusion in a particular binary. The inventory gives no independent evidence of authorship or build provenance.
