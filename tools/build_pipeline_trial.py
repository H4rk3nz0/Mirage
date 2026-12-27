"""Build the 1 MiB in-memory and TCP loopback trial offline."""

import build_copy_trial as builder


def inputs():
    root = builder.ROOT
    # Include local path dependencies even when Cargo selects them only on one OS.
    files = [root / "Cargo.toml"]
    for directory in ("crates", "third_party"):
        for manifest in (root / directory).glob("*/Cargo.toml"):
            crate = manifest.parent
            files.append(manifest)
            if (crate / "build.rs").is_file():
                files.append(crate / "build.rs")
            files.extend(path for path in (crate / "src").rglob("*") if path.is_file())
    client = root / "crates/client"
    if client / "src/lib.rs" not in files:
        raise builder.BuildError("Missing client library.")
    return {
        "source_sha256": builder.tree_digest(files),
        "harness_sha256": builder.tree_digest([client / "examples/pipeline_trial.rs"]),
        "lock_sha256": builder.digest(root / "Cargo.lock"),
    }


def main(argv=None):
    return builder.trial_cli(__doc__, argv, "mirage-client", "pipeline_trial", inputs, "pipeline")


if __name__ == "__main__":
    raise SystemExit(main())
