"""Build the in-memory mux pressure fixture with the offline copy-trial recipe."""

import build_copy_trial as builder


def inputs():
    root = builder.ROOT
    files = [root / "Cargo.toml"]
    for name in ("mux", "common"):
        crate = root / "crates" / name
        files.append(crate / "Cargo.toml")
        if (crate / "build.rs").exists():
            files.append(crate / "build.rs")
        sources = [p for p in (crate / "src").rglob("*") if p.is_file()]
        if crate / "src/lib.rs" not in sources:
            raise builder.BuildError("Missing local dependency.")
        files.extend(sources)
    mux = root / "crates/mux"
    return {
        "source_sha256": builder.tree_digest(files),
        "harness_sha256": builder.tree_digest([
            mux / "examples/pressure_trial.rs",
            mux / "tests/support/pressure.rs",
        ]),
        "lock_sha256": builder.digest(root / "Cargo.lock"),
    }


def main(argv=None):
    return builder.trial_cli(__doc__, argv, "mirage-mux", "pressure_trial", inputs, "queue_pressure")


if __name__ == "__main__":
    raise SystemExit(main())
