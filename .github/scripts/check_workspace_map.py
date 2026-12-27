"""Report Cargo's workspace graph and check the committed architecture guide."""

import argparse
import difflib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "workspace-map.md"
COMMAND = "python3 .github/scripts/check_workspace_map.py"


def inventory(metadata):
    """Keep member-to-member path edges, without machine-specific package IDs."""
    root = Path(metadata["workspace_root"])
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    if not members or len(packages) != len(members):
        raise ValueError("missing workspace members in Cargo metadata")
    names = {Path(p["manifest_path"]).parent: p["name"] for p in packages}
    if len(set(names.values())) != len(packages):
        raise ValueError("expected unique workspace package names and paths")

    result = {}
    for p in sorted(packages, key=lambda pkg: pkg["name"]):
        edges = []
        for dep in p["dependencies"]:
            if not dep.get("path") or Path(dep["path"]) not in names:
                continue
            name = names[Path(dep["path"])]
            if name != dep["name"]:
                raise ValueError(f"{p['name']} expects {dep['name']} but path belongs to {name}")
            edges.append({
                "package": name, "alias": dep["rename"], "kind": dep["kind"] or "normal",
                "features": sorted(dep["features"]), "default_features": dep["uses_default_features"],
                "optional": dep["optional"], "target": dep["target"],
            })

        targets = []
        for target in p["targets"]:
            if set(target["kind"]) & {"example", "test", "bench", "custom-build"}:
                continue
            targets.append({
                "name": target["name"], "kinds": sorted(target["kind"]),
                "source": Path(target["src_path"]).relative_to(root).as_posix(),
                "requires": sorted(target.get("required-features", [])),
            })
        result[p["name"]] = {
            "manifest": Path(p["manifest_path"]).relative_to(root).as_posix(),
            "features": {k: sorted(v) for k, v in sorted(p["features"].items())},
            "dependencies": sorted(edges, key=lambda d: (d["package"], d["kind"],
                                                         d["target"] or "", d["alias"] or "")),
            "targets": sorted(targets, key=lambda t: t["source"]),
        }
    return result


def impact(packages, changed):
    """Reverse closure. A dev edge only requires tests for its direct consumer."""
    if changed not in packages:
        raise ValueError(f"unknown workspace package {changed!r}")
    affected = {changed}
    while True:
        additions = {name for name, pkg in packages.items() if name not in affected and any(
            d["kind"] != "dev" and d["package"] in affected for d in pkg["dependencies"]
        )}
        if not additions:
            break
        affected.update(additions)
    tests = {name for name, pkg in packages.items() if name not in affected and any(
        d["kind"] == "dev" and d["package"] in affected for d in pkg["dependencies"]
    )}
    return {"changed": changed, "consumers": sorted(affected - {changed}), "test_only": sorted(tests)}


def check_boundaries(packages):
    """Guard documented project boundaries, including transitive dependencies."""
    if "mirage-client-gui" in impact(packages, "mirage-client")["consumers"]:
        raise ValueError("the desktop GUI supervises a separate daemon and must not link the client")
    if impact(packages, "mirage-migration")["consumers"]:
        raise ValueError("the superseded migration crate acquired a non-dev consumer")
    for name, pkg in packages.items():
        disallowed = {"danger-no-token"} if name == "mirage-session" else set()
        for edge in pkg["dependencies"]:
            if edge["package"] != "mirage-session" or edge["kind"] == "dev":
                continue
            if "danger-no-token" in edge["features"]:
                raise ValueError(f"{name} requests a test-only session feature outside dev-dependencies")
            alias = edge["alias"] or edge["package"]
            disallowed.update({f"{alias}/danger-no-token", f"{alias}?/danger-no-token"})
        for feature, enables in pkg["features"].items():
            if disallowed.intersection(enables):
                raise ValueError(f"{name}/{feature} forwards a test-only session feature")


def codes(names):
    return ", ".join(f"`{name}`" for name in names) or "-"


def edge_label(edge):
    label = edge["package"].removeprefix("mirage-")
    if edge["alias"]:
        label += " as " + edge["alias"]
    if edge["optional"]:
        label += "?"
    if not edge["default_features"]:
        label += " (defaults off)"
    if edge["features"]:
        label += " [" + ", ".join(edge["features"]) + "]"
    if edge["target"]:
        label += " on " + edge["target"]
    if edge["kind"] == "build":
        label += " (build)"
    return label.replace("|", "\\|")


def render(packages):
    binaries = [(name, t) for name, pkg in packages.items()
                for t in pkg["targets"] if "bin" in t["kinds"]]
    normal = sum(d["kind"] == "normal" for p in packages.values() for d in p["dependencies"])
    lines = [f"""# Mirage workspace map

Cargo reports **{len(packages)} packages**, **{len(binaries)} binary targets** and **{normal} normal dependency declarations**
between workspace members. The map includes all platforms and optional edges.
Use the [protocol map](protocol-map.md) for runtime support and the [build guide](building.md)
for the smaller set of binaries distributed on each platform.

## Where changes cross boundaries

| Surface | Integration contract | What to check |
|---|---|---|
| Desktop | The [GUI](../crates/client-gui/src/main.rs) launches the [client](../crates/client/src/bin/mirage-client.rs) as a separate process. | Review CLI arguments, status JSON, child lifecycle and both binaries together. Cargo cannot see this link. |
| Mobile | The [FFI](../crates/mobile-ffi/src/lib.rs) embeds the client library and accepts a device or packet callbacks. | Check [Android](building-android.md) JNI and [iOS](building-ios.md) C exports and shutdown on each platform. |
| Embedded Rust | [MirageCore](../crates/core/src/lib.rs) exposes a separate stream API with a smaller feature set. | Exercise its example and API independently of the daemon. |
| Client and bridge | The two daemons share session and protocol libraries and exchange data across processes. | Run the [session compatibility check](../.github/scripts/check_session_interop.mjs) in addition to package tests. |
| Signing preview | [Optional file signatures](post-quantum.md) use a separate build. | Verify both default and experimental builds. The [session test feature](../crates/session/src/lib.rs) must stay out of distributed binaries. |
| Superseded work | The [migration library](../crates/migration/src/lib.rs) documents why it remains standalone. | Keep it outside runtime dependencies. |

## Binary ownership

Source links include Cargo's auto-discovered binaries. A dash means no explicit required feature.

| Target | Package | Required features |
|---|---|---|"""]
    for owner, t in binaries:
        lines.append(f"| [`{t['name']}`](../{t['source']}) | `{owner}` | {codes(t['requires'])} |")
    lines.append("""
## Feature declarations

These are Cargo feature definitions. Actual selections depend on the build command.

| Package | Feature | Enables |
|---|---|---|""")
    for name, pkg in packages.items():
        for feature, enables in pkg["features"].items():
            lines.append(f"| `{name}` | `{feature}` | {codes(enables)} |")
    lines.append("""
## Dependency direction

Read each row from the owner on the left to its direct dependencies on the right.
Names omit the common `mirage-` prefix. Package links open manifests and library links open source.
Brackets show requested features. A question mark denotes an optional dependency.
Downstream counts distinct direct and indirect consumers through normal or build edges,
excluding the package itself. Dev dependencies appear separately.

| Package | Library outputs | Downstream | Normal and build dependencies | Dev dependencies |
|---|---|---:|---|---|""")
    for name, pkg in packages.items():
        link = f"[`{name.removeprefix('mirage-')}`](../{pkg['manifest']})"
        libs = ", ".join(f"[{', '.join(t['kinds'])}](../{t['source']})"
                         for t in pkg["targets"] if "bin" not in t["kinds"]) or "-"
        count = len(impact(packages, name)["consumers"])
        regular = codes(edge_label(d) for d in pkg["dependencies"] if d["kind"] != "dev")
        dev = codes(edge_label(d) for d in pkg["dependencies"] if d["kind"] == "dev")
        lines.append(f"| {link} | {libs} | {count} | {regular} | {dev} |")
    lines.append(f"""
## Check a change

Run these commands from the workspace root with Python 3.11+ and the pinned Cargo.
The default command checks this page. After changing a manifest or target, review
`workspace-map.next.md`, replace `docs/workspace-map.md` with that file in UTF-8
and run the check again.

```sh
{COMMAND}
{COMMAND} --impact mirage-session
{COMMAND} --json
{COMMAND} --render > workspace-map.next.md
```

`--impact` lists consumers whose builds may change and extra packages whose tests
use those builds. Also check the runtime boundaries above. The graph omits external
dependencies, examples, test targets, build scripts and benchmark targets. It uses
offline Cargo metadata without resolving the active feature set. This inventory
alone cannot establish platform support, test coverage or wire compatibility.
""")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--render", action="store_true", help="print the Markdown guide")
    mode.add_argument("--json", action="store_true", help="print the portable member graph")
    mode.add_argument("--impact", metavar="PACKAGE", help="print reverse dependency impact as JSON")
    args = parser.parse_args()
    try:
        raw = subprocess.check_output(
            ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
            cwd=ROOT, timeout=60,
        )
        packages = inventory(json.loads(raw))
        if args.json or args.impact is not None:
            data = {"packages": packages} if args.json else impact(packages, args.impact)
            print(json.dumps({"schema": 1, **data}, indent=2, sort_keys=True))
            return 0
        check_boundaries(packages)
        expected = render(packages)
        if args.render:
            print(expected, end="")
            return 0
        current = GUIDE.read_text(encoding="utf-8")
        if current != expected:
            diff = difflib.unified_diff(current.splitlines(True), expected.splitlines(True),
                                        fromfile="docs/workspace-map.md", tofile="Cargo metadata")
            sys.stderr.writelines(diff)
            raise ValueError(f"stale workspace map. Review {COMMAND} --render")
        print(f"Workspace map matches Cargo metadata for {len(packages)} packages.")
        return 0
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        print(f"Workspace map check failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
