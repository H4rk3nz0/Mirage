"""Check every local package after Cargo resolves the workspace."""

from collections import defaultdict
from pathlib import Path
import tomllib


def check_versions(root):
    with (root / "Cargo.toml").open("rb") as source:
        workspace = tomllib.load(source)["workspace"]
    with (root / "Cargo.lock").open("rb") as source:
        packages = tomllib.load(source)["package"]

    locked = defaultdict(list)
    for package in packages:
        if "source" not in package:
            locked[package["name"]].append(package["version"])

    expected = workspace["package"]["version"]
    errors = []
    for member in workspace["members"]:
        with (root / member / "Cargo.toml").open("rb") as source:
            package = tomllib.load(source)["package"]
        name = package["name"]
        if package["version"] != {"workspace": True}:
            errors.append(f"{name} does not inherit the workspace version")
        elif locked[name] != [expected]:
            actual = ", ".join(locked[name]) or "missing"
            errors.append(f"{name} expects {expected}, found {actual} in Cargo.lock")
    return errors


if __name__ == "__main__":
    problems = check_versions(Path(__file__).resolve().parents[2])
    if problems:
        for problem in problems:
            print(problem)
        raise SystemExit("Workspace version mismatch after dependency resolution.")
