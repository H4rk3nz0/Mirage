"""Small Cargo metadata fixtures, usable without a Rust installation."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import check_workspace_map as graph


ROOT = Path("example-root")


def dependency(name, kind=None, **kwargs):
    return {"name": name, "path": str(ROOT / name), "rename": None, "kind": kind,
            "features": [], "target": None, "optional": False,
            "uses_default_features": True, **kwargs}


def package(name, *dependencies):
    return {"name": name, "id": f"local-{name}", "manifest_path": str(ROOT / name / "Cargo.toml"),
            "dependencies": list(dependencies), "features": {}, "targets": []}


def metadata(*members):
    return {"workspace_root": str(ROOT), "workspace_members": [m["id"] for m in members],
            "packages": list(members)}


class WorkspaceMapTests(unittest.TestCase):
    def test_relative_sources_and_direct_member_identity(self):
        dep = dependency("base", rename="short", target="cfg(unix)", optional=True)
        app = package("app", dep, dependency("base", path=None), dependency("vendor"))
        app["targets"] = [
            {"name": "app", "src_path": str(ROOT / "app/src/main.rs"), "kind": ["bin"],
             "required-features": ["preview"]},
            {"name": "demo", "kind": ["example"]},
            {"name": "build-script-build", "kind": ["custom-build"]},
        ]
        app["features"] = {"preview": ["short?/extra"]}
        base = package("base")
        graph_a = graph.inventory(metadata(app, base))
        graph_b = graph.inventory(metadata(base, app))
        self.assertEqual(graph.render(graph_a), graph.render(graph_b))
        self.assertNotIn(str(ROOT), json.dumps(graph_a))
        self.assertEqual(len(graph_a["app"]["dependencies"]), 1)
        self.assertEqual(graph.edge_label(graph_a["app"]["dependencies"][0]),
                         "base as short? on cfg(unix)")
        self.assertEqual(graph_a["app"]["targets"], [
            {"name": "app", "kinds": ["bin"], "source": "app/src/main.rs", "requires": ["preview"]}
        ])
        self.assertIn("short?/extra", graph.render(graph_a))

    def test_fail_on_incomplete_or_ambiguous_metadata(self):
        with self.assertRaisesRegex(ValueError, "missing workspace"):
            graph.inventory({**metadata(package("base")), "packages": []})
        with self.assertRaisesRegex(ValueError, "path belongs"):
            graph.inventory(metadata(package("app", dependency("other", path=str(ROOT / "base"))),
                                     package("base")))

    def test_reverse_closure_stops_at_dev_dependencies(self):
        pkgs = graph.inventory(metadata(
            package("base"), package("left", dependency("base")),
            package("right", dependency("base", kind="build")),
            package("app", dependency("left"), dependency("right"), dependency("base", kind="dev")),
            package("helper", dependency("app", kind="dev")), package("other", dependency("helper")),
        ))
        self.assertEqual(graph.impact(pkgs, "base"), {
            "changed": "base", "consumers": ["app", "left", "right"], "test_only": ["helper"]
        })
        with self.assertRaisesRegex(ValueError, "unknown workspace"):
            graph.impact(pkgs, "typo")

    def setUp(self):
        self.client = package("mirage-client")
        self.session = package("mirage-session")
        self.data = metadata(self.client, self.session, package("mirage-migration"))

    def test_desktop_boundary_applies_to_indirect_links(self):
        data = metadata(self.client, package("mirage-migration"),
                        package("helper", dependency("mirage-client")),
                        package("mirage-client-gui", dependency("helper")))
        with self.assertRaisesRegex(ValueError, "desktop GUI"):
            graph.check_boundaries(graph.inventory(data))

    def test_reject_runtime_use_of_superseded_crate(self):
        self.client["dependencies"] = [dependency("mirage-migration", kind="dev")]
        graph.check_boundaries(graph.inventory(self.data))
        self.client["dependencies"][0]["kind"] = None
        with self.assertRaisesRegex(ValueError, "superseded"):
            graph.check_boundaries(graph.inventory(self.data))

    def test_test_only_feature_stays_in_dev_dependencies(self):
        dep = dependency("mirage-session", kind="dev", features=["danger-no-token"])
        self.client["dependencies"] = [dep]
        graph.check_boundaries(graph.inventory(self.data))
        dep["kind"] = "build"
        with self.assertRaisesRegex(ValueError, "outside dev-dependencies"):
            graph.check_boundaries(graph.inventory(self.data))
        self.client["dependencies"] = [dependency("mirage-session", rename="alias", optional=True)]
        self.client["features"] = {"option": ["alias?/danger-no-token"]}
        with self.assertRaisesRegex(ValueError, "forwards"):
            graph.check_boundaries(graph.inventory(self.data))
        self.client["features"] = {}
        self.session["features"] = {"default": ["danger-no-token"]}
        with self.assertRaisesRegex(ValueError, "forwards"):
            graph.check_boundaries(graph.inventory(self.data))

    @patch("sys.argv", ["check_workspace_map.py"])
    @patch.object(graph, "GUIDE")
    @patch("subprocess.check_output")
    def test_check_is_locked_offline_and_fails_without_rewriting(self, cargo, guide):
        cargo.return_value = json.dumps(self.data).encode("utf-8")
        guide.read_text.return_value = "Old guide.\n"
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertEqual(graph.main(), 1)
            self.assertIn("stale workspace map", errors.getvalue())
            self.assertIn("-Old guide.", errors.getvalue())
            cargo.side_effect = subprocess.CalledProcessError(101, "cargo")
            self.assertEqual(graph.main(), 1)
            self.assertIn("101", errors.getvalue())
        command = cargo.call_args.args[0]
        self.assertTrue({"--locked", "--offline", "--no-deps"} <= set(command))
        guide.write_text.assert_not_called()
