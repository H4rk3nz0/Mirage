"""Local, synthetic checks for the read-only migration preview."""

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("migration", ROOT / "tools/preview_migration.py")
migration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(migration)
SUPPORTED = os.name == "nt" or (sys.platform == "linux" and hasattr(os, "memfd_create"))


def response(role="bridge", signed=False):
    return {
        "schema_version": 1, "ok": True, "role": role, "error": None,
        "signature_verified": signed,
        "summary": {"listener_scope": "loopback", "padding": True, "stream_mux": False,
                    "proteus": False},
    }


class MigrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.config = self.directory / "private-input.json"
        self.config.write_bytes(b'{"obfs_bind":"private-address"}\n')

    def invoke(self, expected, *args, role="bridge"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = migration.main([role, str(self.directory), str(self.config), *args])
        self.assertEqual(status, expected, err.getvalue())
        self.assertEqual(not out.getvalue(), expected == 2)
        self.assertEqual(not err.getvalue(), expected != 2)
        text = out.getvalue() + err.getvalue()
        self.assertNotIn("private-", text)
        self.assertNotIn(str(self.directory), text)
        return text

    def test_rejected_arguments_and_duplicate_signing_options_are_private(self):
        with patch.object(migration, "execute") as execute:
            self.invoke(2, role="private-role")
            self.invoke(2, "--private-option")
            self.invoke(2, "--signed-config", "private-key")
            self.invoke(2, *(["--signed-config", "private-key", "private-signature"] * 2))
            execute.assert_not_called()

    @unittest.skipUnless(SUPPORTED, "requires stable file inputs")
    def test_only_the_top_level_non_null_bridge_field_is_actionable(self):
        for role, body, expected in [
            ("bridge", self.config.read_bytes(), 1),
            ("bridge", b'{"obfs_bind":null}', 0),
            ("bridge", b'{"nested":{"obfs_bind":"private-address"}}', 0),
            ("client", self.config.read_bytes(), 0),
        ]:
            with self.subTest(role=role, body=body):
                self.config.write_bytes(body)

                def check(command, inherited):
                    name = "mirage-" + role + (".exe" if os.name == "nt" else "")
                    self.assertEqual(command[0], self.directory / name)
                    self.assertEqual(command[1], "--config")
                    self.assertEqual(command[2].read_bytes(), body)
                    self.assertEqual(command[3:], ["--check-config", "--json"])
                    if sys.platform == "linux":
                        self.assertEqual(command[2], Path(f"/proc/self/fd/{inherited[0]}"))
                        with self.assertRaises(OSError):
                            os.write(inherited[0], b"changed")
                    else:
                        with self.assertRaises(PermissionError):
                            self.config.write_bytes(b"changed")
                    return json.dumps(response(role)).encode()

                with patch.object(migration, "execute", side_effect=check):
                    text = self.invoke(expected, role=role)
                self.assertEqual("obfs_bind" in text, expected == 1)
                self.assertEqual(self.config.read_bytes(), body)
                self.assertEqual(list(self.directory.iterdir()), [self.config])

    @unittest.skipUnless(SUPPORTED, "requires stable file inputs")
    def test_duplicate_escaped_and_nested_assignments_cannot_pass(self):
        with patch.object(migration, "execute", return_value=json.dumps(response()).encode()):
            for body in (br'{"obfs_bind":"private-secret","obfs_\u0062ind":"private-other"}',
                         b'{"other":[{"a":1,"a":1}]}', b'{"a":NaN}', b'[]', b'{', b'\xff'):
                self.config.write_bytes(body)
                self.invoke(2)
                self.assertEqual(self.config.read_bytes(), body)

    @unittest.skipUnless(SUPPORTED, "requires stable file inputs")
    def test_empty_oversized_and_non_regular_inputs_do_not_launch(self):
        with patch.object(migration, "execute") as execute, patch.object(migration, "MAX_CONFIG", 8):
            self.invoke(2)
            self.config.write_bytes(b"")
            self.invoke(2)
            self.config.unlink()
            self.config.mkdir()
            self.invoke(2)
            execute.assert_not_called()

    @unittest.skipUnless(SUPPORTED, "requires stable file inputs")
    def test_mismatched_or_ambiguous_validator_output_cannot_pass(self):
        data = response()
        for field, value in (("role", "client"), ("ok", 1), ("schema_version", True),
                             ("schema_version", 2), ("signature_verified", True),
                             ("summary", None), ("error", "private-reason"),
                             ("extra", "private-value")):
            with patch.object(migration, "execute", return_value=json.dumps({**data, field: value}).encode()):
                self.invoke(2)
        raw = json.dumps(data).encode()
        for invalid in (b"private-value", b'{"ok":true,' + raw[1:], raw + b"\n" + raw):
            with patch.object(migration, "execute", return_value=invalid):
                self.invoke(2)

    def test_signed_check_never_falls_back_to_unsigned(self):
        public, signature = (self.directory / name for name in ("private-public", "private-signature"))
        for path in (public, signature):
            path.write_bytes(b"private-test-data")
        args = ["--signed-config", str(public), str(signature)]
        with patch.object(migration, "execute", return_value=json.dumps(response()).encode()) as execute:
            self.invoke(2, *args)
            if os.name != "nt":
                execute.assert_not_called()
                return
            self.assertEqual(execute.call_count, 1)
            self.assertEqual(execute.call_args.args[0][-3:], ["--signed-config", public, signature])
            execute.return_value = json.dumps(response(signed=True)).encode()
            self.assertIn("sign the changed bytes", self.invoke(1, *args))
            signature.unlink()
            self.invoke(2, *args)
            self.assertEqual(execute.call_count, 2)

    @unittest.skipUnless(sys.platform == "linux" and SUPPORTED, "Linux sealed file handoff")
    def test_edited_source_cannot_replace_the_validated_snapshot(self):
        def replace(command, inherited):
            original = self.config.read_bytes()
            self.config.write_bytes(b"{}")
            self.assertEqual(command[2].read_bytes(), original)
            return json.dumps(response()).encode()

        with patch.object(migration, "execute", side_effect=replace):
            self.invoke(2)

    def test_output_limit_nonzero_exit_and_timeout_reap_the_validator(self):
        for snippet in ("print('private-text' * 5000)", "print('private-error'); exit(2)",
                        "import time; time.sleep(20)"):
            with self.subTest(snippet=snippet), patch.object(migration, "TIMEOUT", 1):
                with self.assertRaises(migration.Rejected) as caught:
                    migration.execute([sys.executable, "-c", snippet], ())
                self.assertNotIn("private-", str(caught.exception))
