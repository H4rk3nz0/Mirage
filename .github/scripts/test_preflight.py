"""Offline report comparison examples never require a client or bridge executable."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("compare_preflight", ROOT / "tools/compare_preflight.py")
comparison = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(comparison)


def report(role):
    return dict(schema_version=1, ok=True, role=role, signature_verified=False, error=None,
                summary=dict(listener_scope="loopback", padding=False, stream_mux=True, proteus=False))


class PreflightTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.first = Path(directory.name) / "client"
        self.second = Path(directory.name) / "bridge"
        self.second.write_text(json.dumps(report("bridge")), encoding="utf-8")

    def invoke(self, expected):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = comparison.main([str(self.first), str(self.second), "--json"])
        self.assertEqual(status, expected)
        self.assertNotIn("private-value", output.getvalue())
        data = json.loads(output.getvalue())
        self.assertIs(data["comparable"], expected != 2)
        return data

    def test_compatible_different_scopes_or_signing_status(self):
        client = report("client")
        client["summary"]["listener_scope"] = "specific address"
        client["signature_verified"] = True
        self.first.write_text(json.dumps(client), encoding="utf-8-sig")
        self.assertEqual(self.invoke(0)["mismatches"], [])

    def test_all_mismatches_are_reported_in_stable_order(self):
        client = report("client")
        for flag in comparison.FLAGS:
            client["summary"][flag] = not client["summary"][flag]
        self.first.write_text(json.dumps(client), encoding="utf-8")
        self.assertEqual(self.invoke(1)["mismatches"], list(comparison.FLAGS))

    def test_rejected_or_unknown_reports_cannot_pass(self):
        client = report("client")
        for key, value in (("role", "bridge"), ("schema_version", True), ("ok", 1),
                           ("signature_verified", 0), ("extra", "private-value"),
                           ("ok", False), ("error", "config"), ("summary", None),
                           ("summary", {**client["summary"], "padding": 1}),
                           ("summary", {**client["summary"], "listener_scope": "private-value"})):
            with self.subTest(key=key):
                self.first.write_text(json.dumps({**client, key: value}), encoding="utf-8")
                self.invoke(2)

    def test_unreadable_duplicate_or_oversized_reports(self):
        self.invoke(2)
        client = json.dumps(report("client")).encode()
        for raw in (b"\xffprivate-value", client + b" " * 4096, b"[" * 2000,
                    b'{"role":"private-value",' + client[1:]):
            self.first.write_bytes(raw)
            self.invoke(2)
