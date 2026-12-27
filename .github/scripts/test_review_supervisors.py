"""Review synthetic and archived worker counts without launching any workers."""

import contextlib
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
try:
    import review_supervisors as reviewer
finally:
    sys.path.pop(0)


def synthetic():
    samples = []
    for phase, seconds in (
        ("settling", [0, 1, 3, 6, 10, 20, 30, 45, 60]),
        ("baseline", [70, 75, 80]),
        ("work", list(range(90, 211, 15))),
        ("final", [240, 245, 250]),
    ):
        for second in seconds:
            samples.append({
                "phase": phase, "scheduled_s": second,
                "idle": {"elapsed_ms": second * 1000, "handles": 20, "threads": 2},
                "restart": {"elapsed_ms": second * 1000 + 1, "handles": 30, "threads": 3},
            })
    return {
        "schema_version": 1, "test_sha256": "ab" * 32, "windows_build": 12345,
        "warmup_cycles_each": 1, "samples": samples, "stage": "completed",
        "outcomes": {
            "idle": {"sent_ms": 80002, "cycles": 0, "duration_ms": 0, "exit_code": 0},
            "restart": {"sent_ms": 80003, "cycles": 1000, "duration_ms": 123456, "exit_code": 0},
        },
    }


def synthetic_v2():
    data = synthetic()
    data["schema_version"] = 2
    for sample in data["samples"]:
        if sample["phase"] in ("baseline", "final"):
            for role, other in (("idle", 10), ("restart", 20)):
                sample[role]["by_type"] = {
                    "other": other, "process": 0, "thread": 2, "mutex": 1,
                    "event": 4, "section": 2, "semaphore": 1,
                }
    return data


def synthetic_v3():
    data = synthetic_v2()
    data["schema_version"] = 3
    data["outcomes"]["idle"].update(reader_joins=0, validation_joins=0)
    data["outcomes"]["restart"].update(reader_joins=3000, validation_joins=1000)
    return data


def synthetic_v4():
    data = synthetic_v3()
    data["schema_version"] = 4
    data["outcomes"]["idle"].update(client_reaps=0, validation_reaps=0)
    data["outcomes"]["restart"].update(client_reaps=1000, validation_reaps=1000)
    for sample in data["samples"]:
        if sample["phase"] in ("baseline", "final"):
            for role in ("idle", "restart"):
                sample[role]["captured_ms"] = sample[role]["elapsed_ms"] + 1
    return data


def synthetic_v5():
    data = synthetic_v4()
    data["schema_version"] = 5
    for sample in data["samples"]:
        if sample["phase"] in ("baseline", "final"):
            for role in ("idle", "restart"):
                sample[role]["thread_handles"] = {"live": 2, "exited": 0, "other_process": 0, "unknown": 0}
    return data


def synthetic_v6():
    data = synthetic_v5()
    data["schema_version"] = 6
    outcomes = data["outcomes"]
    outcomes["idle"]["sent_ms"] = 80004
    outcomes["restart"]["sent_ms"] = 80005
    for offset, role, joins, waits in ((2, "threads", 4000, 0), (3, "helpers", 0, 2000)):
        outcomes[role] = {"sent_ms": 80004 + offset, "cycles": 1000, "duration_ms": 1000,
                          "exit_code": 0, "thread_joins": joins, "helper_waits": waits}
        for row in data["samples"]:
            reading = row[role] = deepcopy(row["restart"])
            reading["elapsed_ms"] = row["scheduled_s"] * 1000 + offset
            if "captured_ms" in reading:
                reading["captured_ms"] = reading["elapsed_ms"] + 1
    return data


def synthetic_v7():
    data = synthetic_v6()
    data["schema_version"] = 7
    for sample in data["samples"]:
        if sample["phase"] in ("baseline", "final"):
            for role in data["outcomes"]:
                row = sample[role]
                row["thread_overlap"] = {"retained": row["threads"], "departed": 0, "added": 0}
    return data


class SupervisorReviewTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(temp) / "private-value.json"

    def check(self, record, expected, version=1):
        if record is not None:
            self.path.write_bytes(record if isinstance(record, bytes) else json.dumps(record).encode())
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(reviewer.main([str(self.path)]), expected)
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn("private-value", out.getvalue())
        summary = json.loads(out.getvalue())
        self.assertEqual(summary["schema_version"], version)
        self.assertIs(summary["ok"], expected == 0)
        return summary

    def test_independent_fixed_windows_and_inclusive_deadlines(self):
        data = synthetic()
        data["samples"][0]["idle"]["handles"] = 25
        data["samples"][13]["restart"].update(handles=75, threads=9, elapsed_ms=106000)
        data["outcomes"]["restart"]["duration_ms"] = 230000 - 80003
        result = self.check(data, 0)
        self.assertEqual(result["reference"], "idle")
        self.assertEqual(result["test_sha256"], data["test_sha256"])
        self.assertEqual(result["roles"]["idle"]["cycles"], 0)
        self.assertEqual(result["roles"]["restart"]["cycles"], 1000)
        self.assertEqual(result["roles"]["restart"]["handles"],
                         {"baseline": [30] * 3, "final": [30] * 3, "delta": 0})
        self.assertNotIn("by_type", result["roles"]["restart"])

    def test_v2_reports_separate_handle_categories_including_zero(self):
        data = synthetic_v2()
        roles = self.check(data, 0, version=2)["roles"]
        for role, arm in roles.items():
            counts = data["samples"][9][role]["by_type"]
            self.assertEqual(arm["by_type"], {
                name: {"baseline": [n] * 3, "final": [n] * 3, "delta": 0}
                for name, n in counts.items()
            })

    def test_v2_matching_swaps_fail_even_when_totals_are_constant(self):
        data = synthetic_v2()
        for row in data["samples"][-3:]:
            for role in ("idle", "restart"):
                row[role]["by_type"].update(process=1, event=3)
        roles = self.check(data, 1, version=2)["roles"]
        for arm in roles.values():
            self.assertFalse(arm["ok"])
            self.assertEqual(arm["handles"]["delta"], 0)
            self.assertEqual(arm["by_type"]["process"]["delta"], 1)
            self.assertEqual(arm["by_type"]["event"]["delta"], -1)
            self.assertCountEqual(arm["failures"], ["by_type_process_changed", "by_type_event_changed"])

    def test_v2_transient_swap_fails_at_each_endpoint(self):
        for index in (9, 10, 11, 21, 22, 23):
            with self.subTest(index=index):
                data = synthetic_v2()
                row = data["samples"][index]
                row["restart"]["by_type"].update(mutex=0, thread=3)
                roles = self.check(data, 1, version=2)["roles"]
                self.assertTrue(roles["idle"]["ok"])
                for kind in ("mutex", "thread"):
                    self.assertIn(f'by_type_{kind}_unstable_{row["phase"]}', roles["restart"]["failures"])

    def test_v2_stable_but_wrong_sum_fails_every_affected_reading(self):
        data = synthetic_v2()
        for row in data["samples"]:
            if "by_type" in row["idle"]:
                row["idle"]["by_type"]["other"] -= 1
        roles = self.check(data, 1, version=2)["roles"]
        self.assertTrue(roles["restart"]["ok"])
        self.assertEqual(roles["idle"]["failures"], [
            f"by_type_total_mismatch_{second}s" for second in (70, 75, 80, 240, 245, 250)
        ])

    def test_v2_requires_exact_endpoint_only_categories(self):
        for bad in (True, False, -1, 1.0, None, "private-value", [], {}):
            with self.subTest(bad=bad):
                data = synthetic_v2()
                data["samples"][22]["restart"]["by_type"]["semaphore"] = bad
                self.check(data, 2)
        for change in (
            lambda d: d.update(schema_version=1),
            lambda d: d["samples"][9]["idle"].pop("by_type"),
            lambda d: d["samples"][10]["restart"].update(by_type=[]),
            lambda d: d["samples"][11]["idle"]["by_type"].pop("process"),
            lambda d: d["samples"][21]["restart"]["by_type"].update({"private-value": 0}),
            lambda d: d["samples"][0]["idle"].update(by_type=d["samples"][9]["idle"]["by_type"]),
            lambda d: d["samples"][14]["restart"].update(by_type=d["samples"][9]["restart"]["by_type"]),
        ):
            data = synthetic_v2()
            change(data)
            self.check(data, 2)
        raw = json.dumps(synthetic_v2()).encode()
        self.check(raw.replace(b'"process": 0', b'"process": 0, "process": 0', 1), 2)

    def test_v3_reports_worker_ownership_only_with_join_evidence(self):
        result = self.check(synthetic_v3(), 0, version=3)
        self.assertTrue(result["ownership_ok"])
        for role, readers, validations in (("idle", 0, 0), ("restart", 3000, 1000)):
            arm = result["roles"][role]
            self.assertTrue(arm["ownership_ok"])
            self.assertEqual((arm["reader_joins"], arm["validation_joins"]), (readers, validations))
        for version, data in ((1, synthetic()), (2, synthetic_v2())):
            result = self.check(data, 0, version=version)
            self.assertNotIn("ownership_ok", result)
            for arm in result["roles"].values():
                self.assertTrue({"reader_joins", "validation_joins", "ownership_ok"}.isdisjoint(arm))
            data["outcomes"]["idle"].update(reader_joins=0, validation_joins=0)
            self.check(data, 2)

    def test_v3_process_wide_drift_still_fails_after_every_join(self):
        data = synthetic_v3()
        for row in data["samples"][-3:]:
            row["idle"]["threads"] += 1
            row["restart"]["handles"] -= 2
            row["restart"]["by_type"]["other"] -= 2
        report = self.check(data, 1, version=3)
        self.assertTrue(report["ownership_ok"])
        for arm in report["roles"].values():
            self.assertFalse(arm["ok"])
            self.assertTrue(arm["ownership_ok"])
        self.assertIn("threads_changed", report["roles"]["idle"]["failures"])
        self.assertIn("by_type_other_changed", report["roles"]["restart"]["failures"])

    def test_v3_incomplete_or_stale_joins_and_bad_worker_outcomes_fail(self):
        for role, changes, reason in (
            ("idle", {"reader_joins": 3, "validation_joins": 1}, "wrong_reader_joins"),
            ("restart", {"reader_joins": 2999}, "wrong_reader_joins"),
            ("restart", {"validation_joins": 999}, "wrong_validation_joins"),
            ("restart", {"reader_joins": 3003, "validation_joins": 1001}, "wrong_reader_joins"),
            ("restart", {"reader_joins": 2999, "validation_joins": 1001}, "wrong_validation_joins"),
            ("restart", {"cycles": 999}, "wrong_workload"),
            ("restart", {"cycles": 999, "reader_joins": 2997}, "wrong_reader_joins"),
            ("idle", {"exit_code": 1}, "unclean_exit"),
            ("idle", {"duration_ms": 150000}, "invalid_duration"),
            ("restart", {"duration_ms": 0}, "invalid_duration"),
        ):
            with self.subTest(role=role, changes=changes):
                data = synthetic_v3()
                data["outcomes"][role].update(changes)
                result = self.check(data, 1, version=3)
                self.assertFalse(result["ownership_ok"])
                self.assertFalse(result["roles"][role]["ownership_ok"])
                self.assertIn(reason, result["roles"][role]["failures"])
                other = "idle" if role == "restart" else "restart"
                self.assertTrue(result["roles"][other]["ownership_ok"])

    def test_v3_same_total_cannot_hide_joins_on_the_wrong_role(self):
        data = synthetic_v3()
        data["outcomes"]["idle"].update(reader_joins=3, validation_joins=1)
        data["outcomes"]["restart"].update(reader_joins=2997, validation_joins=999)
        result = self.check(data, 1, version=3)
        self.assertFalse(result["ownership_ok"])
        for arm in result["roles"].values():
            self.assertFalse(arm["ownership_ok"])
            self.assertCountEqual(arm["failures"], ["wrong_reader_joins", "wrong_validation_joins"])

    def test_v3_demands_exact_typed_join_and_endpoint_fields(self):
        for role in ("idle", "restart"):
            for key in ("reader_joins", "validation_joins"):
                data = synthetic_v3()
                del data["outcomes"][role][key]
                self.check(data, 2)
                for invalid in (False, True, -1, 0.0, None, "private-value"):
                    data["outcomes"][role][key] = invalid
                    self.check(data, 2)
        data = synthetic_v3()
        data["outcomes"]["restart"]["ownership_ok"] = True
        self.check(data, 2)
        data = synthetic_v3()
        del data["samples"][9]["restart"]["by_type"]
        self.check(data, 2)
        data = synthetic_v3()
        data["schema_version"] = 4
        self.check(data, 2)

    def test_v4_inclusive_snapshot_boundaries_and_independent_reaps(self):
        data = synthetic_v4()
        data["samples"][9]["idle"]["captured_ms"] = 70000
        data["samples"][-1]["restart"]["captured_ms"] = 251000
        result = self.check(data, 0, version=4)
        self.assertTrue(result["ownership_ok"])
        for role, expected in (("idle", 0), ("restart", 1000)):
            arm = result["roles"][role]
            self.assertTrue(arm["ownership_ok"])
            self.assertEqual((arm["client_reaps"], arm["validation_reaps"]), (expected, expected))
        v3 = self.check(synthetic_v3(), 0, version=3)
        for arm in v3["roles"].values():
            self.assertTrue({"client_reaps", "validation_reaps"}.isdisjoint(arm))

    def test_v4_reaps_do_not_replace_joins_or_cross_role_boundaries(self):
        for key, expected in (("reader_joins", 3000), ("validation_joins", 1000),
                              ("client_reaps", 1000), ("validation_reaps", 1000)):
            for actual in (expected - 1, expected + 1):
                with self.subTest(key=key, actual=actual):
                    data = synthetic_v4()
                    data["outcomes"]["restart"][key] = actual
                    result = self.check(data, 1, version=4)
                    self.assertFalse(result["ownership_ok"])
                    self.assertTrue(result["roles"]["idle"]["ownership_ok"])
                    self.assertFalse(result["roles"]["restart"]["ownership_ok"])
                    self.assertEqual(result["roles"]["restart"]["failures"], [f"wrong_{key}"])
        data = synthetic_v4()
        data["outcomes"]["idle"].update(client_reaps=1, validation_reaps=1)
        data["outcomes"]["restart"].update(client_reaps=999, validation_reaps=999)
        for arm in self.check(data, 1, version=4)["roles"].values():
            self.assertFalse(arm["ownership_ok"])
            self.assertCountEqual(arm["failures"], ["wrong_client_reaps", "wrong_validation_reaps"])

    def test_v4_capture_ends_before_next_reading_or_work_command(self):
        for index, role, captured, failed_role, reason in (
            (9, "restart", 70000, "restart", "capture_order_70s"),
            (10, "idle", 75002, "restart", "time_order_75s"),
            (11, "restart", 80003, "idle", "send_order"),
            (21, "restart", 241001, "restart", "late_capture_240s"),
            (23, "restart", 251001, "restart", "late_capture_250s"),
        ):
            with self.subTest(reason=reason):
                data = synthetic_v4()
                data["samples"][index][role]["captured_ms"] = captured
                result = self.check(data, 1, version=4)
                self.assertIn(reason, result["roles"][failed_role]["failures"])
                self.assertTrue(result["ownership_ok"])

    def test_v4_correct_ownership_does_not_waive_process_wide_drift(self):
        data = synthetic_v4()
        data["samples"][22]["restart"]["by_type"].update(process=1, event=3)
        result = self.check(data, 1, version=4)
        self.assertTrue(result["ownership_ok"])
        self.assertFalse(result["roles"]["restart"]["ok"])
        self.assertIn("by_type_process_unstable_final", result["roles"]["restart"]["failures"])

    def test_v4_reap_and_capture_fields_are_exact_and_typed(self):
        for role in ("idle", "restart"):
            for key in ("client_reaps", "validation_reaps", "captured_ms"):
                data = synthetic_v4()
                target = data["samples"][22][role] if key == "captured_ms" else data["outcomes"][role]
                del target[key]
                self.check(data, 2)
                for invalid in (True, False, -1, 0.0, "private-value", None):
                    target[key] = invalid
                    self.check(data, 2)
        for change in (
            lambda d: d["samples"][0]["idle"].update(captured_ms=0),
            lambda d: d["samples"][13]["restart"].update(captured_ms=105001),
            lambda d: d["outcomes"]["idle"].update(other_reaps=0),
            lambda d: d.update(schema_version=5),
        ):
            data = synthetic_v4()
            change(data)
            self.check(data, 2)
        data = synthetic_v3()
        data["samples"][9]["restart"]["captured_ms"] = 70002
        self.check(data, 2)
        data = synthetic_v3()
        data["outcomes"]["idle"].update(client_reaps=0, validation_reaps=0)
        self.check(data, 2)

    def test_v4_incomplete_worker_cannot_claim_ownership(self):
        data = synthetic_v4()
        data["stage"] = "work"
        data["outcomes"] = {"idle": {"sent_ms": 80002}}
        data["samples"] = data["samples"][:12]
        result = self.check(data, 2, version=4)
        self.assertEqual(result["error"], "incomplete_run")
        self.assertNotIn("ownership_ok", result)

    def test_v5_counts_handles_even_when_they_outnumber_live_threads(self):
        data = synthetic_v5()
        for row in data["samples"]:
            if "thread_handles" in row["idle"]:
                row["idle"]["by_type"].update(thread=5, other=7)
                row["idle"]["thread_handles"].update(live=4, other_process=1)
        result = self.check(data, 0, version=5)
        self.assertTrue(result["ownership_ok"])
        for role, arm in result["roles"].items():
            self.assertEqual(arm["thread_handles"], {
                kind: {"baseline": [n] * 3, "final": [n] * 3, "delta": 0}
                for kind, n in data["samples"][9][role]["thread_handles"].items()
            })
        self.assertNotIn("thread_handles", self.check(synthetic_v4(), 0, 4)["roles"]["idle"])

    def test_v5_stable_mismatch_exited_or_unknown_fails_without_losing_counts(self):
        for change, reason in (({"live": 1}, "total_mismatch"), ({"live": 1, "exited": 1}, "exited"),
                               ({"live": 1, "unknown": 1}, "unknown")):
            data = synthetic_v5()
            for row in data["samples"]:
                if "thread_handles" in row["restart"]:
                    row["restart"]["thread_handles"].update(change)
            result = self.check(data, 1, version=5)
            self.assertTrue(result["ownership_ok"])
            self.assertTrue(result["roles"]["idle"]["ok"])
            arm = result["roles"]["restart"]
            self.assertEqual(arm["thread_handles"]["live"]["final"], [1] * 3)
            self.assertEqual(arm["failures"], [
                f"thread_handles_{reason}_{second}s" for second in (70, 75, 80, 240, 245, 250)
            ])

    def test_v5_handle_reclassification_fails_even_at_constant_totals(self):
        for index in (9, 10, 11, 21, 22, 23):
            data = synthetic_v5()
            row = data["samples"][index]
            row["idle"]["thread_handles"].update(live=1, other_process=1)
            arm = self.check(data, 1, version=5)["roles"]["idle"]
            self.assertIn(f'thread_handles_live_unstable_{row["phase"]}', arm["failures"])
        data = synthetic_v5()
        for row in data["samples"][-3:]:
            row["idle"]["thread_handles"].update(live=1, other_process=1)
        arm = self.check(data, 1, version=5)["roles"]["idle"]
        self.assertCountEqual(arm["failures"], ["thread_handles_live_changed", "thread_handles_other_process_changed"])

    def test_v5_keeps_capture_and_worker_ownership_gates(self):
        data = synthetic_v5()
        data["samples"][11]["restart"]["captured_ms"] = 80003
        data["outcomes"]["restart"].update(reader_joins=2999, validation_reaps=999)
        result = self.check(data, 1, version=5)
        self.assertFalse(result["ownership_ok"])
        self.assertTrue(result["roles"]["idle"]["ownership_ok"])
        self.assertEqual(result["roles"]["idle"]["failures"], ["send_order"])
        self.assertEqual(result["roles"]["restart"]["failures"], ["wrong_reader_joins", "wrong_validation_reaps"])

    def test_v5_exact_endpoint_fields_and_typed_counts_only(self):
        for bad in (True, -1, 2**31, 1.0, None, "private-value", [], {}):
            data = synthetic_v5()
            data["samples"][9]["idle"]["thread_handles"]["live"] = bad
            self.check(data, 2)
        for change in (
            lambda d: d.update(schema_version=4),
            lambda d: d.update(schema_version=6),
            lambda d: d["samples"][0]["idle"].update(thread_handles=d["samples"][9]["idle"]["thread_handles"]),
            lambda d: d["samples"][14]["restart"].update(thread_handles={}),
            lambda d: d["samples"][10]["idle"].pop("captured_ms"),
            lambda d: d["samples"][11]["idle"].pop("thread_handles"),
            lambda d: d["samples"][21]["restart"]["thread_handles"].pop("other_process"),
            lambda d: d["samples"][22]["restart"]["thread_handles"].update(thread_id=123),
            lambda d: d["samples"][23]["restart"].update(process_id=456),
        ):
            data = synthetic_v5()
            change(data)
            self.check(data, 2)
        raw = json.dumps(synthetic_v5()).encode()
        self.check(raw.replace(b'"live": 2', b'"live": 2, "live": 2', 1), 2)

    def test_v6_controls_have_independent_ownership_contracts(self):
        result = self.check(synthetic_v6(), 0, 6)
        self.assertTrue(result["ownership_ok"])
        self.assertEqual(list(reviewer.review(self.path)["roles"]), ["idle", "restart", "threads", "helpers"])
        for role, expected in (("threads", (4000, 0)), ("helpers", (0, 2000))):
            arm = result["roles"][role]
            self.assertTrue(arm["ownership_ok"])
            self.assertEqual((arm["thread_joins"], arm["helper_waits"]), expected)
            self.assertNotIn("reader_joins", arm)
        self.assertEqual(result["roles"]["restart"]["reader_joins"], 3000)

    def test_v6_control_failures_affect_overall_ownership(self):
        for role, key, value, failure in (
            ("threads", "thread_joins", 3999, "wrong_thread_joins"),
            ("threads", "helper_waits", 1, "wrong_helper_waits"),
            ("helpers", "thread_joins", 1, "wrong_thread_joins"),
            ("helpers", "helper_waits", 1999, "wrong_helper_waits"),
            ("threads", "cycles", 999, "wrong_workload"),
            ("helpers", "duration_ms", 0, "invalid_duration"),
            ("threads", "duration_ms", 150000, "invalid_duration"),
            ("helpers", "exit_code", 1, "unclean_exit"),
        ):
            with self.subTest(role=role, key=key):
                data = synthetic_v6()
                data["outcomes"][role][key] = value
                result = self.check(data, 1, 6)
                self.assertFalse(result["ownership_ok"])
                self.assertEqual(result["roles"][role]["failures"], [failure])
                self.assertFalse(result["roles"][role]["ownership_ok"])
                self.assertTrue(result["roles"]["restart"]["ok"])

    def test_v6_controls_share_clock_and_keep_endpoint_failures(self):
        data = synthetic_v6()
        data["samples"][11]["helpers"]["captured_ms"] += 1
        data["outcomes"]["helpers"]["sent_ms"] = 80005
        data["samples"][21]["threads"]["captured_ms"] += 1
        data["samples"][22]["threads"]["thread_handles"].update(live=1, unknown=1)
        for row in data["samples"][-3:]:
            for role in ("restart", "helpers"):
                row[role]["threads"] -= 1
        result = self.check(data, 1, 6)
        self.assertTrue(result["ownership_ok"])
        roles = result["roles"]
        self.assertEqual(roles["idle"]["failures"], ["send_order"])
        self.assertIn("send_order", roles["helpers"]["failures"])
        self.assertIn("time_order_240s", roles["helpers"]["failures"])
        self.assertIn("thread_handles_unknown_245s", roles["threads"]["failures"])
        for role in ("restart", "helpers"):
            self.assertIn("threads_changed", roles[role]["failures"])

    def test_v6_requires_exact_controls_and_fields(self):
        for change in (
            lambda d: d.update(schema_version=5),
            lambda d: d["samples"][0].pop("threads"),
            lambda d: d["samples"][9]["helpers"].pop("thread_handles"),
            lambda d: d["outcomes"].pop("helpers"),
            lambda d: d["outcomes"]["threads"].update(thread_joins=True),
            lambda d: d["outcomes"]["helpers"].update(validation_reaps=0),
            lambda d: d["outcomes"]["idle"].update(helper_waits=0),
        ):
            data = synthetic_v6()
            change(data)
            self.check(data, 2)

    def test_v7_replacement_is_reported_even_when_the_count_is_stable(self):
        data = synthetic_v7()
        for sample in data["samples"][-3:]:
            sample["restart"]["thread_overlap"].update(retained=2, departed=1, added=1)
        arm = self.check(data, 0, 7)["roles"]["restart"]
        self.assertEqual(arm["threads"]["delta"], 0)
        self.assertEqual(arm["thread_overlap"]["final"], [{"retained": 2, "departed": 1, "added": 1}] * 3)
        data["samples"][-1]["restart"].update(
            threads=2, thread_overlap={"retained": 2, "departed": 1, "added": 0}
        )
        self.assertEqual(self.check(data, 1, 7)["roles"]["restart"]["failures"], ["threads_unstable_final"])

    def test_v7_rejects_inconsistent_samples_and_thread_identifiers(self):
        for index, change in (
            (9, {"retained": 2, "departed": 1, "added": 1}),
            (10, {"retained": 2, "departed": 1, "added": 1}),  # Reappears at 80 seconds.
            (21, {"added": 1}), (22, {"departed": 2}), (23, {"retained": False}),
            (23, {"thread_id": 11}), (23, {"start_time": "private-value"}),
        ):
            with self.subTest(index=index, change=change):
                data = synthetic_v7()
                data["samples"][index]["helpers"]["thread_overlap"].update(change)
                self.check(data, 2)
        data = synthetic_v7()
        del data["samples"][9]["threads"]["thread_overlap"]
        self.check(data, 2)

    def test_matching_drop_is_not_subtracted(self):
        data = synthetic()
        for row in data["samples"][-3:]:
            for role in ("idle", "restart"):
                row[role]["handles"] -= 2
        arms = self.check(data, 1)["roles"]
        for arm in arms.values():
            self.assertFalse(arm["ok"])
            self.assertEqual(arm["handles"]["delta"], -2)
            self.assertEqual(arm["failures"], ["handles_changed"])

    def test_any_one_endpoint_reading_fails_even_with_zero_net_change(self):
        for role in ("idle", "restart"):
            for counter in ("handles", "threads"):
                for index in (9, 10, 11, 21, 22, 23):
                    with self.subTest(role=role, counter=counter, index=index):
                        data = synthetic()
                        data["samples"][index][role][counter] += 1
                        arms = self.check(data, 1)["roles"]
                        other = "idle" if role == "restart" else "restart"
                        self.assertTrue(arms[other]["ok"])
                        self.assertFalse(arms[role]["ok"])
                        window = "baseline" if index < 12 else "final"
                        self.assertIn(f"{counter}_unstable_{window}", arms[role]["failures"])
                        if index in (10, 22):
                            self.assertEqual(arms[role][counter]["delta"], 0)

    def test_sample_schedule_and_elapsed_time_order(self):
        for value, failure in ((104999, "off_schedule_105s"), (106001, "off_schedule_105s")):
            data = synthetic()
            data["samples"][13]["restart"]["elapsed_ms"] = value
            self.assertIn(failure, self.check(data, 1)["roles"]["restart"]["failures"])
        data = synthetic()
        data["samples"][13]["idle"]["elapsed_ms"] = 105002
        self.assertIn("time_order_105s", self.check(data, 1)["roles"]["restart"]["failures"])
        for role, sent in (("idle", 80000), ("restart", 80001), ("restart", 90001)):
            data = synthetic()
            data["outcomes"][role]["sent_ms"] = sent
            self.assertIn("send_order", self.check(data, 1)["roles"][role]["failures"])

    def test_incomplete_stages_do_not_claim_a_comparison(self):
        for stage in ("start", "warmup", "baseline", "work", "final", "exit"):
            data = synthetic()
            data.update(stage=stage, samples=[], outcomes={})
            result = self.check(data, 2)
            self.assertEqual(result["stage"], stage)
            self.assertEqual(result["error"], "incomplete_run")
            self.assertNotIn("roles", result)

    def test_duration_workload_and_exit_must_all_pass(self):
        for role, key, value, failure in (
            ("idle", "cycles", 1, "wrong_workload"),
            ("restart", "cycles", 999, "wrong_workload"),
            ("idle", "duration_ms", 150000, "invalid_duration"),
            ("restart", "duration_ms", 0, "invalid_duration"),
            ("restart", "duration_ms", 230000 - 80003 + 1, "invalid_duration"),
            ("idle", "exit_code", 1, "unclean_exit"),
            ("restart", "exit_code", -1, "unclean_exit"),
        ):
            with self.subTest(role=role, key=key, value=value):
                data = synthetic()
                data["outcomes"][role][key] = value
                self.assertIn(failure, self.check(data, 1)["roles"][role]["failures"])

    def test_schema_identity_phases_and_field_types(self):
        for path, bad in (
            (("schema_version",), True), (("schema_version",), 2), (("schema_version",), 3),
            (("windows_build",), 0), (("warmup_cycles_each",), True), (("warmup_cycles_each",), 2),
            (("test_sha256",), "A" * 64), (("test_sha256",), "a" * 63), (("test_sha256",), 12),
            (("stage",), "private-value"), (("private-value",), []),
            (("samples", 1, "scheduled_s"), True), (("samples", 9, "phase"), "work"),
            (("samples", 11, "idle", "threads"), False), (("samples", 0, "restart", "handles"), 0),
            (("samples", 1, "idle", "elapsed_ms"), 1000.0), (("samples", 1, "idle", "private-value"), 0),
            (("outcomes", "idle", "cycles"), False), (("outcomes", "restart", "exit_code"), False),
            (("outcomes", "idle", "duration_ms"), -1), (("outcomes", "restart", "sent_ms"), "80003"),
        ):
            with self.subTest(path=path):
                data = synthetic()
                part = data
                for key in path[:-1]:
                    part = part[key]
                part[path[-1]] = bad
                self.check(data, 2)

    def test_missing_extra_and_reordered_rows_or_keys(self):
        for change in (
            lambda d: d["samples"].pop(),
            lambda d: d["samples"].append(d["samples"][-1]),
            lambda d: d["samples"].reverse(),
            lambda d: d["samples"][11].pop("idle"),
            lambda d: d["outcomes"].pop("restart"),
            lambda d: d["outcomes"]["restart"].pop("exit_code"),
            lambda d: d.pop("test_sha256"),
        ):
            data = synthetic()
            change(data)
            self.check(data, 2)

    def test_missing_corrupt_oversized_and_duplicate_keys_never_echo_input(self):
        raw = json.dumps(synthetic()).encode()
        for data in (
            None, b"", b"private-value", b"\xff", raw + b" " * reviewer.MAX_BYTES,
            b'{"schema_version":1,' + raw[1:],
            raw.replace(b'"handles": 20', b'"handles":"private-value","handles":20', 1),
        ):
            self.assertEqual(self.check(data, 2)["error"], "invalid_report")


class WindowsControls(unittest.TestCase):
    def test_overlap_distinguishes_replacements_from_a_net_drop(self):
        path = Path(__file__).resolve().parents[2] / "docs/measurements/supervisors-7-windows.json"
        result = reviewer.review(path)
        self.assertEqual(result["schema_version"], 7)
        self.assertEqual(result["test_sha256"], "5e6f733321f385a85fc1929aa158b9697725f4ec31701b49b211d6f5560eb4fd")
        self.assertTrue(result["ownership_ok"])
        self.assertFalse(result["ok"])
        restart = result["roles"]["restart"]
        self.assertEqual(restart["failures"], ["threads_changed"])
        self.assertEqual(restart["handles"]["final"], [148] * 3)
        self.assertEqual(restart["threads"]["delta"], -1)
        self.assertEqual(restart["thread_overlap"]["final"], [{"retained": 4, "departed": 2, "added": 1}] * 3)
        for role, counts in result["roles"].items():
            with self.subTest(role=role):
                self.assertEqual(counts["threads"]["baseline"], [6] * 3)
                self.assertFalse(counts["ok"])
                for key in ("unknown", "exited", "other_process"):
                    self.assertEqual(counts["thread_handles"][key]["final"], [0] * 3)

    def test_saved_comparison_keeps_the_process_failures(self):
        path = Path(__file__).resolve().parents[2] / "docs/measurements/supervisors-6-windows.json"
        result = reviewer.review(path)
        self.assertEqual(result["schema_version"], 6)
        self.assertEqual(result["windows_build"], 29648)
        self.assertEqual(result["test_sha256"], "f9787c6431574d16c67898e0654520d335af5830966193a5080444a15928adf5")
        self.assertTrue(result["ownership_ok"])
        self.assertFalse(result["ok"])
        roles = result["roles"]
        self.assertEqual(roles["restart"]["failures"], ["threads_changed"])
        self.assertEqual(roles["restart"]["handles"]["final"], [145, 145, 145])
        self.assertEqual(roles["restart"]["threads"]["baseline"], [6, 6, 6])
        self.assertEqual(roles["restart"]["threads"]["final"], [5, 5, 5])
        for name, delta in (("idle", -4), ("threads", -4), ("helpers", -2)):
            self.assertEqual(roles[name]["handles"]["delta"], delta)
            self.assertCountEqual(roles[name]["failures"], [
                "handles_changed", "threads_unstable_final", "threads_changed",
                "by_type_thread_changed", "by_type_event_changed", "thread_handles_live_changed",
            ])


if __name__ == "__main__":
    unittest.main()
