"""Cross-check the historical Windows compatibility and portable rollback reports offline."""

from datetime import date
import hashlib
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "docs/measurements"
HISTORY = (
    "compatibility-018-020.json", "desktop-8.json", "desktop-10.json", "desktop-13.json",
    "legacy-cli-13-windows.json", "desktop-14.json", "console-15-windows.json",
)
sys.path.insert(0, str(ROOT / "tools"))
try:
    from rehearse_desktop_upgrade import PINS, PROGRAMS
    import review_supervisors
finally:
    sys.path.pop(0)

PREVIOUS, CURRENT = "0.1.8-alpha.1", "0.2.0-alpha.3"
GUI, CLIENT = "mirage-client-gui.exe", "mirage-client.exe"
SETUP = "mirage-setup.exe"
TARGET = "x86_64-pc-windows-msvc"
SOURCE_13 = "cafe27271650bad153b84b15c6abe994bccdaac1fc1e054598e49023862de280"
ARCHIVE_14 = "381b466e1d12006c13cde0cf366e1125219c468139aea917f5d27fc15050e43c"
SETUP_14 = "1745d49b9ce91a3c84ba090359865185105c436e2638f71aac41a693e9a960d3"
SETUP_SOURCE_14 = "e69577e009d082039bfedf146fd151ee3331710c4f1ee9ab3172da94e1050d6b"
CONSOLE_TEST_14 = "85628a659aa65151bac5cd193f68f490238b01cf50e8b2ca0185ffb1893e4cdd"
LOCK_14 = "6c8ae968490880332716023c77acd32938b4d0f3e90f1adb0f4e5b455d112d4f"
ARCHIVE_16 = "c44ea3d5e7ea796ffa6bd0b06b25ac72bfb49a326939ff45b55cc49b9da5fceb"
GUI_16 = "941bf75fb672a5b660c8b936aadf2fdae5cc51a07e80ebc8fd0f2acd931f9ddc"
SETUP_16 = "9338782194f8dc362ef8991844f1eb44ea35d01d2d5fb45f3503a4e56e9a1a53"
RENDERS = {
    "activity", "connected", "connected-2x", "connected-420", "connected-full",
    "offline", "offline-2x", "offline-420", "profiles", "ready", "recovery-keyboard-420",
    "stale", "support", "support-420", "support-420-2x", "unverified", "unverified-420", "wildcard",
}
OMITTED = object()


class Inconsistent(ValueError):
    """A fixed diagnostic that omits raw evidence."""


def require(ok, section):
    if not ok:
        raise Inconsistent(f"Inconsistent {section}")


def unique(pairs):
    record = dict(pairs)
    require(len(record) == len(pairs), "duplicate JSON fields")
    return record


def read(path):
    with path.open("rb") as stream:
        raw = stream.read(256 * 1024 + 1)
    require(len(raw) <= 256 * 1024, "report size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def exact(actual, expected, section):
    # JSON distinguishes false, 0 and 0.0 even when Python equality does not.
    require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
            json.dumps(expected, sort_keys=True, allow_nan=False), section)


def fields(record, section, **expected):
    exact({k: record[k] for k in expected}, expected, section)


def sha(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "SHA-256")
    return value


def compatibility(report):
    fields(report, "compatibility metadata", schema_version=1, host=TARGET, windows_build=29648,
           consistent_repeats=5, candidate_bundle_sha256=PINS[5])
    sha(report["fixture_sha256"])
    cases = []
    for name, source, compiler, roles in (
        ("previous", "previous", "1.86.0", ("client", "bridge", "keygen")),
        ("current", "candidate_base", "1.87.0", ("client", "bridge")),
    ):
        build = report[source]
        sha(build["archive_sha256"])
        sha(build["lock_sha256"])
        require(build["rustc"] == compiler and set(build["cli_sha256"]) == set(roles), "CLI build")
        for role in roles:
            sha(build["cli_sha256"][role])
            cases.append((name, role, "version", 0))
    cases.append(("previous", "keygen", "generate", 0))
    for name in ("previous", "current"):
        cases.extend([(name, "client", "malformed", 2), (name, "bridge", "malformed", 2),
                      (name, "bridge", "trailing_option", 2)])
    cases.extend([("current", "client", "management_bind", 0), ("current", "bridge", "admin_default", 0),
                  ("current", "bridge", "admin_explicit", 0), ("current", "bridge", "valid_file_trailing_option", 2)])
    exact(report["cli"], {
        "schema_version": 1, "ok": True, "inputs_unchanged": True,
        "versions": {"previous": PREVIOUS, "current": CURRENT},
        "checks": [{"build": build, "role": role, "case": case, "expected_exit": code,
                    "observed_exit": code, "status": "ok"} for build, role, case, code in cases],
    }, "legacy CLI cases")
    builds = report["sessions"]["builds"]
    exact(report["sessions"], {
        "schema_version": 1, "status": "ok",
        "builds": [{"version": version, "wire_version": 1, "binary_sha256": sha(builds[i]["binary_sha256"])}
                   for i, version in enumerate((PREVIOUS, CURRENT))],
        "checks": [{"initiator": i, "responder": 3 - i, "token": token, "initiator_exit": 0,
                    "responder_exit": 0, "status": "ok"} for i in (1, 2) for token in ("legacy", "fs")],
    }, "session cases")
    require(builds[0]["binary_sha256"] != builds[1]["binary_sha256"], "session binaries")


def package(n, archive, gui, client):
    return {"milestone": n, "version": CURRENT, "file_count": 11, "sha256": sha(archive),
            "gui_sha256": sha(gui), "client_sha256": sha(client)}


def headless(report, n):
    result = report["headless_desktop"]
    passed, ignored, prior = {8: (52, 4, 5), 10: (54, 6, 8), 13: (59, 6, 10)}[n]
    expected = {
        "passed": passed, "ignored_by_default": ignored, f"renders_identical_to_preview_{prior}": 18,
        "native_clipboard": "pending", "interactive_desktop": "pending",
    }
    if n == 8:
        # Preview 8 recorded only a count, without individual image digests.
        expected.update(test="profile_rehearsal::profile_import_and_recovery",
                        unsupported_field_guard_before="failed", unsupported_field_guard_after="passed",
                        cases=["empty_picker", "legacy_file_profile_edit", "keep_existing_keyboard", "replace",
                               "future_field_preserved", "truncated_store_preserved", "draft_preserved",
                               "restore", "remove", "reopen_legacy"])
    else:
        renders = result["render_sha256"]
        require(set(renders) == {f"{name}.bmp" for name in RENDERS}
                and len({sha(v) for v in renders.values()}) == 18, "desktop renders")
        expected.update(profile_fixture="passed", render_sha256=renders)
    if n == 13:
        expected.update(duplicate_names="rejected", keyboard_2x_long_names="passed")
        exact(report["packet_flow"], {
            "scope": "Windows in-memory callback tests", "stop_and_cancel": True, "rounds_per_path": 4,
            "inbound_accepted_per_path": 8, "inbound_full_per_path": 4, "callbacks_per_path": 8,
            "native_mobile": "pending",
        }, "mobile callback scope")
    exact(result, expected, "headless desktop")


def desktop(report, n, previous):
    fields(report, "desktop metadata", schema_version=1, checkpoint=n, platform="Windows x64 29648")
    sha(report["base_source_sha256"])
    sha(report["cargo_lock_sha256"])
    preview = report["preview"]
    programs = {f"mirage-{name}.exe" for name in PROGRAMS}
    fields(preview, "preview ancestry", version=CURRENT, target=TARGET,
           rebuilt=sorted(programs) if n == 13 else [GUI], unchanged_from_checkpoint=previous)
    if n == 13:
        fields(preview, "local path scan", local_user_paths_found=False)
    require(all(isinstance(preview[key], str) and preview[key] for key in ("compiler", "msvc", "sdk")),
            "preview toolchain")
    fields(preview["release"], "release settings", lto=False, codegen_units=16, incremental=False,
           features="default", debug_symbols=False)
    files = preview["executables_sha256"]
    require(set(files) == programs
            and len({sha(v) for v in files.values()}) == len(PROGRAMS), "preview executables")
    headless(report, n)
    packaging = report["windows_packaging"]
    fields(packaging, "installer scope", native_installer_lifecycle="pending", hardware_driver="pending",
           distributed_msi=False)
    fields(packaging["inspected_msi"]["payload_sha256"], "inspected payload",
           **{name: files[name] for name in (GUI, CLIENT)})
    if n >= 10:
        fields(packaging, "shortcut marker", shortcut_marker_verified=True)
    return package(n, preview["archive_sha256"], files[GUI], files[CLIENT])


def pair(old, new):
    a, b = old["milestone"], new["milestone"]
    phases = [("baseline", a), ("failed_swap_rollback", a), ("upgraded", b), ("rolled_back", a)]
    return {
        "schema_version": 1, "scope": "windows-x64-portable-offline", "packages": [old, new],
        "preflight": [{"reader": r, "writer": w, "client_exit": 0, "bridge_exit": 0, "compare_exit": 0,
                       "malformed_client_exit": 2, "malformed_bridge_exit": 2}
                      for r in (b, a) for w in (a, b)],
        "mixed_package_rejected": True, "rollback_after_failure": True, "rollback_after_upgrade": True,
        "synthetic_profile_bytes_preserved": True, "configuration_files_preserved": 4,
        "recovery": {
            "schema_version": 1, "checked_files": {"package_files": 22, "profile_store": 1,
                                                   "generated_configs": 4, "rejected_config": 1},
            "read_only_fixture": "previous_client_config",
            "permission_checks": ["mode", "windows_file_attributes", "owner_group_dacl"],
            "rejected_input": "client_cli_unsupported_invite_scheme",
            "checkpoints": [{"phase": phase, "active": active, "unsupported_invite_exit": 2,
                             "local_wintun_dll_absent": True, "file_bytes_and_permissions_preserved": True}
                            for phase, active in phases],
        },
        "not_exercised": ["installer", "interactive_profile_load", "live_session",
                          "unsupported_gui_profile_schema", "system_driver_availability",
                          "driver_install_or_load", "effective_access"],
    }


def text_digest(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def legacy_cli(record, history, thirteen):
    preview = thirteen["preview"]
    files = preview["executables_sha256"]
    # The two identical runs share one copy of the 16 previously validated rows.
    exact(record, {
        "schema_version": 1, "scope": "historical-cli-only", "date": thirteen["date"],
        "target": preview["target"], "windows_build": history["windows_build"],
        "source_sha256": SOURCE_13, "preview_sha256": preview["archive_sha256"],
        "lock_sha256": thirteen["cargo_lock_sha256"],
        "checker_sha256": text_digest(ROOT / "tools/check_legacy_cli.py"),
        "previous": history["previous"]["cli_sha256"],
        "current": {role: files[f"mirage-{role}.exe"] for role in ("client", "bridge")},
        "identical_runs": 2, "cli": history["cli"],
    }, "preview 13 legacy CLI evidence")


def console_case(vt, *, escapes=False, direct=False):
    return {
        "vt_requested": vt, "vt_at_choice": vt, "vt_after": vt if direct else True, "banner": True, "menu": True,
        "first_prompt": True, "aborted": True, "exit_code": 1, "empty_directory": True,
        "escape_visible": escapes, "literal_palette": escapes, "ok": not escapes,
    }


def console_modes(record, fourteen):
    exact(record, {
        "schema_version": 1, "date": "2026-12-27", "windows_build": 29648, "identical_runs": 2,
        "executable_sha256": fourteen["executables_sha256"][SETUP],
        "test_sha256": text_digest(ROOT / "tools/console_smoke.py"),
        "direct": [console_case(vt, direct=True) for vt in (False, True)],
        "cmd": fourteen["console"]["after"],
        "cmd_exit_only": [{"vt_requested": vt, "vt_after": True, "ok": True} for vt in (False, True)],
    }, "direct and Command Prompt output")


def setup_update(record, thirteen, p13):
    files = thirteen["preview"]["executables_sha256"]
    require(SETUP_14 not in files.values(), "new setup executable")
    p14 = package(14, ARCHIVE_14, files[GUI], files[CLIENT])
    upgrade = pair(p13, p14)
    upgrade["mixed_executable"] = {
        "name": SETUP, "previous_sha256": files[SETUP], "candidate_sha256": SETUP_14,
    }
    exact(record, {
        "schema_version": 1, "preview": 14, "date": "2026-12-27",
        "scope": "Windows x64 portable setup update", "archive_sha256": ARCHIVE_14,
        "executables_sha256": {**files, SETUP: SETUP_14},
        "identical_packages": 2, "identical_upgrade_runs": 2, "upgrade": upgrade,
        "console": {
            "schema_version": 1, "scope": "cmd.exe output only", "date": "2026-12-27",
            "target": TARGET, "windows_build": 29648, "identical_runs": 2,
            "source_sha256": SETUP_SOURCE_14, "lock_sha256": LOCK_14,
            "test_sha256": CONSOLE_TEST_14,
            "before_sha256": files[SETUP], "after_sha256": SETUP_14,
            "before": [console_case(False, escapes=True), console_case(True)],
            "after": [console_case(False), console_case(True)],
            "redirected": {"checks": 5, "empty_directory": True, "escape_visible": False, "same_text": True},
        },
    }, "preview 14 setup update")


def supervisor(record, version):
    path = REPORTS / f"supervisors-{version}-windows.json"
    summary = review_supervisors.review(path)
    require("error" not in summary, "incomplete supervisor comparison")
    fields(summary, "supervisor results", schema_version=version, windows_build=29648, ok=False)
    if version >= 3:
        fields(summary, "supervisor ownership", ownership_ok=True)
    # Only the recorded count changes can explain the five failed comparisons.
    for role, arm in summary["roles"].items():
        expected = {"threads_changed"}
        if role == "idle" or version in (1, 4, 5):
            expected.add("handles_changed")
            if version >= 2:
                expected.update(("by_type_thread_changed", "by_type_event_changed"))
        if version >= 2 and (role == "idle" or version == 5):
            expected.add("threads_unstable_final")
        if version == 5:
            expected.add("thread_handles_live_changed")
        require(set(arm["failures"]) == expected, "supervisor count drift")
    if version in (3, 5):
        exact(record, {
            "report": path.name, "report_sha256": text_digest(path), "test_exe_sha256": summary["test_sha256"],
            "fixture_joins_ok": True, "process_counts_ok": False, "review_exit": 1,
        }, "supervisor record")
    return summary["test_sha256"]


def check(history, eight, ten, thirteen=OMITTED, cli=OMITTED, fourteen=OMITTED, console=OMITTED):
    try:
        compatibility(history)
        checkpoints = (history, eight, ten, thirteen, fourteen)
        dates = [date.fromisoformat(r["date"]) for r in checkpoints if r is not OMITTED]
        require(dates == sorted(dates), "checkpoint dates")
        require(fourteen is OMITTED or thirteen is not OMITTED, "preview 13 missing for setup update")
        require(console is OMITTED or fourteen is not OMITTED, "preview 14 missing for console check")
        p8, p10 = desktop(eight, 8, 5), desktop(ten, 10, 8)
        base = history["candidate_base"]
        require(base["lock_sha256"] == eight["cargo_lock_sha256"], "historical lock")
        require(eight["preview"]["compiler"] == "rustc " + base["rustc"], "historical compiler")
        tools = eight["preview"]["executables_sha256"]
        for role, digest in base["cli_sha256"].items():
            require(tools[f"mirage-{role}.exe"] == digest, "compatibility executable")
        exact(ten["preview"]["executables_sha256"], {**tools, GUI: p10["gui_sha256"]}, "carried tools")
        first, second = eight["portable"]["results"][0]["packages"]
        p4 = package(4, PINS[4], first["gui_sha256"], first["client_sha256"])
        p5 = package(5, PINS[5], second["gui_sha256"], tools[CLIENT])
        exact(eight["portable"], {"identical_runs_per_pair": 2, "results": [pair(p4, p5), pair(p5, p8)]},
              "preview 8 portable evidence")
        exact(ten["portable"], {"identical_runs_per_pair": 2, "results": [pair(p8, p10)]},
              "preview 10 portable evidence")
        joins_worker = supervisor(ten["lifecycle"], 3)
        packages = [p4, p5, p8, p10]
        if thirteen is not OMITTED:
            p13 = desktop(thirteen, 13, None)
            exact(thirteen["headless_desktop"]["render_sha256"], ten["headless_desktop"]["render_sha256"],
                  "preview 10 and 13 render comparison")
            previous = set(ten["preview"]["executables_sha256"].values())
            require(previous.isdisjoint(thirteen["preview"]["executables_sha256"].values()),
                    "full desktop rebuild")
            exact(thirteen["portable"], {"identical_runs_per_pair": 2, "results": [pair(p10, p13)]},
                  "preview 13 portable evidence")
            first_worker = supervisor(None, 1)
            exit_worker = supervisor(None, 4)
            require(first_worker == supervisor(None, 2) and exit_worker == supervisor(thirteen["lifecycle"], 5)
                    and len({first_worker, joins_worker, exit_worker}) == 3, "supervisor worker identity")
            packages.append(p13)
            if fourteen is not OMITTED:
                setup_update(fourteen, thirteen, p13)
                if console is not OMITTED:
                    console_modes(console, fourteen)
        if cli is not OMITTED:
            require(thirteen is not OMITTED, "preview 13 missing for CLI evidence")
            legacy_cli(cli, history, thirteen)
        for key in ("sha256", "gui_sha256"):
            require(len({p[key] for p in packages}) == len(packages), "distinct previews")
    except (TypeError, KeyError, IndexError, AttributeError) as error:
        raise ValueError("Malformed evidence structure") from error


def check_current(report, previous, console, thirteen):
    old = previous["executables_sha256"]
    files = report["executables_sha256"]
    exact(files, {**old, GUI: GUI_16, SETUP: SETUP_16}, "preview 16 programs")
    before = package(14, previous["archive_sha256"], old[GUI], old[CLIENT])
    after = package(16, report["archive_sha256"], files[GUI], files[CLIENT])
    exact(report["upgrade"], pair(before, after), "preview 16 upgrade and rollback")
    exact(report["console"], {key: console[key] for key in ("cmd", "direct")}, "preview 16 console modes")
    exact(report["render_sha256"], thirteen["headless_desktop"]["render_sha256"], "preview 16 renders")
    fields(report, "preview 16 desktop", schema_version=1, checkpoint=16, platform="Windows x64 29648",
           archive_sha256=ARCHIVE_16, cargo_lock_sha256=LOCK_14, identical_upgrade_runs=2, identical_packages=2,
           passed=68, ignored_by_default=6, late_reader_runs=20, profile_rehearsals=5,
           interactive_desktop="pending", native_clipboard="pending", native_installer_lifecycle="pending")
    msi = report["inspected_msi"]
    older = thirteen["windows_packaging"]
    fields(msi, "preview 16 MSI metadata", version="0.2.3",
           msi_sha256="78b2f2be8030bd73541e0fa3f759c7767aba73a1b3d19a24e7d1344123729115")
    exact(msi["payload_sha256"], {
        GUI: files[GUI], CLIENT: files[CLIENT],
        "wintun.dll": older["inspected_msi"]["payload_sha256"]["wintun.dll"],
    }, "preview 16 MSI files")
    exact(report["controls"], older["controls"], "preview 16 MSI controls")
    require(set(report["lifecycle"]) == {"original", "clean"}, "preview 16 lifecycle runs")
    for stage in ("original", "clean"):
        path = REPORTS / f"supervisors-16-{stage}.json"
        run = review_supervisors.review(path)
        fields(run, "preview 16 worker ownership", schema_version=7, windows_build=29648, ownership_ok=True)
        exact(report["lifecycle"][stage], {
            "report_sha256": text_digest(path), "worker_sha256": run["test_sha256"],
            "ownership_ok": run["ownership_ok"], "process_counts_ok": run["ok"],
            "failures": {role: arm["failures"] for role, arm in run["roles"].items()},
        }, "preview 16 lifecycle")


def main():
    try:
        history = {file: read(REPORTS / file) for file in HISTORY}
        check(*history.values())
        current = read(REPORTS / "desktop-16.json")
        check_current(current, history["desktop-14.json"], history["console-15-windows.json"],
                      history["desktop-13.json"])
    except Inconsistent as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        print("Missing, malformed or inconsistent portable evidence.", file=sys.stderr)
        return 1
    print("Windows portable checks passed for previews 4, 5, 8, 10, 13, 14 and 16.")
    print("Both preview 13 CLI runs matched all 16 historical cases. Native checks remain pending.")
    for stage in ("original", "clean"):
        run = current["lifecycle"][stage]
        outcome = "passed" if run["process_counts_ok"] else "failed"
        print(f"Preview 16 {stage} worker ownership passed. Process stability {outcome}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
