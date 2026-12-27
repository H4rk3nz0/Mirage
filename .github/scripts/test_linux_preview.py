"""Check the Linux CLI build and guest reports without booting a VM."""

import hashlib
import json
import sys
import unittest

from check_portable_evidence import (
    CURRENT, LOCK_14, REPORTS, ROOT, TARGET, exact, read, sha,
)
from validate_release import manifest

sys.path.insert(0, str(ROOT / "tools"))
try:
    import linux_guest
finally:
    sys.path.pop(0)


BOOT = b"""RESULT linux x86_64 6.18.60-0-virt
RESULT bridge help 0 1 1 1
RESULT bridge version 0 1 1 1
RESULT client help 0 1 1 1
RESULT client version 0 1 1 1
RESULT keygen help 0 1 1 1
RESULT keygen version 0 1 1 1
RESULT publish help 0 1 1 1
RESULT setup help 0 1 1 1
RESULT setup version 0 1 1 1
RESULT setup wizard 1 1 1 1
"""
CANDIDATE = b"""RESULT candidate help 0 1 1 1
RESULT candidate version 0 1 1 1
RESULT candidate wizard 1 1 1 1
"""
DONE = b"RESULT done\n"


class LinuxPreviewTests(unittest.TestCase):
    def test_guest_versions(self):
        # The script sent into the two archived images must remain byte-identical.
        self.assertEqual(hashlib.sha256(linux_guest.init_script(CURRENT)).hexdigest(),
                         "cb5c6de19db86fa679e16b00f55f04dd81b856a572b3627c2cfe5fb6756e65cb")
        self.assertIn(b"mirage-$program 0.2.1-alpha.1", linux_guest.init_script("0.2.1-alpha.1"))
        for version in ("", "v1.0.0", "0.2.1-alpha.1\n", "1.2.3$(id)"):
            with self.assertRaises(ValueError):
                linux_guest.init_script(version)

    def test_x86_64_cli(self):
        report = read(REPORTS / "linux-14.json")
        self.assertEqual(report["scope"], "cross-compiled CLI, no native execution")
        self.assertEqual(report["host"], TARGET)
        self.assertEqual(report["platform"], "x86_64-unknown-linux-musl")
        self.assertEqual(report["cargo_lock_sha256"], LOCK_14)
        self.assertEqual(report["source_zip_sha256"],
                         "e240f9f169137fe4f36acb072b3c8bb6019390474cd61d27e8f0888da6be001a")
        self.assertEqual(report["archive_sha256"],
                         "783db84490557b535e044760ee9a1d06381ab479ae61dd2491f0219f39bc790b")
        self.assertEqual(report["matching_archives"], 2)
        required = manifest("local")[f'mirage-local-{report["platform"]}.tar.gz']
        self.assertEqual(set(report["programs"]), required)
        digests = set()
        for name, program in report["programs"].items():
            with self.subTest(name=name):
                self.assertEqual((program["format"], program["machine"]), ("ELF64", "x86_64"))
                self.assertIs(program["executable_entry"], True)
                for key in ("interpreter", "needed_libraries", "local_path_markers"):
                    self.assertIs(program[key], False)
                self.assertGreater(program["size"], 64)
                digests.add(sha(program["sha256"]))
        self.assertEqual(len(digests), len(required))

    def test_guest_inputs(self):
        build = read(REPORTS / "linux-14.json")
        record = read(REPORTS / "linux-guest-16.json")
        self.assertEqual(record["schema_version"], 1)
        self.assertEqual(record["identical_boots_per_archive"], 2)
        self.assertEqual(record["matching_preview_16_archives"], 2)
        self.assertEqual(record["cargo_lock_sha256"], build["cargo_lock_sha256"])
        self.assertEqual(record["runner_sha256"],
                         "dfc85e2793d0de01e9c121a2e767142fd28a367fefc7abdf759a539a2d1e7931")
        self.assertEqual(record["source_setup_sha256"],
                         "e3395809dd89eccbae2a0411f06c2a157a2a056f0528c7567f2bd476741ec0e0")
        before = record["preview_14_with_new_setup"]
        after = record["preview_16"]
        self.assertEqual(before["archive_sha256"], build["archive_sha256"])
        self.assertEqual(after["archive_sha256"],
                         "9c0495062118059da7925895f1849c85e7e694b47793342a13b392d3196326a5")
        setup = "32a27235c9c3a29382833403f0fa9eecfb46ec162e8ee76facd56cef45e49e3b"
        exact(record["preview_16_setup"], {
            **build["programs"]["mirage-setup"], "sha256": setup,
        }, "Linux setup executable")
        members = {"bin/" + name: info["sha256"] for name, info in build["programs"].items()}
        self.assertNotEqual(members["bin/mirage-setup"], setup)
        self.assertEqual(before["programs_sha256"], {**members, "candidate/mirage-setup": setup})
        self.assertEqual(after["programs_sha256"], {**members, "bin/mirage-setup": setup})

    def test_guest_checks(self):
        record = read(REPORTS / "linux-guest-16.json")
        for key, extra, image in (
            ("preview_14_with_new_setup", CANDIDATE,
             "8f35e6ffecdd96d9ac69b11cc7a2ad86042cc22eaab45f8c67d069501b869a7e"),
            ("preview_16", b"",
             "24b9b61dfc902a2f78fd383e6f6570366288fe68569a7fa4da50f79a3dc17499"),
        ):
            with self.subTest(key=key):
                # The archive and member hashes are compared to the build in test_guest_inputs.
                report = {k: v for k, v in record[key].items()
                          if k not in ("archive_sha256", "programs_sha256")}
                result = linux_guest.review(BOOT + extra + DONE, bool(extra))
                self.assertIs(result["ok"], True)
                self.assertEqual(len(result["checks"]), 13 if extra else 10)
                exact(report, {
                    **result, "schema_version": 1, "expected_version": CURRENT,
                    "qemu": "11.2.0 Windows TCG", "qemu_exit": 0, "guest": "Alpine 3.23.8 virt x86_64",
                    "network": False, "disks": False, "inputs_sha256": linux_guest.DIGESTS,
                    "cpio_sha256": image,
                }, "guest report")

    def test_missing_or_duplicate_results(self):
        line = b"RESULT bridge help 0 1 1 1\n"
        for output in (BOOT, BOOT.replace(line, b"") + DONE, BOOT + line + DONE,
                       BOOT.replace(b"bridge version", b"bridge help") + DONE,
                       BOOT + CANDIDATE + DONE):
            self.assertIs(linux_guest.review(output, False)["ok"], False)
        self.assertIs(linux_guest.review(BOOT + DONE, True)["ok"], False)

    def test_failures_in_completed_guest(self):
        for fields in (b"0 1 1 1", b"1 0 1 1", b"1 1 0 1", b"1 1 2 1", b"1 1 1 0"):
            with self.subTest(fields=fields):
                output = BOOT + CANDIDATE.replace(b"wizard 1 1 1 1", b"wizard " + fields) + DONE
                report = linux_guest.review(output, True)
                self.assertIs(report["ok"], False)
                self.assertIs(report["checks"][-1]["ok"], False)
        failed_help = BOOT.replace(b"help 0", b"help 1", 1) + DONE
        self.assertIs(linux_guest.review(failed_help, False)["ok"], False)

    def test_console_noise_and_malformed_records_are_private(self):
        private = b"/home/private-fixture/bridge.json"
        clean = BOOT + DONE
        self.assertEqual(linux_guest.review(private + b"\xff\n" + clean, False),
                         linux_guest.review(clean, False))
        for output in (clean.replace(b"6.18.60-0-virt", private), clean.replace(b"setup", private),
                       BOOT + b"RESULT " + private + b"\n" + DONE):
            result = linux_guest.review(output, False)
            self.assertIs(result["ok"], False)
            self.assertNotIn("private-fixture", json.dumps(result))
