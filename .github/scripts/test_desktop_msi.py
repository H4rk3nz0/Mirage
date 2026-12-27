"""Exercise MSI validation with synthetic tables and files, without WiX or Windows."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from check_desktop_msi import check_tables, compare_payload


VERSION = "0.2.3"
UPGRADE = "{77664ED8-DDA2-49B7-9907-57EFA7D03828}"
# Equal lengths make content checks independent of FileSize.
PAYLOAD = {
    "GuiExe": ("mirage-client-gui.exe", b"window"),
    "ClientExe": ("mirage-client.exe", b"client"),
    "WintunDll": ("wintun.dll", b"driver"),
}


def tables():
    """Windows Installer read-only queries return tuples of strings."""
    return {
        "Property": [("ProductName", "Mirage"), ("ProductVersion", VERSION),
                     ("UpgradeCode", UPGRADE), ("ALLUSERS", "1")],
        "File": [
            ("GuiExe", "GuiExe", "MIRAGE~1.EXE|mirage-client-gui.exe", "6"),
            ("ClientExe", "ClientExe", "MIRAGE~2.EXE|mirage-client.exe", "6"),
            ("WintunDll", "WintunDll", "wintun.dll", "6"),
        ],
        "Component": [(key, "INSTALLFOLDER", "256", "", key) for key in PAYLOAD]
                     + [("StartMenuShortcut", "ProgramMenuFolder", "260", "", "RegistryKey")],
        "Registry": [("RegistryKey", "1", r"Software\Mirage", "installed", "#1", "StartMenuShortcut")],
        "Directory": [("INSTALLFOLDER", "ProgramFiles64Folder", "Mirage")],
        "Shortcut": [("MirageShortcut", "ProgramMenuFolder", "Mirage", "StartMenuShortcut",
                      "[INSTALLFOLDER]mirage-client-gui.exe", "", "INSTALLFOLDER")],
        "Media": [("1", "3", "#cab1.cab")],
        "FeatureComponents": [("Main", key) for key in (*PAYLOAD, "StartMenuShortcut")],
        "Upgrade": [
            (UPGRADE, "", VERSION, "", "1", "", "WIX_UPGRADE_DETECTED"),
            (UPGRADE, VERSION, "", "", "2", "", "WIX_DOWNGRADE_DETECTED"),
        ],
        "InstallExecuteSequence": [
            ("FindRelatedProducts", "", "25"), ("LaunchConditions", "", "100"),
            ("InstallValidate", "", "1400"), ("InstallInitialize", "", "1500"),
            ("RemoveExistingProducts", "", "1501"), ("ProcessComponents", "", "1600"),
            ("InstallFiles", "", "4000"), ("InstallFinalize", "", "6600"),
        ],
        "LaunchCondition": [("NOT WIX_DOWNGRADE_DETECTED",)],
        "_Tables": [("File",), ("Component",), ("Upgrade",), ("Shortcut",), ("Registry",)],
    }


class DesktopMsiTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.originals = Path(temp.name) / "release"
        self.cabinet = Path(temp.name) / "File"
        self.originals.mkdir()
        self.cabinet.mkdir()
        for key, (name, data) in PAYLOAD.items():
            (self.originals / name).write_bytes(data)
            (self.cabinet / key).write_bytes(data)

    def reject(self, rows, reason):
        with self.assertRaisesRegex(ValueError, "unexpected MSI " + reason):
            check_tables(rows, VERSION, self.originals)

    def test_valid_tables_and_cabinet_by_file_id(self):
        rows = tables()
        for records in rows.values():
            records.reverse()  # SQL row order is unspecified.
        check_tables(rows, VERSION, self.originals)
        expected = {name: hashlib.sha256(data).hexdigest() for name, data in PAYLOAD.values()}
        self.assertEqual(compare_payload(self.cabinet, self.originals), expected)

    def test_old_sequence_removes_previous_product_before_rollback_begins(self):
        rows = tables()
        sequence = rows["InstallExecuteSequence"]
        sequence.remove(("RemoveExistingProducts", "", "1501"))
        sequence.append(("RemoveExistingProducts", "", "1401"))
        self.reject(rows, "upgrade sequence")

    def test_missing_conditional_or_late_removal_fails(self):
        for replacement in (None, ("RemoveExistingProducts", "NOT Installed", "1501"),
                            ("RemoveExistingProducts", "", "1601")):
            with self.subTest(replacement=replacement):
                rows = tables()
                sequence = rows["InstallExecuteSequence"]
                sequence.remove(("RemoveExistingProducts", "", "1501"))
                if replacement:
                    sequence.append(replacement)
                self.reject(rows, "upgrade sequence")

    def test_file_id_component_name_and_size_must_match(self):
        for replacement in (
            ("Other", "GuiExe", "mirage-client-gui.exe", "6"),
            ("GuiExe", "ClientExe", "mirage-client-gui.exe", "6"),
            ("GuiExe", "GuiExe", "MIRAGE~1.EXE|mirage-client.exe", "6"),
            ("GuiExe", "GuiExe", "mirage-client-gui.exe", "7"),
        ):
            with self.subTest(replacement=replacement):
                rows = tables()
                rows["File"][0] = replacement
                self.reject(rows, "File")
        rows = tables()
        rows["File"].append(rows["File"][0])
        self.reject(rows, "File")
        rows = tables()
        rows["File"].pop()
        self.reject(rows, "File")

    def test_identity_directory_components_and_shortcut(self):
        for table, index, field, value, reason in (
            ("Property", 1, 1, "0.2.2", "ProductVersion"),
            ("Property", 2, 1, "{12345678-1234-1234-1234-123456789ABC}", "UpgradeCode"),
            ("Property", 3, 1, "", "ALLUSERS"),
            ("Directory", 0, 1, "ProgramFilesFolder", "install folder"),
            ("Directory", 0, 2, "Other", "install folder"),
            ("Component", 0, 2, "0", "x64 component"),
            ("Component", 0, 4, "ClientExe", "x64 component"),
            ("Shortcut", 0, 4, "[INSTALLFOLDER]mirage-client.exe", "Shortcut"),
            ("FeatureComponents", 0, 0, "Optional", "FeatureComponents"),
            ("Media", 0, 2, "external.cab", "embedded cabinet"),
        ):
            with self.subTest(table=table, value=value):
                rows = tables()
                entry = list(rows[table][index])
                entry[field] = value
                rows[table][index] = tuple(entry)
                self.reject(rows, reason)

    def test_generated_registry_id_is_bound_to_the_shortcut_key_path(self):
        rows = tables()
        marker = "reg6BBA8B6F44907E95F29FF6AF68474A1F"
        rows["Registry"][0] = (marker, *rows["Registry"][0][1:])
        self.reject(rows, "StartMenuShortcut component")
        rows["Component"][-1] = (*rows["Component"][-1][:-1], marker)
        check_tables(rows, VERSION, self.originals)

    def test_only_the_per_user_integer_marker_is_allowed(self):
        for field, replacement in (
            (0, ""), (1, "2"), (1, "-1"), (2, r"Software\Other"), (3, "other"),
            (4, "1"), (4, "#0"), (5, "ClientExe"),
        ):
            with self.subTest(field=field, value=replacement):
                rows = tables()
                entry = list(rows["Registry"][0])
                entry[field] = replacement
                rows["Registry"][0] = tuple(entry)
                self.reject(rows, "Registry")
        rows = tables()
        rows["Registry"].append(("Other", "1", r"Software\Mirage", "extra", "#1", "StartMenuShortcut"))
        self.reject(rows, "Registry")
        rows["Registry"].clear()
        self.reject(rows, "Registry")
        del rows["Registry"]
        self.reject(rows, "Registry")

    def test_shortcut_requires_one_unconditional_registry_keyed_component(self):
        for field, replacement in ((0, "Other"), (1, "INSTALLFOLDER"), (2, "256"),
                                   (2, "4"), (3, "NOT Installed"), (4, "")):
            with self.subTest(field=field, value=replacement):
                rows = tables()
                entry = list(rows["Component"][-1])
                entry[field] = replacement
                rows["Component"][-1] = tuple(entry)
                self.reject(rows, "StartMenuShortcut component")
        rows = tables()
        rows["Component"].pop()
        self.reject(rows, "StartMenuShortcut component")
        rows = tables()
        rows["Component"].append(("Other", "INSTALLFOLDER", "256", "", "GuiExe"))
        self.reject(rows, "StartMenuShortcut component")

    def test_upgrade_range_and_downgrade_guard(self):
        for index, field, value in ((0, 2, "0.2.2"), (1, 1, "0.2.4"), (1, 4, "1")):
            with self.subTest(index=index, field=field):
                rows = tables()
                entry = list(rows["Upgrade"][index])
                entry[field] = value
                rows["Upgrade"][index] = tuple(entry)
                self.reject(rows, "Upgrade")
        rows = tables()
        rows["LaunchCondition"] = [("WIX_DOWNGRADE_DETECTED",)]
        self.reject(rows, "downgrade condition")

    def test_rejects_cleanup_of_shared_programs_folder(self):
        rows = tables()
        rows["_Tables"].append(("RemoveFile",))
        rows["RemoveFile"] = [("CleanupShortcut", "StartMenuShortcut", "", "ProgramMenuFolder", "2")]
        self.reject(rows, "file or folder cleanup")

    def test_same_size_cabinet_substitutions_are_rejected(self):
        for key, (name, data) in PAYLOAD.items():
            with self.subTest(key=key):
                file = self.cabinet / key
                file.write_bytes(data[::-1])
                check_tables(tables(), VERSION, self.originals)  # Size still agrees.
                with self.assertRaisesRegex(ValueError, "payload differs for " + name):
                    compare_payload(self.cabinet, self.originals)
                file.write_bytes(data)

    def test_missing_and_extra_cabinet_members_are_rejected(self):
        extra = self.cabinet / "Unexpected"
        extra.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "cabinet members"):
            compare_payload(self.cabinet, self.originals)
        extra.unlink()
        (self.cabinet / "WintunDll").unlink()
        with self.assertRaisesRegex(ValueError, "cabinet members"):
            compare_payload(self.cabinet, self.originals)


if __name__ == "__main__":
    unittest.main()
