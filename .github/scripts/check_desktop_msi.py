"""Check a trusted build's MSI database and cabinet without installing the product."""

import argparse
import ctypes as ct
import hashlib
import json
import os
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

FILES = {"GuiExe": "mirage-client-gui.exe", "ClientExe": "mirage-client.exe", "WintunDll": "wintun.dll"}
UPGRADE_CODE = "{77664ED8-DDA2-49B7-9907-57EFA7D03828}"
TABLES = {
    "Property": "Property Value",
    "File": "File Component_ FileName FileSize",
    "Component": "Component Directory_ Attributes Condition KeyPath",
    "Directory": "Directory Directory_Parent DefaultDir",
    "Registry": "Registry Root Key Name Value Component_",
    "Shortcut": "Shortcut Directory_ Name Component_ Target Arguments WkDir",
    "Media": "DiskId LastSequence Cabinet",
    "FeatureComponents": "Feature_ Component_",
    "Upgrade": "UpgradeCode VersionMin VersionMax Language Attributes Remove ActionProperty",
    "InstallExecuteSequence": "Action Condition Sequence",
    "LaunchCondition": "Condition",
    "_Tables": "Name",
}


def read_tables(path):
    """Use Windows Installer read-only views. Do not open an installation session."""
    if os.name != "nt":
        raise OSError("Windows Installer is required to read an MSI")
    msi = ct.WinDLL("msi.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32

    def check(code):
        if code:
            raise ct.WinError(code)

    @contextmanager
    def handle(opener, *args):
        value = ct.c_uint()
        check(opener(*args, ct.byref(value)))
        try:
            yield value
        finally:
            msi.MsiCloseHandle(value)

    def rows(db, table, columns):
        selected = ", ".join(f"`{c}`" for c in columns)
        query = f"SELECT {selected} FROM `{table}`"
        with handle(msi.MsiDatabaseOpenViewW, db, query) as view:
            check(msi.MsiViewExecute(view, 0))
            while True:
                record = ct.c_uint()
                code = msi.MsiViewFetch(view, ct.byref(record))
                if code == 259:  # ERROR_NO_MORE_ITEMS
                    return
                check(code)
                try:
                    row = []
                    for index in range(1, len(columns) + 1):
                        # Reject truncated fields, including overlong values.
                        buf = ct.create_unicode_buffer(4096)
                        size = ct.c_uint(len(buf))
                        check(msi.MsiRecordGetStringW(record, index, buf, ct.byref(size)))
                        row.append(buf.value)
                    yield tuple(row)
                finally:
                    msi.MsiCloseHandle(record)

    with handle(msi.MsiOpenDatabaseW, str(path.resolve(strict=True)), None) as db:
        return {name: list(rows(db, name, fields.split())) for name, fields in TABLES.items()}


def check_tables(tables, version, originals):
    def expect(condition, what):
        if not condition:
            raise ValueError(f"unexpected MSI {what}")

    def exact(table, expected):
        expect(sorted(tables[table]) == sorted(expected), table)

    props = dict(tables["Property"])
    for key, value in {"ProductVersion": version, "UpgradeCode": UPGRADE_CODE,
                       "ProductName": "Mirage", "ALLUSERS": "1"}.items():
        expect(props.get(key) == value, key)
    exact("Upgrade", [
        (UPGRADE_CODE, "", version, "", "1", "", "WIX_UPGRADE_DETECTED"),
        (UPGRADE_CODE, version, "", "", "2", "", "WIX_DOWNGRADE_DETECTED"),
    ])
    expect(("NOT WIX_DOWNGRADE_DETECTED",) in tables["LaunchCondition"], "downgrade condition")
    sequence = {action: int(number) for action, condition, number in tables["InstallExecuteSequence"]
                if not condition}
    order = ["FindRelatedProducts", "LaunchConditions", "InstallInitialize",
             "RemoveExistingProducts", "ProcessComponents", "InstallFiles", "InstallFinalize"]
    steps = [sequence.get(action, -1) for action in order]
    expect(steps[0] > 0 and all(a < b for a, b in zip(steps, steps[1:])), "upgrade sequence")
    expect(("RemoveFile",) not in tables["_Tables"], "file or folder cleanup")
    expect(("INSTALLFOLDER", "ProgramFiles64Folder", "Mirage") in tables["Directory"], "install folder")
    exact("Shortcut", [("MirageShortcut", "ProgramMenuFolder", "Mirage", "StartMenuShortcut",
                        "[INSTALLFOLDER]mirage-client-gui.exe", "", "INSTALLFOLDER")])
    exact("FeatureComponents", [("Main", key) for key in (*FILES, "StartMenuShortcut")])
    for key in FILES:
        expect((key, "INSTALLFOLDER", "256", "", key) in tables["Component"], f"x64 component {key}")
    # WiX generates the ID that links the shortcut to its HKCU integer marker.
    markers = tables.get("Registry", [])
    expect(len(markers) == 1 and markers[0] and markers[0][0], "Registry")
    marker_id = markers[0][0]
    exact("Registry", [(marker_id, "1", r"Software\Mirage", "installed", "#1", "StartMenuShortcut")])
    shortcut = ("StartMenuShortcut", "ProgramMenuFolder", "260", "", marker_id)
    expect(len(tables["Component"]) == len(FILES) + 1 and shortcut in tables["Component"],
           "StartMenuShortcut component")
    expect(len(tables["Media"]) == 1 and tables["Media"][0][:2] == ("1", "3")
           and tables["Media"][0][2].startswith("#"), "embedded cabinet")
    sizes = {}
    for key, name in FILES.items():
        info = (originals / name).lstat()
        expect(stat.S_ISREG(info.st_mode) and info.st_size > 0, f"build input {name}")
        sizes[key] = str(info.st_size)
    actual = [(key, component, name.split("|")[-1], size)
              for key, component, name, size in tables["File"]]
    expect(sorted(actual) == sorted((key, key, name, sizes[key]) for key, name in FILES.items()), "File")


def digest(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected a regular payload file")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def compare_payload(files, originals):
    if {p.name for p in files.iterdir()} != set(FILES):
        raise ValueError("unexpected MSI cabinet members")
    hashes = {}
    for key, name in FILES.items():
        hashes[name] = digest(files / key)
        if hashes[name] != digest(originals / name):
            raise ValueError(f"MSI payload differs for {name}")
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--checked-root", type=Path, required=True)
    parser.add_argument("--dark", type=Path, required=True, help="WiX v3 dark.exe")
    args = parser.parse_args()
    check_tables(read_tables(args.package), args.version, args.checked_root)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        # Decompile only our own build. WiX writes the embedded files by File ID.
        subprocess.run([args.dark.resolve(strict=True), "-nologo", "-x", "payload",
                        args.package.resolve(), "-o", "package.wxs"], cwd=root,
                       stdout=subprocess.DEVNULL, timeout=90, check=True)
        hashes = compare_payload(root / "payload" / "File", args.checked_root)
    print(json.dumps({"version": args.version, "msi_sha256": digest(args.package),
                      "payload_sha256": hashes}, sort_keys=True))


if __name__ == "__main__":
    main()
