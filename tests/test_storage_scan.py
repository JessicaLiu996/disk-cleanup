"""Regression fixtures for the read-only scanner; no host directories are scanned."""
import io
import json
import os
import plistlib
import shutil
import subprocess
import time
import sys
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import scan_disk as scan
import storage_overview as overview


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name).resolve()
        self.args = Namespace(min_target_mb=1, min_file_mb=1, stale_days=30)

    def file(self, name, mib=1):
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as out:
            for _ in range(mib):
                out.write(b"x" * scan.MIB)
        return path

    def scanner(self, system="macOS"):
        report = scan.StorageScan(system, self.args, self.home)
        report.categories = {p: c for p, c in report.categories.items() if p.is_relative_to(self.home)}
        report.extra_roots.clear()
        return report

    def test_mixed_profile_and_unknown_children(self):
        profile = "Library/Application Support/Google/ChromeDebug/Default/"
        self.file(profile + "Bookmarks")
        self.file(profile + "Cache/Cache_Data/a")
        self.file("Library/Caches/Unmapped/part")
        self.file("Library/Containers/mixed/Data/Library/Caches/part")
        self.file("Library/Containers/mixed/Data/Documents/part")
        report = self.scanner()
        report.run()
        selected = {str(Path(c.path).relative_to(self.home)) for c in report.candidates}
        self.assertEqual(selected, {profile + "Cache/Cache_Data"})
        observed = {str(Path(row["path"]).relative_to(self.home)): row["status"] for row in report.findings}
        self.assertEqual(observed[profile + "Bookmarks"], "保护")
        for name in ("Library/Caches/Unmapped", "Library/Containers/mixed/Data/Library/Caches",
                     "Library/Containers/mixed/Data/Documents"):
            self.assertEqual(observed[name], "未知")

    def test_archive_counted_once_at_cli(self):
        archive = self.file("Downloads/archive.zip", 101)
        before = archive.stat()
        for fmt in ("markdown", "json"):
            report = self.scanner()
            disk = dict(mount="/", total_bytes=200*scan.MIB, free_bytes=99*scan.MIB,
                        used_bytes=101*scan.MIB, used_percent=50.5)
            stream = io.StringIO()
            with patch.object(scan, "StorageScan", return_value=report), patch.object(scan, "detect_os", return_value="macOS"), \
                 patch.object(scan, "storage_summary", return_value=(disk, [])), patch.object(scan, "safe_run", return_value=None), \
                 patch.object(scan, "package_overview", return_value={}), \
                 patch.object(sys, "argv", ["scan_disk", "--format", fmt]), redirect_stdout(stream):
                self.assertEqual(scan.main(), 0)
            if fmt == "json":
                result = json.loads(stream.getvalue())
                self.assertEqual(len(result["candidates"]), 1)
                self.assertEqual(result["totals"]["yellow"], result["candidates"][0]["size_bytes"])
                self.assertEqual(result["candidates"][0]["path"], str(archive))
                self.assertEqual(result["estimated_reclaimable_bytes"], 0)
            else:
                self.assertIn("大体积压缩包", stream.getvalue())
        self.assertEqual(archive.stat().st_mtime_ns, before.st_mtime_ns)

    def test_link_protected_and_overview_only(self):
        self.file("Pictures/Example.photoslibrary/originals/data")
        self.file("Applications/Example.app/Contents/data")
        self.file(".ssh/key")
        self.file("Library/Caches/pip/state.db")
        self.file("Library/Caches/pip/ordinary-cache")
        (self.home / "Library/Caches/pip/linked").symlink_to(self.home / ".ssh", target_is_directory=True)
        report = self.scanner()
        seen = []
        native = os.scandir
        def checked(path):
            seen.append(Path(path))
            return native(path)
        with patch.object(os, "scandir", side_effect=checked):
            report.run()
        self.assertEqual(report.candidates, [])
        for excluded in ("Pictures", "Applications", ".ssh", "Library/Caches/pip/linked"):
            self.assertNotIn(self.home / excluded, seen)
        self.assertTrue(report.coverage()["issue_count"])

    def test_partial_and_hard_links(self):
        p = self.file(".npm/_cacache/one")
        os.link(p, p.with_name("two"))
        blocked = self.home / "Library/Caches/pip/inaccessible"
        blocked.mkdir(parents=True)
        self.file("Library/Caches/pip/data")
        report = self.scanner()
        native = os.scandir
        def restricted(path):
            if path == blocked:
                raise PermissionError()
            return native(path)
        with patch.object(os, "scandir", side_effect=restricted):
            report.run()
        self.assertEqual([x.app for x in report.candidates], ["npm"])
        self.assertEqual(report.candidates[0].reclaimable_bytes, 0)
        self.assertIn("PermissionError", report.coverage()["by_reason"])
        self.assertLess(report.candidates[0].size_bytes, 2 * scan.MIB)

    def test_developer_and_documents_on_each_platform(self):
        self.file(".npm/_cacache/item")
        self.file("Documents/file.pdf")
        for system in ("Linux", "Windows", "macOS"):
            with self.subTest(system=system):
                report = self.scanner(system)
                report.run()
                self.assertTrue(any(c.tier == "yellow" and c.app == "个人大文件" for c in report.candidates))
                if system != "Windows":
                    self.assertTrue(any(c.tier == "green" and c.app == "npm" for c in report.candidates))

    def test_verified_child_survives_protected_sibling_in_known_parent(self):
        parent = "Library/Developer/Xcode/DerivedData"
        self.file(parent + "/state.sqlite")
        obj = self.file(parent + "/Demo/Build/Intermediates.noindex/object.o")
        report = self.scanner()
        report.run()
        self.assertEqual([(c.tier, c.path) for c in report.candidates], [("green", str(obj.parent))])

    def test_scan_limit_marks_partial_known_cache(self):
        for i in range(12):
            self.file(".npm/_cacache/" + str(i))
        with patch.object(scan, "SCAN_ENTRY_LIMIT", 7):
            report = self.scanner()
            report.run()
        self.assertFalse(report.candidates)
        self.assertTrue(any("上限" in reason for reason in report.coverage()["by_reason"]))

    def test_recent_build_contents_prevent_stale_decision(self):
        self.file("Projects/demo/package.json", 0)
        dep = self.file("Projects/demo/node_modules/lib/dep.js", 51)
        root = self.home / "Projects/demo/node_modules"
        old = time.time() - 50 * 86400
        for d in (dep.parent, root):
            os.utime(d, (old, old))
        report = self.scanner()
        report.run()
        self.assertFalse(report.candidates)
        os.utime(dep, (old, old))
        report = self.scanner()
        report.run()
        self.assertEqual([c.path for c in report.candidates], [str(root)])

    def test_platform_specific_caches(self):
        for system, relative in (("Windows", "AppData/Local/D3DSCache/data"),
                                 ("Linux", ".cache/pip/data")):
            with self.subTest(system=system), patch.dict(os.environ, {"LocalAppData":str(self.home / "AppData/Local")}):
                item = self.file(relative)
                report = self.scanner(system)
                report.run()
                self.assertIn(str(item.parent), {c.path for c in report.candidates if c.tier == "green"})

    def test_old_image_needs_review(self):
        path = self.file("Downloads/personal-backup.iso", 6)
        old = time.time() - 50 * 86400
        os.utime(path, (old, old))
        report = self.scanner()
        report.run()
        self.assertEqual([(c.tier,c.path) for c in report.candidates], [("yellow",str(path))])

    def test_cli_does_not_write_bytecode(self):
        scripts = Path(scan.__file__).resolve().parent
        for name in ("scan_disk.py", "storage_overview.py"):
            shutil.copyfile(scripts / name, self.home / name)
        env = os.environ.copy()
        env.pop("PYTHONDONTWRITEBYTECODE", None)
        env.pop("PYTHONPYCACHEPREFIX", None)
        subprocess.run([sys.executable, str(self.home / "scan_disk.py"), "--help"],
                       check=True, env=env, stdout=subprocess.DEVNULL)
        self.assertEqual(sorted(p.name for p in self.home.iterdir()), ["scan_disk.py", "storage_overview.py"])

    def test_apfs_uses_container_capacity(self):
        def native(cmd):
            if "info" in cmd:
                return plistlib.dumps({"APFSContainerReference":"disk1"}).decode()
            data = {"Containers":[{"ContainerReference":"disk1","CapacityCeiling":100,
                                   "CapacityFree":40,"Volumes":[{"Name":"Data","Roles":["Data"],"CapacityInUse":55}]}]}
            return plistlib.dumps(data).decode()
        disk, vols = overview.storage_summary("macOS", native)
        self.assertEqual(disk["used_bytes"], 60)
        self.assertEqual(vols[0]["used_bytes"], 55)


if __name__ == "__main__":
    unittest.main()
