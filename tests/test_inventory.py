"""Integration cases use a temporary home. No host drive or real package is scanned."""
import hashlib
import json
import os
import plistlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "scripts"))
import artifacts
import report
import scan_disk as scan
import storage_map


class InventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()

    def file(self, rel, data=b"x"):
        p = self.home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def run_scan(self, **options):
        args = Namespace(**dict(dict(scope="home", root=[], release=[], stale_days=30,
                                     category_total=[], metadata_only=False), **options))
        scanner = scan.StorageScan("macOS", args, self.home)
        scanner.run()
        data = report.build_report(scanner, args, {}, [], [], [])
        rows = data["storage_categories"]
        for row in rows:
            self.assertEqual(row["size_bytes"], sum(row[k] for k in (
                "safe_bytes", "review_bytes", "unknown_bytes", "keep_bytes")), row["name"])
        self.assertEqual(data["coverage"]["measured_bytes"],
                         sum(x["size_bytes"] for x in data["coverage"]["root_summaries"]))
        self.assertEqual(data["estimated_reclaimable_bytes"],
                         sum(x["reclaimable_bytes"] for x in data["candidates"]))
        self.assertEqual(sum(row["review_bytes"] for row in rows), data["totals"]["yellow"])
        return data

    def cli(self, *opts, success=True):
        proc = subprocess.run([sys.executable, "-B", str(HERE / "scripts/scan_disk.py"), *opts],
                              text=True, capture_output=True, env=dict(os.environ, HOME=str(self.home)))
        self.assertEqual(proc.returncode == 0, success, proc.stderr)
        return proc

    @staticmethod
    def info(build="8", platform="iphoneos", ident="org.example.demo"):
        return plistlib.dumps(dict(CFBundleIdentifier=ident, CFBundleShortVersionString="1.0",
                                  CFBundleVersion=build, DTPlatformName=platform))

    def ipa(self, relative, build="8", extract=False, receipt=False):
        path = self.file(relative, b"")
        items = {"Payload/Demo.app/Info.plist": self.info(build),
                 "Payload/Demo.app/Demo": b"program", "Symbols/extra": b"symbols"}
        with zipfile.ZipFile(path, "w") as z:
            for name, data in items.items():
                z.writestr(name, data)
                if extract:
                    self.file(path.parent / "ipa" / name, data)
        if receipt:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.file(path.parent / "ipa-verification.json", json.dumps({"ipaSha256": digest}).encode())
        return path

    def test_small_files_unknown_formats_and_deduplicated_roots(self):
        for i in range(80):
            self.file(f"Documents/team/inputs/{i}.newformat")
        self.file("Documents/team/inputs/empty", b"")
        root = self.home / "Documents"
        data = self.run_scan(root=[root, root / "team", root / "team/inputs/empty"], group_mb=0,
                             min_target_mb=9999, min_file_mb=9999)
        self.assertEqual(data["coverage"]["files"], 81)
        self.assertEqual(len(data["coverage"]["roots"]), 1)
        self.assertEqual(data["findings"][0]["files"], 81)
        self.assertEqual(data["findings"][0]["path"], str(root / "team/inputs"))
        self.assertEqual(data["coverage"]["unknown_bytes"], data["coverage"]["measured_bytes"])

    def test_references_and_scope_are_independent(self):
        self.file("Documents/tiny")
        values = self.run_scan(category_total=[("文稿", 10_000_000), ("照片", 1)])
        rows = {r["name"]: r for r in values["storage_categories"]}
        self.assertEqual(rows["文稿"]["gap_bytes"], 10_000_000 - rows["文稿"]["size_bytes"])
        self.assertEqual(rows["照片"]["status"], "未测得")
        self.assertIsNone(rows["应用程序"]["coverage_pct"])
        self.assertIsNone(rows["开发者"]["gap_bytes"])
        lower = self.run_scan(category_total=[("文稿", 1)])["storage_categories"][0]
        self.assertLess(lower["difference_bytes"], 0)
        self.assertIn("口径", lower["status"])
        self.assertEqual(scan.category_total("文稿=22.46GB"), ("文稿", 22_460_000_000))
        self.assertEqual(scan.category_total("开发者=1MiB"), ("开发者", 1024**2))

    def test_cli_scoped_no_host_or_unrequested_reads(self):
        self.file("Documents/study/thing")
        self.file("Library/Caches/pip/out-of-scope")
        out = self.cli("--root", str(self.home / "Documents"), "--format", "json", "--metadata-only")
        data = json.loads(out.stdout)
        self.assertEqual(data["coverage"]["files"], 1)
        self.assertFalse(data["volumes"] or data["disk"] or data["docker"])
        self.assertNotIn("out-of-scope", out.stdout)
        self.assertEqual(data["coverage"]["scope"], "roots")
        self.cli("--root", str(self.home / "missing"), success=False)
        self.cli("--root", str(self.home), "--scope", "all", success=False)
        self.cli("--category-total", "文稿=1GB", "--category-total", "文稿=2GB", success=False)

    def test_green_not_filtered_by_threshold_and_unknown_sibling(self):
        self.file("Desktop/Project/package.json")
        p = self.file("Desktop/Project/.build/device/module-cache/sub/tiny.pcm")
        self.file("Desktop/Project/.build/device/bundle/newsource.custom")
        self.file("Desktop/Project/.build/device/ios-module-cache/user.swift")
        self.file("Desktop/Other/.build/device/module-cache/test.pcm")
        data = self.run_scan(min_target_mb=9999)
        self.assertEqual([c["path"] for c in data["candidates"]], [str(p.parent.parent)])
        self.assertEqual(data["candidates"][0]["category"], "文稿")
        self.assertGreater(data["estimated_reclaimable_bytes"], 0)

    def test_mixed_cache_states_and_nested_rules(self):
        base = "Library/Developer/Xcode/DerivedData/demo/Build/Intermediates.noindex"
        leaf = self.file(base + "/Pods.build/object.o")
        self.file(base + "/other.sqlite")
        self.file("Library/Caches/pip/Notes.pdf")
        self.file("Library/Caches/pip/cached-wheel")
        self.file("Library/Caches/pip/.env.production")
        data = self.run_scan()
        self.assertEqual([c["path"] for c in data["candidates"]], [str(leaf.parent)])
        self.assertTrue(any(r["status"] == "保护" for r in data["findings"]))

    def test_real_app_and_photo_data_are_counted_but_protected(self):
        self.file("Pictures/Library.photoslibrary/originals/001")
        self.file("Applications/Example.app/Contents/Info.plist", self.info())
        self.file("Library/Developer/CoreSimulator/Devices/demo/data/Library/Caches/tiny")
        self.file("Library/Developer/CoreSimulator/Devices/demo/data/Documents/No.ipa")
        data = self.run_scan()
        rows = {r["name"]: r for r in data["storage_categories"]}
        for name in ("照片", "应用程序"):
            self.assertGreater(rows[name]["keep_bytes"], 0)
        self.assertEqual(data["estimated_reclaimable_bytes"], 0)
        self.assertEqual(len(data["versions"]), 1)
        self.assertEqual([c["rule_id"] for c in data["candidates"]], ["apple-simulator-device"])

    def test_historical_output_must_not_swallow_deliverables(self):
        self.file("Projects/Sample/package.json")
        ipa = self.ipa("Projects/Sample/dist/Sample.ipa", build="9")
        self.file("Projects/Sample/build/device/Sample.app/Info.plist", self.info("8"))
        self.file("Projects/Sample/build/other.data")
        self.file("Projects/Sample/.build/sim/Sample.app/Info.plist", self.info("9", "iphonesimulator"))
        older = time.time() - 180 * 86400
        for entry in self.home.rglob("*"):
            os.utime(entry, (older, older))
        d = self.run_scan(release=["org.example.demo@1.0+9"])
        self.assertEqual({item["build"] for item in d["versions"]}, {"8", "9"})
        self.assertEqual([v["path"] for v in d["versions"] if v["matches_release"]], [str(ipa)])
        self.assertEqual(len(d["version_groups"]), 1)
        self.assertEqual(d["version_groups"][0]["copies"], 3)
        self.assertFalse(any(c["rule_id"] == "project-output" for c in d["candidates"]))
        self.assertEqual(d["estimated_reclaimable_bytes"], 0)

    def test_no_implicit_delivery_and_no_duplicate_by_version(self):
        self.ipa("Documents/A/First.ipa")
        self.ipa("Documents/B/Second.ipa", build="22")
        self.file("Documents/Dev.app/Info.plist", self.info("22"))
        d = self.run_scan()
        self.assertFalse(d["duplicates"] or d["candidates"])
        self.assertTrue(all(not v["matches_release"] for v in d["versions"]))
        verified = self.run_scan(release=["org.example.demo@1.0+8"])
        self.assertEqual(sum(v["matches_release"] for v in verified["versions"]), 1)
        self.assertTrue(any("后续构建" in r["status"] for r in verified["versions"]))
        other = self.run_scan(release=["org.example.demo@1.0+22"])
        self.assertEqual(sum("历史构建" in r["status"] for r in other["versions"]), 1)
        self.assertEqual(verified["estimated_reclaimable_bytes"], 0)
        self.assertTrue(all(c["tier"] == "yellow" for c in verified["candidates"]))

    def test_whole_copy_verification_and_receipt(self):
        original = self.ipa("Documents/test/Demo.ipa", extract=True, receipt=True)
        self.ipa("Documents/other/Demo.ipa", extract=True, receipt=False)
        d = self.run_scan()
        self.assertEqual([c["tier"] for c in d["candidates"]], ["green", "yellow"])
        self.assertTrue(all(c["path"].endswith("/ipa") for c in d["candidates"]))
        self.assertTrue(all(r["matched_files"] == 3 for r in d["verified_copies"]))
        self.assertEqual(d["candidates"][0]["path"], str(original.parent / "ipa"))
        self.assertFalse(any(v["matches_release"] for v in d["versions"]))

    def test_unverified_copies_stay_out_of_cleanup(self):
        for case in ("tampered", "extra", "missing", "broken", "ambiguous", "bad-receipt", "extra-dir"):
            path = self.ipa(f"Documents/{case}/Demo.ipa", extract=True, receipt=True)
            root = path.parent / "ipa"
            if case == "tampered":
                (root / "Symbols/extra").write_bytes(b"SYMBOLS")
            elif case == "extra":
                self.file(root / ".extra", b"secret")
            elif case == "missing":
                (root / "Symbols/extra").unlink()
            elif case == "broken":
                path.write_bytes(b"broken")
            elif case == "ambiguous":
                self.ipa(f"Documents/{case}/Other.ipa")
            elif case == "bad-receipt":
                self.file(path.parent / "ipa-verification.json", b'{"sha256":"invalid"}')
            elif case == "extra-dir":
                (root / "Other").mkdir()
        d = self.run_scan()
        self.assertEqual(len(d["verified_copies"]), 7)
        self.assertTrue(all(not c["verified"] for c in d["verified_copies"]))
        self.assertEqual(d["estimated_reclaimable_bytes"], 0)
        self.assertFalse(d["candidates"])

    def test_unsafe_zip_and_broken_plist_do_not_escape(self):
        self.file("Documents/Bad.app/Info.plist", b"<?xml version='1.0'?><plist>")
        path = self.file("Downloads/Test.zip", b"")
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("../escape", "no")
        path = self.file("Downloads/Test2.zip", b"")
        with zipfile.ZipFile(path, "w") as z:
            symlink = zipfile.ZipInfo("shortcut")
            symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(symlink, b"other")
        data = self.run_scan(verify_duplicates=True)
        self.assertTrue(all("inspection_error" in z for z in data["archives"]))
        self.assertFalse((self.home / "escape").exists())
        self.assertFalse(data["estimated_reclaimable_bytes"])

    def test_metadata_only_never_opens_archives_or_hashes(self):
        self.ipa("Documents/x/App.ipa", extract=True, receipt=True)
        self.file("Documents/Project.app/Info.plist", self.info())
        with patch.object(artifacts, "checked_zip", side_effect=AssertionError()), \
             patch.object(artifacts, "app_metadata", side_effect=AssertionError()), \
             patch.object(artifacts, "file_hash", side_effect=AssertionError()):
            data = self.run_scan(metadata_only=True, verify_duplicates=True)
        self.assertFalse(data["verified_copies"] or data["estimated_reclaimable_bytes"])

    def test_duplicate_contents_same_size_and_hardlinks(self):
        first = self.file("Documents/nested/a.odd", b"thing")
        self.file("Documents/b.zzz", b"thing")
        self.file("Documents/other.zzz", b"THING")
        self.file("Documents/.env", b"thing")
        link = self.file("Documents/linked", b"thing")
        os.link(link, link.with_name("two"))
        self.assertFalse(self.run_scan()["duplicates"])
        data = self.run_scan(verify_duplicates=True)
        self.assertEqual(len(data["duplicates"]), 1)
        self.assertEqual(data["duplicates"][0]["paths"], sorted([str(first), str(self.home / "Documents/b.zzz")]))
        self.assertEqual(data["estimated_reclaimable_bytes"], 0)

    def test_identical_app_tree_is_not_inferred_from_bundle_id(self):
        for location in ("a", "b", "c"):
            self.file(f"Documents/{location}/App.app/Info.plist", self.info())
            self.file(f"Documents/{location}/App.app/App", b"code" if location != "c" else b"CODE")
        d = self.run_scan(verify_duplicates=True)
        self.assertEqual(len(d["duplicates"]), 1)
        self.assertEqual(d["duplicates"][0]["kind"], "app")
        self.assertEqual(len(d["duplicates"][0]["paths"]), 2)
        self.assertFalse(d["estimated_reclaimable_bytes"])

    def rule(self, **changes):
        fields = dict(id="demo-previews", systems=["macOS"], tier="yellow", app="Demo",
                      patterns=["@/.render/*/previews"], name="预览", evidence="已核对重建路径",
                      action="核实后再决定", impact="重建耗时")
        return dict(fields, **changes)

    def write_map(self, *rules):
        return self.file(storage_map.LOCAL, json.dumps(dict(version=1, rules=rules)).encode())

    def test_local_map_reloaded_and_isolated(self):
        self.file("Projects/demo/package.json", b"{}")
        self.file("Projects/demo/.render/high/previews/data")
        self.file("Projects/no-marker/.render/high/previews/data")
        self.file("Projects/demo/.render/high/originals/data")
        self.file("Projects/demo/.render/nested/deeper/previews/data")
        path = self.write_map(self.rule())
        active = storage_map.StorageMap("macOS", self.home)
        self.assertIn("demo-previews", active.loaded)
        data = self.run_scan(root=[self.home / "Projects"], map=path)
        self.assertEqual(len(data["candidates"]), 1)
        self.assertEqual(data["candidates"][0]["evidence"], "已核对重建路径")
        self.assertEqual(data["estimated_reclaimable_bytes"], 0)
        isolated = self.run_scan(root=[self.home / "Projects"])
        self.assertFalse(isolated["candidates"])
        self.write_map(self.rule(tier="red"))
        self.assertFalse(self.run_scan(map=path)["candidates"])

    def test_prohibit_unsafe_custom_rules(self):
        for mutation in (dict(tier="green"), dict(evidence=""), dict(patterns=["/"]),
                         dict(category="照片"), dict(patterns=["~/../Documents/a"]),
                         dict(patterns=["@/*/previews"]), dict(patterns=["~/Documents/**/foo"]),
                         dict(patterns=["~/Library/Caches/pip"]), dict(patterns=["~/Documents/[a-z]"]),
                         dict(notes="unknown"), dict(id="pip-3")):
            with self.subTest(mutation):
                self.write_map(self.rule(**mutation))
                with self.assertRaises(ValueError):
                    storage_map.StorageMap("macOS", self.home)
        self.write_map(self.rule(), self.rule())
        with self.assertRaises(ValueError):
            storage_map.StorageMap("macOS", self.home)

    def test_protected_root_cannot_be_bypassed_by_drilldown(self):
        secret = self.file(".ssh/test/private")
        child = self.file("Applications/Sample.app/Contents/Example")
        link = self.home / "alias"
        link.symlink_to(self.home / ".ssh", target_is_directory=True)
        for root in (secret.parent, child.parent, link, link / "test"):
            d = self.run_scan(root=[root])
            self.assertEqual(d["coverage"]["files"], 0)
            self.assertTrue(d["coverage"]["issue_count"])
            self.assertFalse(d["candidates"])

    def test_cli_complete_json_even_if_markdown_is_filtered(self):
        p = self.file("Documents/tiny.pdf")
        common = ["--root", str(p.parent), "--limit", "1", "--min-target-mb", "500"]
        json_out = json.loads(self.cli(*common, "--format", "json").stdout)
        self.assertEqual(len(json_out["candidates"]), 1)
        markdown = self.cli(*common).stdout
        self.assertNotIn("tiny.pdf", markdown)
        self.assertIn("未展开", markdown)
        self.assertIn("尚未判明", markdown)
        self.assertIn("覆盖率", markdown)

    def test_zip_copies_optional_and_never_automatically_green(self):
        p = self.file("Downloads/Extract.zip", b"")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("inner/data", b"tiny")
        self.file("Downloads/Extract/inner/data", b"tiny")
        self.assertFalse(self.run_scan()["verified_copies"])
        d = self.run_scan(verify_duplicates=True)
        self.assertTrue(d["verified_copies"][0]["verified"])
        self.assertFalse(d["estimated_reclaimable_bytes"])
        self.assertEqual(len([r for r in d["candidates"] if r["rule_id"] == "verified-copy"]), 1)

    def test_package_inside_protected_archive_and_read_only_manifest(self):
        archive = "Library/Developer/Xcode/Archives/2025-02-01/Example.xcarchive"
        self.file(archive + "/Info.plist", plistlib.dumps(
            {"ApplicationProperties": plistlib.loads(self.info())}))
        self.file(archive + "/dSYMs/Example.app.dSYM/Contents/symbols")
        self.file(archive + "/Products/Applications/Example.app/Info.plist", self.info())
        def fingerprint():
            return [(str(p), p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
                    for p in sorted(self.home.rglob("*")) if p.is_file()]
        before = fingerprint()
        d = self.run_scan()
        self.assertEqual(before, fingerprint())
        self.assertEqual(len(d["versions"]), 1)
        self.assertEqual(d["versions"][0]["status"], "保留发布归档")
        self.assertEqual(d["versions"][0]["build"], "8")
        self.assertFalse(d["candidates"])

    def test_recursive_mixed_directory_accounting(self):
        prefix = "Library/Caches/pip"
        child = self.file(prefix + "/a/inner/cache.something")
        self.file(prefix + "/a/inner/more")
        self.file(prefix + "/b/a.txt")
        self.file(prefix + "/other")
        self.file(prefix + "/database.sqlite")
        data = self.run_scan(group_mb=0)
        unknown = [row for row in data["findings"] if row["status"] == "未知"]
        self.assertEqual(sum(r["size_bytes"] for r in unknown), data["coverage"]["unknown_bytes"])
        self.assertTrue(any(r["path"] == str(child.parent) and r["files"] == 2 for r in unknown))
        self.assertFalse(data["candidates"])
        self.assertEqual(data["directory_rollups"][0]["files"], 5)
        self.assertTrue(any(r["path"] == str(child.parent) for r in data["directory_rollups"]))

    def test_simulator_embedded_photo_library_does_not_belong_to_personal_photos(self):
        base = "Library/Developer/CoreSimulator/Devices/demo/data"
        self.file(base + "/Media/Example.photoslibrary/photos/original")
        self.file(base + "/Library/other")
        d = self.run_scan()
        rows = {r["name"]: r for r in d["storage_categories"]}
        self.assertEqual(rows["照片"]["size_bytes"], 0)
        self.assertEqual(rows["开发者"]["review_bytes"], d["coverage"]["measured_bytes"])
        self.assertTrue(d["candidates"][0]["review_only"])
        self.assertFalse(d["estimated_reclaimable_bytes"])

    def test_managed_parent_preserved_when_zooming_into_project(self):
        base = "Library/Developer/CoreSimulator/Devices/test/data/Documents/project"
        self.file(base + "/package.json")
        self.file(base + "/.build/ios/module-cache/object.pcm")
        d = self.run_scan(root=[self.home / base])
        self.assertEqual(d["coverage"]["files"], 2)
        self.assertFalse(d["candidates"])

    def test_generated_library_requires_build_path_project_and_archive_header(self):
        base = "Projects/Example"
        self.file(base + "/package.json")
        prefix = base + "/.build/ios/Build/Products/Release-iphoneos/"
        good = self.file(prefix + "libMade.a", b"!<arch>\nexample")
        self.file(prefix + "libUnexpected.a", b"notes")
        self.file(base + "/libVendor.a", b"!<arch>\nvendor")
        self.file("Projects/Other/.build/ios/Build/Products/Release-iphoneos/libNo.a", b"!<arch>\nx")
        self.assertEqual([c["path"] for c in self.run_scan()["candidates"]], [str(good)])
        self.assertFalse(self.run_scan(metadata_only=True)["estimated_reclaimable_bytes"])

    def test_release_exact_build_and_simulator_never_equivalent(self):
        self.ipa("Documents/Export/App.ipa", build="2")
        self.file("Documents/.build/sim/App.app/Info.plist", self.info("2", "iphonesimulator"))
        self.file("Documents/.build/beta/App.app/Info.plist", self.info("2", ident="org.example.beta"))
        data = self.run_scan(release=["org.example.demo@1.0+2"])
        self.assertEqual([v["kind"] for v in data["versions"] if v["matches_release"]], [".ipa"])
        self.assertEqual(len(data["version_groups"]), 2)
        self.assertFalse(data["estimated_reclaimable_bytes"])

    def test_symlink_or_shared_file_never_proves_an_extraction(self):
        for name in ("symlink", "hardlink"):
            orig = self.ipa("Downloads/" + name + "/App.ipa", extract=True, receipt=True)
            member = orig.parent / "ipa/Symbols/extra"
            target = self.file(orig.parent / "outside", member.read_bytes())
            member.unlink()
            if name == "symlink":
                member.symlink_to(target)
            else:
                os.link(target, member)
        d = self.run_scan()
        self.assertFalse(d["estimated_reclaimable_bytes"])
        self.assertTrue(all(not item["verified"] for item in d["verified_copies"]))

    def test_linux_duplicate_mounts_and_network_filesystems(self):
        import storage_overview
        raw = json.dumps({"filesystems": [
            {"source": "/dev/vda1", "target": "/", "maj:min": "8:1"},
            {"source": "/dev/vda1", "target": "/same", "maj:min": "8:1"},
            {"source": "/dev/vda2", "target": "/storage", "maj:min": "8:2"},
            {"source": "/dev/loop7", "target": "/snap", "maj:min": "7:0"},
            {"source": "host:/share", "target": "/net", "maj:min": "0:5"}]})
        with patch.object(storage_overview, "usage", return_value={"used_bytes": 123}):
            _, volumes = storage_overview.storage_summary("Linux", lambda cmd: raw)
        self.assertEqual(scan.local_roots("Linux", self.home, volumes), [Path("/"), Path("/storage")])


if __name__ == "__main__":
    unittest.main()
