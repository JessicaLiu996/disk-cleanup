#!/usr/bin/env python3
"""Read-only storage inventory. No removal, extraction or report files are created."""
from __future__ import annotations

import argparse
import json
import os
import re
import platform
import shutil
import stat
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional, Sequence

if __name__ == "__main__":
    sys.dont_write_bytecode = True

from storage_overview import package_overview, scan_layout, storage_summary

INSTALLER_EXTS = {
    ".dmg",
    ".pkg",
    ".exe",
    ".msi",
    ".msix",
    ".iso",
    ".deb",
    ".rpm",
    ".appimage",
    ".xip",
}

ARCHIVE_EXTS = {
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
}

STALE_BUILD_DIRS = {"node_modules", "target", ".venv", "venv", ".next", "build", "dist"}

@dataclass
class Candidate:
    id: int
    tier: str  # "green", "yellow", "red"
    app: str
    name: str
    path: str
    size_bytes: int
    impact: str
    action: str
    is_symlink: bool = False
    reclaimable_bytes: int = 0
    category: str = ""
    files: int = 0
    rule_id: str = ""
    partial: bool = False
    volume: str = ""
    evidence: str = ""
    shared_bytes: int = 0
    review_only: bool = False


def fmt_bytes(num: int) -> str:
    if num is None:
        return "—"
    if num < 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(num)
    for unit in units:
        if val < 1000.0 or unit == units[-1]:
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1000.0
    return f"{val:.1f} TB"


def detect_os() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macOS"
    if sys_name == "windows":
        return "Windows"
    if sys_name == "linux" and not hasattr(sys, "getandroidapilevel"):
        return "Linux"
    raise SystemExit("当前支持 macOS、Windows 和 Linux 桌面系统。")


def safe_run(cmd: Sequence[str], timeout: int = 8) -> Optional[str]:
    if not shutil.which(cmd[0]):
        return None
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def scan_docker() -> list[dict]:
    out = safe_run(["docker", "system", "df", "--format", "{{json .}}"], timeout=6)
    if not out:
        return []
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


MIB = 1024 ** 2
# Unbounded by default. A finite test/diagnostic limit never makes a partial cache safe.
SCAN_ENTRY_LIMIT = None
PROTECTED_DIRS = {".git", ".svn", ".hg", ".ssh", ".gnupg", ".kube", ".aws", "keychains",
                  "indexeddb", "local storage", "session storage", "profile_main", "sdk_storage",
                  "database", "db", "volumes", "login data", "cookies", "bookmarks", ".docker"}

PROTECTED_FILES = {"bookmarks", "cookies", "login data", "history", "preferences", "docker.raw", "bookmarks.bak", "cookies-journal",
                   "ext4.vhdx", "credentials.toml"}
PERSONAL_TYPES = ARCHIVE_EXTS | INSTALLER_EXTS | {
    ".pdf", ".docx", ".pptx", ".xlsx", ".pages", ".key", ".mp4", ".mov", ".mkv", ".avi",
    ".wav", ".mp3", ".jpg", ".jpeg", ".png", ".heic", ".psd",
}


PROTECTED_DIRS |= {".pki", ".azure", "passwords", "keystore", "credentials", ".password-store", ".secrets"}
PROTECTED_FILES |= {".netrc", ".npmrc", "credentials", "auth.json", "login data-journal", ".git"}
PROTECTED_SUFFIX = (".db", ".sqlite", ".sqlite3", ".keychain-db", ".db-wal", ".db-shm",
                    ".sqlite-wal", ".sqlite-shm", ".sqlite3-shm", ".sqlite3-wal", ".p12",
                    ".p8", ".pem", ".pfx", ".kdbx", ".jks", ".key", ".mobileprovision", ".der", ".keystore")
BUNDLES = (".app", ".xcarchive", ".photoslibrary", ".dsym", ".framework", ".appex")
ARCHIVE_TYPES = ARCHIVE_EXTS | INSTALLER_EXTS | {".ipa", ".apk", ".jar", ".tar", ".zst", ".xz", ".cab"}
SECRET_DIRS = {".ssh", ".aws", ".pki", ".azure", ".gnupg", ".kube", ".password-store", ".secrets",
               "keychains", "passwords", "keystore", "credentials", "secrets"}
PROTECTED_DIRS |= SECRET_DIRS
RESTRICTED_AREAS = {"照片", "音乐", "邮件", "信息", "iCloud 云盘", "云盘", "macOS", "Windows", "系统", "其他用户与共享"}


@dataclass
class Footprint:
    size: int = 0
    exclusive: int = 0
    unresolved: int = 0
    complete: bool = True
    newest_mtime: float = 0
    contains_decision: bool = False
    files: int = 0
    pending_files: int = 0
    blocked: bool = False
    modules_only: bool = True
    compiled_only: bool = True
    source_or_state: bool = False
    # Tentative child details survive only if a matching parent turns out mixed.
    breakdown: Optional[list] = None
    grouped_bytes: int = 0
    grouped_files: int = 0

    def merge(self, child):
        self.size += child.size
        self.exclusive += child.exclusive
        self.unresolved += child.unresolved
        self.files += child.files
        self.pending_files += child.pending_files
        self.newest_mtime = max(self.newest_mtime, child.newest_mtime)
        self.complete &= child.complete
        self.contains_decision |= child.contains_decision
        self.blocked |= child.blocked
        self.modules_only &= child.modules_only
        self.compiled_only &= child.compiled_only
        self.source_or_state |= child.source_or_state
        if child.breakdown:
            if self.breakdown is None:
                self.breakdown = []
            self.breakdown.extend(child.breakdown)
            self.grouped_bytes += child.grouped_bytes
            self.grouped_files += child.grouped_files

    def remember(self, path, threshold):
        count = self.pending_files - self.grouped_files
        size = self.unresolved - self.grouped_bytes
        if count and size >= threshold:
            if self.breakdown is None:
                self.breakdown = []
            self.breakdown.append((path, size, count))
            self.grouped_bytes += size
            self.grouped_files += count


def metadata_only(st):
    return (getattr(st, "st_flags", 0) & getattr(stat, "SF_DATALESS", 0x40000000)
            or getattr(st, "st_file_attributes", 0) & 0x441400)


def protected(name):
    return (name in PROTECTED_FILES or name in PROTECTED_DIRS or name.startswith(".env")
            or name.endswith(PROTECTED_SUFFIX))


def local_roots(system, home, volumes):
    if system == "macOS":
        return [Path("/")] + [Path(v["mount"]) for v in volumes
                              if v.get("scope") == "附加本地卷" and v.get("mount")]
    if system == "Windows":
        return [Path(v["mount"]) for v in volumes if v.get("mount")] or [Path(home.anchor)]
    return [Path("/")] + [Path(v["mount"]) for v in volumes if v.get("mount") not in (None, "/")]


class StorageScan:
    def __init__(self, system, args, home=None):
        import artifacts
        import storage_map

        self.artifacts = artifacts.Inventory(getattr(args, "release", []))
        self.maps = storage_map
        self.system = system
        self.home = home or Path.home()
        self.args = args
        self.scope = getattr(args, "scope", "focused")
        self.requested = [Path(p).expanduser().absolute() for p in getattr(args, "root", [])]
        self.map = storage_map.StorageMap(system, self.home, getattr(args, "map", None),
                                          not self.requested and home is None)
        self.categories, self.summaries = scan_layout(system, self.home)
        self.extra_roots = {p for p in self.map.exact if not p.is_relative_to(self.home)}
        self.volumes = []
        self.roots = []
        self.by_category = Counter()
        self.buckets = defaultdict(Counter)
        self.partial = set()
        self.home_sizes = []
        self.candidates = []
        self.findings = []
        self.issue_count = self.finding_count = self.entries = self.files = 0
        self.issues = []
        self.issue_counts = Counter()
        self.files_per_category = Counter()
        self.paths_per_issue = defaultdict(Counter)
        self.large_files = []
        self.root_sizes = []
        self.directories_by_size = []
        self.hard_links = set()
        self.directories = set()
        self.device_bytes = Counter()
        self.cutoff = time.time() - args.stale_days * 86400
        self.limit = getattr(args, "max_entries", None) or SCAN_ENTRY_LIMIT
        self.read_artifacts = not getattr(args, "metadata_only", False)
        self.verify = self.read_artifacts and getattr(args, "verify_duplicates", False)
        self.group_at = getattr(args, "group_mb", 1) * MIB
        self.duplicates = []
        self.ignored = Counter()
        self.hardlink_bytes = 0


    def issue(self, path, reason, category):
        self.partial.add(category)
        self.issue_count += 1
        self.issue_counts[reason] += 1
        self.paths_per_issue[category][reason] += 1
        if len(self.issues) < 32:
            self.issues.append(dict(path=str(path), reason=reason))
        return Footprint(complete=False, blocked=True)

    def observe(self, path, size, status, reason, count=1, category=""):
        self.finding_count += 1
        self.findings.append(dict(path=str(path), size_bytes=size, files=count, category=category,
                                  status=status, reason=reason))

    def root_category(self, path):
        for p in (path, *path.parents):
            if p in self.categories:
                return self.categories[p]
        return "其他分类"

    def selected_roots(self):
        if self.requested:
            return sorted(set(self.requested), key=lambda p: (len(p.parts), str(p)))
        if self.scope == "all":
            return local_roots(self.system, self.home, self.volumes)
        if self.scope == "home":
            return [self.home]
        external = {p for p in self.extra_roots if str(p).startswith(("/Library/Caches/", "/var/cache/"))}
        return [self.home] + sorted(p for p in external if not any(a in external for a in p.parents))


    def run(self):
        visited = []
        for root in self.selected_roots():
            category = self.root_category(root)
            try:
                if (".." in root.parts or root.resolve(strict=True) != root or
                        any(protected(p.name.casefold()) or p.name.casefold().endswith(BUNDLES)
                            for p in root.parents if p != self.home
                            and not (self.system == "macOS" and p == Path("/Volumes")))):
                    self.issue(root, "根路径经过链接、包或保护区", category)
                    continue
                st = root.lstat()
                if any(root.is_relative_to(parent) and st.st_dev in devices for parent, devices in visited):
                    continue
                if (st.st_dev, st.st_ino) in self.directories:
                    continue
                if metadata_only(st):
                    self.issue(root, "云端占位项，未下载", category)
                    continue
                self.boundary = root
                self.devices = {st.st_dev}
                if self.system == "macOS" and root == Path("/"):
                    # Data-volume firmlinks are presented under /Users, /Library, etc.
                    for p in (self.home, Path("/System/Volumes/Data")):
                        try:
                            self.devices.add(p.stat().st_dev)
                        except OSError:
                            pass
                visited.append((root, self.devices))
                self.roots.append(str(root))
                # Starting a fresh drill-down must not bypass an enclosing
                # backup, managed simulator, protected data area or in-app rule.
                managed = False
                if self.requested:
                    for ancestor in root.parents:
                        parent_rule = self.map.for_path(ancestor, True, root)
                        if parent_rule and (parent_rule["tier"] == "red" or parent_rule.get("check") == "review"):
                            managed = True
                            break
                result = self.walk(root, st, category, False, managed, 0)
                self.root_sizes.append(dict(path=str(root), size_bytes=result.size,
                                            files=result.files, partial=not result.complete))
            except (OSError, RuntimeError) as exc:
                if self.requested or not isinstance(exc, FileNotFoundError):
                    self.issue(root, type(exc).__name__, category)
        self.findings.sort(key=lambda r: (-r["size_bytes"], r["path"]))
        self.directories_by_size.sort(key=lambda item: (-item["size_bytes"], item["path"]))
        self.duplicates = self.artifacts.duplicates()
        self.candidates.sort(key=lambda c: (("green", "yellow", "red").index(c.tier), -c.size_bytes, c.path))
        for i, c in enumerate(self.candidates, 1):
            c.id = i

    def blocked_root(self, path, name):
        if self.scope == "focused" and not self.requested and path in (
                self.home / "Pictures", self.home / "Music", self.home / "Applications"):
            return "快速模式仅概览"
        if self.system != "Windows" and str(path) in {
                "/dev", "/proc", "/sys", "/run", "/net", "/home/automount", "/System/Volumes", "/Volumes"}:
            return "系统挂载入口或虚拟文件系统"
        if ((path.parent in (Path("/Users"), Path("/home"))
             or (self.system == "Windows" and path.parent == self.home.parent))
                and path != self.home and name not in ("shared", "public")):
            return "其他用户，仅概览"
        if name in SECRET_DIRS or name.startswith(".env"):
            return "受保护目录，仅概览"
        return None

    def walk(self, path, st, inherited, inside, opaque, depth):
        category = self.categories.get(path, inherited)
        is_dir = stat.S_ISDIR(st.st_mode)
        name = path.name.casefold()
        if metadata_only(st):
            return self.issue(path, "云端占位项，未下载", category)
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            self.ignored["链接或联接"] += 1
            return Footprint(complete=False, blocked=True)
        if st.st_dev not in self.devices:
            return self.issue(path, "不同卷，分卷统计或未覆盖", category)
        if depth > 300:
            return self.issue(path, "目录深度超过安全限制", category)
        if self.limit and self.entries >= self.limit:
            return self.issue(path, "扫描条目达到上限", category)
        self.entries += 1
        if is_dir:
            reason = self.blocked_root(path, name)
            if reason:
                return self.issue(path, reason, category)
            key = st.st_dev, st.st_ino
            if st.st_ino and key in self.directories:
                self.ignored["重复目录"] += 1
                return Footprint(complete=False, blocked=True)
            if st.st_ino:
                self.directories.add(key)
        elif not stat.S_ISREG(st.st_mode):
            self.ignored["特殊文件"] += 1
            return Footprint(complete=False, blocked=True)

        protected_dir = is_dir and name in PROTECTED_DIRS
        managed_root = not opaque and (protected_dir or category in RESTRICTED_AREAS)
        opaque = opaque or managed_root
        personal = (not opaque and category in ("文稿", "开发者", "其他分类")
                    and (path.is_relative_to(self.home) or bool(self.requested)))
        user_file = personal and not inside
        if is_dir and not opaque and name.endswith(".photoslibrary"):
            category = "照片"
            opaque = True
        if is_dir and not opaque and name.endswith(".app") and not inside:
            if path.parent in (self.home / "Applications", Path("/Applications")):
                category = "应用程序"
        rule = None if opaque else self.map.for_path(path, is_dir, self.boundary)
        if rule and rule.get("check") == "build-review" and not owned(st):
            rule = None
        if rule and rule.get("category") and category != "文稿":
            category = rule["category"]
        if is_dir and user_file and not rule:
            rule = self.project_rule(path)
        archive_copy = (is_dir and personal and not rule and self.read_artifacts
                        and ((name == "ipa" and self.maps.plain_directory(path / "Payload")) or (self.verify and path.parent == self.home / "Downloads"
                                               and self.maps.plain_file(path.with_name(path.name + ".zip")))))
        if is_dir:
            bundle = name.endswith(BUNDLES)
            reference = rule and (rule.get("check") == "review" or rule["tier"] == "red")
            children_opaque = opaque or bundle or archive_copy or bool(reference)
            children_inside = inside or bool(rule) or children_opaque
            result = self.walk_directory(path, category, children_inside, children_opaque, depth)
            result.newest_mtime = max(result.newest_mtime, st.st_mtime)
            if archive_copy and result.complete and not result.blocked:
                from artifacts import compare_folder
                pair = compare_folder(path, name == "ipa", self.boundary)
                if pair:
                    self.artifacts.copies.append(pair)
                    if pair["verified"]:
                        green = pair["kind"] == "ipa" and pair["receipt_match"]
                        rule = dict(app="IPA" if pair["kind"] == "ipa" else "ZIP",
                                    id="verified-copy", tier="green" if green else "yellow",
                                    name="已核实的解压副本", impact="已比对所有文件，保留独立原包",
                                    action="清理前重新核验原包和副本，仅处理解压目录")
                    else:
                        result.blocked = True
            archive = (name.endswith(".xcarchive")
                       and path.is_relative_to(self.home / "Library/Developer/Xcode/Archives"))
            if bundle and (not opaque or archive):
                record = None
                if name.endswith((".app", ".xcarchive")):
                    record = self.artifacts.bundle(path, result.size, self.read_artifacts and
                                                   (owned(st) or category == "应用程序"))
                if (personal and self.verify and name.endswith(".app") and result.complete
                        and not result.blocked and owned(st)):
                    self.artifacts.index_bundle(path, result.size, protected)
                if (not rule and name.endswith(".app") and personal and ".build" in path.parts
                        and not record["matches_release"]):
                    rule = dict(id="test-app", app="项目构建", name="测试应用", tier="yellow", check="review",
                                impact="同版本也可能包含不同功能", action="核对测试用途，逐项审查")
                if not rule:
                    self.retain(path, result, category, "保留应用、调试信息或归档")
                    result.blocked = True
            if managed_root or (opaque and not inside):
                self.retain(path, result, category, "系统管理或个人资料，仅统计")
                result.blocked = True
            if inside and not opaque and not rule:
                result.remember(path, self.group_at)
            if self.group_at == 0 and (not opaque or not inside) and result.files:
                self.directories_by_size.append(dict(
                    path=str(path), category=category, files=result.files, size_bytes=result.size,
                    partial=not result.complete, shared_bytes=result.size - result.exclusive))
            if path.parent == self.home and result.size:
                self.home_sizes.append(dict(name=path.name, path=str(path), size_bytes=result.size,
                                            truncated=not result.complete))
        else:
            result = self.regular(path, st, category)
            if not opaque and protected(name):
                self.retain(path, result, category, "凭据、应用状态或数据库")
                result.blocked = True
            elif not opaque and name.endswith(".ipa"):
                # A deliverable remains a deliverable even under dist/, build/ or a cache.
                record = self.artifacts.bundle(path, result.size, self.read_artifacts and owned(st))
                if self.verify and personal and owned(st):
                    self.artifacts.index_file(path, st, result.size)
                if personal and record["other_build"]:
                    rule = dict(app="IPA", name=record["status"], id="other-build", tier="yellow",
                                impact="其他构建可能用于回滚，构建号不能证明内容相同",
                                action="核对交付、签名和回滚需求后再决定")
                else:
                    self.retain(path, result, category, record["status"] + "，保留原包")
                    result.blocked = True
            elif not opaque and not inside and not rule:
                rule = self.personal_rule(path, st, category, user_file, result)
            if managed_root or (opaque and not inside):
                self.retain(path, result, category, "系统管理或个人资料，仅统计")
            if inside and not opaque and invalid_under_parent(name):
                result.source_or_state = True
        if not owned(st):
            result.blocked = True
        if not opaque and (rule or not inside):
            self.classify(path, st, result, rule, category, depth)
        if category != inherited:
            # Category boundaries cannot be swallowed by a container decision.
            result.blocked = True
            if result.pending_files:
                if opaque:
                    self.retain(path, result, category, "系统管理或个人资料，仅统计")
                else:
                    self.unknown(path, result, category)
        return result

    def walk_directory(self, path, category, inside, opaque, depth):
        result = Footprint()
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    if self.limit and self.entries >= self.limit:
                        result.merge(self.issue(path, "扫描条目达到上限", category))
                        break
                    child = path / entry.name
                    try:
                        s = child.lstat() if os.name == "nt" else entry.stat(follow_symlinks=False)
                        result.merge(self.walk(child, s, category, inside, opaque, depth + 1))
                    except OSError as exc:
                        result.merge(self.issue(child, type(exc).__name__, category))
        except OSError as exc:
            result.merge(self.issue(path, type(exc).__name__, category))
        return result

    def regular(self, path, st, category):
        size = st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size
        shared = st.st_nlink > 1
        if shared:
            key = st.st_dev, st.st_ino
            if st.st_ino and key in self.hard_links:
                size = 0
            self.hard_links.add(key)
            self.hardlink_bytes += size
        self.files += 1
        self.files_per_category[category] += 1
        self.device_bytes[st.st_dev] += size
        self.by_category[category] += size
        suffix = path.suffix.lower()
        return Footprint(size=size, exclusive=0 if shared else size, unresolved=size,
                         files=1, pending_files=1, newest_mtime=st.st_mtime,
                         modules_only=suffix in self.maps.MODULES, compiled_only=suffix in self.maps.COMPILED)

    def project_rule(self, path):
        if (path.name not in STALE_BUILD_DIRS or path == self.boundary
                or not self.maps.marker(path.parent)):
            return None
        return dict(id="project-output", app="项目依赖与构建", name=path.name,
                    tier="yellow", check="stale-tree",
                    impact="可能有本地修改或离线依赖，确认锁文件、构建方式和最近使用情况",
                    action="仅在确认可重建后移入废纸篓")

    def personal_rule(self, path, st, category, user_file, result):
        if not user_file:
            return None
        ext = path.suffix.lower()
        size = result.size
        large = size >= getattr(self.args, "min_file_mb", 200) * MIB
        if large and size:
            self.large_files.append(dict(path=str(path), category=category, size_bytes=size))
        if self.verify and owned(st):
            self.artifacts.index_file(path, st, size)
        if self.read_artifacts and owned(st) and ext in (".zip", ".apk", ".jar"):
            self.artifacts.archive(path, size)
        if category != "文稿" and path.parent != self.home:
            return None
        if ext in INSTALLER_EXTS:
            title = "安装包或磁盘镜像"
        elif ext in ARCHIVE_TYPES:
            title = ("大体积" if size >= 100 * MIB else "") + "压缩包"
        elif ext in PERSONAL_TYPES:
            title = "个人资料"
        else:
            return None
        return dict(app="个人大文件" if large else "个人文件", name=title, tier="yellow", id="personal",
                    impact="可能是唯一原件、备份或交付物，需核对用途",
                    action="逐项确认后才可移入废纸篓")

    @staticmethod
    def consume(result):
        result.unresolved = result.pending_files = 0
        result.contains_decision = True
        result.breakdown = None
        result.grouped_bytes = result.grouped_files = 0

    def retain(self, path, result, category, reason):
        if result.unresolved or result.pending_files:
            self.buckets[category]["keep"] += result.unresolved
            self.observe(path, result.unresolved, "保护", reason, result.pending_files, category)
        self.consume(result)

    def unknown(self, path, result, category, reason=None):
        if result.unresolved or result.pending_files:
            if not reason:
                reason = "本层剩余文件，用途未判明" if result.complete else "仅统计可访问部分，禁止整项清理"
            for subpath, size, count in result.breakdown or ():
                self.observe(subpath, size, "未知", reason, count, category)
            rest = result.pending_files - result.grouped_files
            if rest:
                self.observe(path, result.unresolved - result.grouped_bytes, "未知", reason, rest, category)
        self.consume(result)

    def classify(self, path, st, result, rule, category, depth):
        if not result.pending_files:
            return
        is_dir = stat.S_ISDIR(st.st_mode)
        if not rule:
            if depth == 0 or (is_dir and (
                    result.unresolved >= self.group_at or path.parent == self.home
                    or path.parent.name.casefold() in ("caches", "cache", ".cache", "data", "downloads")
                    or path.name.casefold() in ("caches", "cache", "tmp", "logs", "documents"))):
                self.unknown(path, result, category)
            return
        check = rule.get("check", "cache")
        tier = rule["tier"]
        if tier == "red":
            self.retain(path, result, category, rule["name"] + " · " + rule["impact"])
            return
        if check in ("stale-tree", "stale-file") and result.newest_mtime >= self.cutoff:
            self.retain(path, result, category, "近期有更新，保留")
            return
        valid = (result.complete and not result.blocked and not result.contains_decision)
        if check == "stale-tree" and result.source_or_state and path.name in {"build", "dist", "target"}:
            valid = False
        if check in ("modules", "compiled"):
            valid &= is_dir and (result.modules_only if check == "modules" else result.compiled_only)
        elif check == "library":
            valid &= not is_dir and path.suffix.lower() == ".a" and self.read_artifacts
            if valid:
                try:
                    with path.open("rb") as f:
                        valid = f.read(8) == b"!<arch>\n"
                except OSError:
                    valid = False
        elif check == "stale-file":
            valid &= not is_dir
        elif tier == "green" and rule["id"] != "verified-copy":
            valid &= is_dir and not result.source_or_state
        if check == "build-review" and (not is_dir or not owned(st)):
            valid = False
        if not valid and not (check == "review" and tier == "yellow" and not result.contains_decision):
            self.unknown(path, result, category, "含保护项、未读项、其他用途或已单独计数的子项")
            return
        # Account for each file once. Even when all its links are inside a cache,
        # a shared inode has no guaranteed recoverable size.
        safe = result.exclusive if tier == "green" else 0
        if tier == "green":
            self.buckets[category]["green"] += safe
            self.buckets[category]["keep"] += result.unresolved - safe
        else:
            self.buckets[category]["yellow"] += result.unresolved
        self.candidates.append(Candidate(
            id=0, tier=tier, app=rule["app"], name=rule["name"], path=str(path),
            size_bytes=result.unresolved, impact=rule["impact"], action=rule["action"],
            reclaimable_bytes=safe, category=category, files=result.pending_files,
            rule_id=rule["id"], partial=not valid, volume=str(self.boundary),
            evidence=rule.get("evidence", ""),
            shared_bytes=result.size - result.exclusive, review_only=check in ("review", "build-review")))
        self.consume(result)

    def coverage(self):
        return dict(scope="roots" if self.requested else self.scope, roots=self.roots,
                    root_summaries=self.root_sizes, entries=self.entries, files=self.files,
                    issue_count=self.issue_count, by_reason=dict(self.issue_counts),
                    examples=self.issues, finding_count=self.finding_count, ignored=dict(self.ignored),
                    known_shared_bytes=self.hardlink_bytes, hash_errors=self.artifacts.hash_errors,
                    partial_categories=sorted(self.partial), by_category=dict(self.paths_per_issue))

    def category_rows(self, references=None):
        references = references or {}
        names = set(self.by_category) | self.partial | set(references)
        if not self.requested:
            names |= set(self.categories.values())
        rows = []
        for name in sorted(names, key=lambda key: (-self.by_category[key], key)):
            measured = self.by_category[name]
            totals = self.buckets[name]
            unknown = measured - totals["green"] - totals["yellow"] - totals["keep"]
            if unknown < 0:
                raise RuntimeError("分类存在重复计量：" + name)
            ref = references.get(name)
            delta = ref - measured if ref is not None else None
            status = "部分可读" if name in self.partial else "已遍历可见路径"
            if not measured and not self.files_per_category[name]:
                status = "未测得（有跳过项）" if name in self.partial else "未测得"
            if delta is not None and delta < 0:
                status += "，超出参考值，需核对口径"
            rows.append(dict(name=name, size_bytes=measured, files=self.files_per_category[name],
                             total_bytes=ref if ref is not None else measured, reference_bytes=ref,
                             safe_bytes=totals["green"], review_bytes=totals["yellow"], keep_bytes=totals["keep"],
                             unknown_bytes=unknown, gap_bytes=max(0, delta) if delta is not None else None,
                             difference_bytes=delta, coverage_pct=percent(measured, ref),
                             analyzed_pct=percent(measured - unknown, measured), status=status))
        return rows


def owned(st):
    return not hasattr(os, "getuid") or st.st_uid == os.getuid()


def invalid_under_parent(name):
    # A cache path alone does not prove that its contents are disposable.
    return (protected(name) or name.endswith((".swift", ".py", ".m", ".mm", ".go", ".rs", ".java",
            ".tsx", ".jsx", ".md", ".txt", ".pages", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
            ".jpg", ".jpeg", ".heic", ".mov", ".mp4", ".ipa", ".dmg", ".psd", ".keynote"))
            or name in ("package.json", "package-lock.json", "cargo.toml", "pyproject.toml", "podfile",
                        "go.mod", "requirements.txt", "package.swift"))


def percent(value, total):
    return round(100 * value / total, 2) if total else None


def category_total(text):
    matched = re.fullmatch(r"([^=\x00-\x1f]{1,64})\s*=\s*(\d{1,16}(?:\.\d{1,8})?)\s*([KMGT]?I?B)?",
                           text.strip(), flags=re.I)
    if not matched or not matched[1].strip():
        raise argparse.ArgumentTypeError("格式应为 文稿=22.46GB 或 开发者=600MiB")
    from decimal import Decimal
    unit = (matched[3] or "B").upper()
    power = "BKMGT".find(unit[0])
    if power < 0:
        raise argparse.ArgumentTypeError("不支持的单位")
    return matched[1].strip(), int(Decimal(matched[2]) * (1024 if "I" in unit else 1000)**power)


def nonnegative(value):
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError("必须大于或等于零")
    return n


def cli():
    parser = argparse.ArgumentParser(description="只读盘点本地储存空间。不会删除、移动或解压文件。")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    location = parser.add_mutually_exclusive_group()
    location.add_argument("--scope", choices=("all", "home", "focused"), default="all",
                          help="默认遍历可访问的本地卷。home 仅用户目录，focused 快速检查常见路径")
    location.add_argument("--root", action="append", default=[], help="仅检查指定本地路径，可重复")
    parser.add_argument("--category-total", action="append", type=category_total, default=[],
                        help="同设备、同范围的分类参考值，示例 文稿=22.46GB，可重复")
    parser.add_argument("--map", help="改用指定的本机补充地图，内置地图始终启用")
    parser.add_argument("--check-map", action="store_true", help="校验地图后退出，不遍历文件")
    parser.add_argument("--release", action="append", default=[], help="已核实的交付标识 app.id@1.2.3+45，可重复")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--metadata-only", action="store_true", help="仅文件系统属性，不读包或文件内容")
    mode.add_argument("--verify-duplicates", action="store_true", help="额外读取个人文件比对同内容副本和 ZIP 解压目录")
    parser.add_argument("--stale-days", type=nonnegative, default=30, help="项目产物和日志的审查天数")
    parser.add_argument("--group-mb", type=nonnegative, default=1, help="未判明目录的汇总粒度（MiB），0 逐层显示")
    parser.add_argument("--min-file-mb", type=nonnegative, default=200, help="个人文件突出显示门槛（MiB）")
    parser.add_argument("--min-target-mb", type=nonnegative, default=0, help="只过滤 Markdown 候选展示（MiB）")
    parser.add_argument("--limit", type=nonnegative, default=20, help="Markdown 各明细组最多显示多少行，0 全部")
    parser.add_argument("--max-entries", type=nonnegative, default=0, help="仅诊断用，限制遍历条目，0 不限")
    parser.add_argument("--docker", action="store_true", help="另查本地 Docker 空间，只作参考")
    args = parser.parse_args()
    if args.root and args.docker:
        parser.error("--root 不查询范围外的 Docker 数据")
    if len(dict(args.category_total)) != len(args.category_total):
        parser.error("同一分类只能指定一个参考值")
    if any(not re.fullmatch(r"[a-zA-Z0-9.-]+@[\w.-]+\+[\w.-]+", token) for token in args.release):
        parser.error("--release 使用 app.id@1.2.3+45，须来自交付凭据")
    return parser, args


def main() -> int:
    parser, args = cli()
    from report import build_report, render
    system = detect_os()
    try:
        report = StorageScan(system, args)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    if args.check_map:
        print(json.dumps(dict(system=system, active_rules=len(report.map.loaded),
                              maps=[str(p) for p in report.map.paths]), ensure_ascii=False))
        return 0
    disk, volumes = ({}, []) if args.root else storage_summary(system, safe_run)
    report.volumes = volumes
    report.run()
    snapshots = []
    if system == "macOS" and not args.root:
        if args.scope == "focused" and not args.metadata_only:
            report.summaries["快速模式包索引（另列，不累加）"] = package_overview(report.home, safe_run)
        tm = safe_run(["tmutil", "listlocalsnapshots", "/"], timeout=5)
        if tm is not None:
            snapshots = [line.strip() for line in tm.splitlines() if "com.apple.TimeMachine" in line]
        report.summaries["本地快照"] = "容量由系统管理" if tm is not None else "无法取得快照清单"
    docker = []
    if args.docker:
        endpoint = safe_run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
        if not os.environ.get("DOCKER_HOST") and endpoint and endpoint.startswith(("unix://", "npipe://")):
            docker = scan_docker()
        else:
            report.summaries["Docker"] = "未确认本地端点，跳过"
    data = build_report(report, args, disk, volumes, snapshots, docker)
    if args.format == "json":
        json.dump(data, sys.stdout, ensure_ascii=False)
        print()
    else:
        render(data, args, fmt_bytes)
    return 0 if report.roots else 1


if __name__ == "__main__":
    sys.exit(main())
