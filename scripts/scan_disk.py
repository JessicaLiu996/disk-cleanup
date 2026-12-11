#!/usr/bin/env python3
"""
Strictly read-only cross-platform disk cleanup scanner (macOS / Windows / Linux).

Zero destructive operations: NEVER modifies, moves, or deletes any files.
Scans disk baseline, Top 5 user-directory hogs, cache-map targets (dev caches,
browser caches & Service Workers, Lark/Telegram/WeChat, macOS UUID containers),
stale downloads, stale project build dirs, large files, and app data—outputting
a deduplicated Green/Yellow/Red (L1/L2/L3) decision table in Markdown or JSON.
"""

from __future__ import annotations

import argparse
import json
import ntpath
import os
import platform
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
import stat
from pathlib import Path
if __name__ == "__main__":
    sys.dont_write_bytecode = True

from storage_overview import package_overview, scan_layout, storage_summary
from typing import List, Optional, Sequence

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
PROJECT_MANIFESTS = {
    "package.json",
    "Cargo.toml",
    "pyproject.toml",
    "requirements.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
}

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


def fmt_bytes(num: int) -> str:
    if num < 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(num)
    for unit in units:
        if val < 1000.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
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


def build_cache_map_targets(os_name: str) -> List[dict]:
    """Return high-precision targets aligned with references/cache-map.md."""
    targets: List[dict] = []

    def add(tier: str, app: str, name: str, patterns: Sequence[str], impact: str, action: str) -> None:
        targets.append(
            {
                "tier": tier,
                "app": app,
                "name": name,
                "patterns": list(patterns),
                "impact": impact,
                "action": action,
            }
        )

    # --- Cross-platform Dev Toolchains ---
    add("green", "uv", "uv 包缓存", ["~/Library/Caches/uv"] if os_name == "macOS" else (["%LocalAppData%\\uv\\cache"] if os_name == "Windows" else ["~/.cache/uv"]), "下次装包重下，无状态丢失", "uv cache prune / uv cache clean")
    add("green", "npm", "npm 缓存", ["~/.npm/_cacache"] if os_name != "Windows" else ["%LocalAppData%\\npm-cache"], "仅清 tarball 缓存，不动 node_modules", "npm cache clean --force")
    add("green", "pip", "pip 缓存", ["~/Library/Caches/pip"] if os_name == "macOS" else (["%LocalAppData%\\pip\\Cache"] if os_name == "Windows" else ["~/.cache/pip"]), "下次 pip install 重新下载 wheel", "pip cache purge")
    add("green", "yarn", "yarn 缓存", ["~/Library/Caches/Yarn"] if os_name == "macOS" else (["%LocalAppData%\\Yarn\\Cache"] if os_name == "Windows" else ["~/.cache/yarn"]), "自动重建", "yarn cache clean")
    add("green", "pnpm", "pnpm store", ["~/Library/pnpm/store"] if os_name == "macOS" else (["%LocalAppData%\\pnpm\\store"] if os_name == "Windows" else ["~/.local/share/pnpm/store"]), "仅移除未被引用的包", "pnpm store prune")
    add("green", "Go", "Go 构建缓存", ["~/Library/Caches/go-build"] if os_name == "macOS" else (["%LocalAppData%\\go-build"] if os_name == "Windows" else ["~/.cache/go-build"]), "下次 go build 自动重建", "go clean -cache")
    add("yellow", "Cargo", "Rust Cargo registry 缓存", ["~/.cargo/registry/cache", "~/.cargo/git/checkouts"], "下次编译重拉 crate（严禁碰 ~/.cargo/bin）", "仅清理 registry/cache")
    add("yellow", "Gradle", "Gradle 依赖缓存", ["~/.gradle/caches"], "下次构建重拉依赖", "清理 ~/.gradle/caches")
    add("yellow", "Maven", "Maven 本地仓库", ["~/.m2/repository"], "下次构建重拉依赖", "清理 ~/.m2/repository")
    add("yellow", "Playwright", "浏览器测试内核缓存", ["~/Library/Caches/ms-playwright", "~/.cache/ms-playwright", "%LocalAppData%\\ms-playwright", "~/.cache/puppeteer"], "下次运行自动化测试时重新下载", "删除不用的浏览器版本目录")
    add("yellow", "ML / LLM", "HuggingFace 模型缓存", ["~/.cache/huggingface"], "大模型重下极耗时，请按子目录逐项确认", "查看模型子目录后手动选择")
    add("yellow", "ML / LLM", "PyTorch 模型缓存", ["~/.cache/torch"], "预训练权重，请确认后清理", "按需清理子目录")
    add("yellow", "LM Studio", "本地模型", ["~/.lmstudio/models"], "下载成本高，需逐个模型确认", "在模型管理界面审查")
    add("yellow", "Ollama", "Ollama 本地大模型", ["~/.ollama/models"], "删后需重新 ollama pull", "使用 ollama rm <model>")

    if os_name == "macOS":
        # Dev & System
        add("green", "Homebrew", "Homebrew 下载缓存", ["~/Library/Caches/Homebrew"], "已下载安装包缓存", "brew cleanup --prune=all")
        add("green", "CocoaPods", "CocoaPods 缓存", ["~/Library/Caches/CocoaPods"], "Pod 缓存，自动重建", "pod cache clean --all")
        add("green", "Xcode", "Xcode DerivedData", ["~/Library/Developer/Xcode/DerivedData"], "编译产物与索引，打开项目自动重建", "清理 DerivedData")
        add("green", "Xcode", "项目编译中间产物",
            ["~/Library/Developer/Xcode/DerivedData/*/Build/Intermediates.noindex"],
            "下次编译时重建", "关闭正在构建的项目后仅清所列子目录")
        add("green", "Xcode", "Xcode 模拟器缓存", ["~/Library/Developer/CoreSimulator/Caches"], "模拟器缓存，自动重建", "退出模拟器后仅清该缓存目录")
        add("red", "Xcode", "发布归档", ["~/Library/Developer/Xcode/Archives"], "含发布归档及调试符号", "仅在 Xcode 中审查归档")
        add("yellow", "Xcode", "iOS DeviceSupport", ["~/Library/Developer/Xcode/iOS DeviceSupport"], "旧版本真机调试符号", "删除不再使用的旧 iOS 版本")
        # Browsers (Precision Subpaths!)
        add("green", "Chrome", "Chrome Service Worker 脚本缓存", ["~/Library/Application Support/Google/Chrome/*/Service Worker/ScriptCache"], "网页离线缓存（不动 IndexedDB/书签/登录态），先退出 Chrome", "退出 Chrome 后仅清所列脚本缓存")
        add("green", "ChromeDebug", "调试浏览器磁盘缓存", ["~/Library/Application Support/Google/ChromeDebug/*/Cache/Cache_Data"], "调试网页下次重新加载", "关闭调试浏览器后仅清所列缓存子目录")
        add("green", "Chrome", "Chrome 常规缓存 (仅 Cache)", ["~/Library/Caches/Google/Chrome/*/Cache", "~/Library/Caches/Google/Chrome/*/Code Cache"], "仅清缓存，不影响书签/密码/登录态", "退出 Chrome 后清理缓存目录")
        add("green", "Edge", "Edge 缓存与 Service Worker", ["~/Library/Caches/Microsoft Edge/*/Cache", "~/Library/Application Support/Microsoft Edge/*/Service Worker/ScriptCache"], "仅清缓存与 SW，不动登录态与书签", "退出 Edge 后清理")
        add("green", "Firefox", "Firefox 缓存 (cache2)", ["~/Library/Caches/Firefox/Profiles/*/cache2"], "仅清缓存，不动配置与书签", "退出 Firefox 后清理 cache2")
        add("green", "Arc", "Arc 浏览器缓存", ["~/Library/Caches/company.thebrowser.Browser"], "纯缓存，不影响账号与空间", "退出 Arc 后清理")
        # High-usage IM / Office Apps
        add("green", "飞书 / Lark", "飞书文档预览缓存 (profile_explorer)", ["~/Library/Application Support/LarkShell/aha/users/*/profile_explorer"], "仅清文档预览缓存（不动 profile_main/sdk_storage/database）", "先彻底退出飞书及 Helper 进程后清理")
        add("green", "Telegram", "Telegram 媒体缓存 (postbox/media)", ["~/Library/Group Containers/*Telegram*/account-*/postbox/media"], "查看时自动重下（严禁碰 postbox/db）", "先退出 Telegram 后清理 media 内容")
        add("yellow", "微信", "微信沙盒容器（仅统计，勿手删）", ["~/Library/Containers/com.tencent.xinWeChat"], "聊天记录与缓存混存，严禁手删哈希库", "请在微信「设置→通用→存储空间→管理」内清理")
        add("yellow", "废纸篓", "macOS 废纸篓 (~/.Trash)", ["~/.Trash"], "清空后无法直接恢复，请确认其中无误删文件", "确认后清空废纸篓")
        add("red", "iOS 备份", "本机 iOS 备份 (MobileSync)", ["~/Library/Application Support/MobileSync/Backup"], "含手机完整备份数据，高风险", "如需释放请在访达设备管理中正规删除")

    elif os_name == "Linux":
        add("green", "系统缩略图", "Thumbnails 缓存", ["~/.cache/thumbnails"], "自动重建", "清理 ~/.cache/thumbnails")
        add("green", "Chrome", "Chrome/Chromium 缓存与 Service Worker", ["~/.cache/google-chrome/*/Cache", "~/.cache/google-chrome/*/Code Cache", "~/.config/google-chrome/*/Service Worker/ScriptCache", "~/.cache/chromium/*/Cache"], "仅清缓存与 SW，不动登录态与书签", "退出浏览器后清理")
        add("green", "Firefox", "Firefox 缓存 (cache2)", ["~/.cache/mozilla/firefox/*/cache2"], "仅清缓存", "退出 Firefox 后清理 cache2")
        add("green", "Edge / Brave", "Edge/Brave 缓存", ["~/.cache/microsoft-edge/*/Cache", "~/.cache/BraveSoftware/Brave-Browser/*/Cache"], "仅清缓存", "退出浏览器后清理")
        add("green", "APT", "APT 软件包缓存（需用户自跑 sudo）", ["/var/cache/apt/archives"], "已下载 .deb 缓存，不代跑 sudo", "请自行运行：sudo apt clean")
        add("yellow", "回收站", "Linux 回收站 (~/.local/share/Trash)", ["~/.local/share/Trash/files"], "清空后不可恢复，请确认无重要文件", "确认后清空回收站")

    elif os_name == "Windows":
        add("green", "GPU 缓存", "DirectX / GPU 着色器缓存", ["%LocalAppData%\\D3DSCache", "%LocalAppData%\\NVIDIA\\DXCache", "%LocalAppData%\\AMD\\DxCache"], "自动重建", "清理着色器缓存目录")
        add("green", "Chrome", "Chrome 缓存与 Service Worker", ["%LocalAppData%\\Google\\Chrome\\User Data\\*\\Cache\\Cache_Data", "%LocalAppData%\\Google\\Chrome\\User Data\\*\\Code Cache", "%LocalAppData%\\Google\\Chrome\\User Data\\*\\Service Worker\\ScriptCache"], "仅清缓存与 SW，不动 IndexedDB/书签/登录态", "退出 Chrome 后清理")
        add("green", "Edge", "Edge 缓存与 Service Worker", ["%LocalAppData%\\Microsoft\\Edge\\User Data\\*\\Cache\\Cache_Data", "%LocalAppData%\\Microsoft\\Edge\\User Data\\*\\Code Cache", "%LocalAppData%\\Microsoft\\Edge\\User Data\\*\\Service Worker\\ScriptCache"], "仅清缓存与 SW，不动登录态", "退出 Edge 后清理")
        add("green", "Firefox", "Firefox 缓存 (cache2)", ["%LocalAppData%\\Mozilla\\Firefox\\Profiles\\*\\cache2"], "仅清缓存", "退出 Firefox 后清理")
        add("green", "飞书 / Lark", "飞书文档预览缓存 (profile_explorer)", ["%AppData%\\LarkShell\\aha\\users\\*\\profile_explorer", "%LocalAppData%\\LarkShell\\aha\\users\\*\\profile_explorer"], "仅清预览缓存（不动 profile_main 与数据库）", "退出飞书进程后清理")
        add("yellow", "微信", "微信数据目录（仅统计，勿手删）", ["%UserProfile%\\Documents\\WeChat Files"], "聊天记录与文件混存，严禁手删", "请在微信「设置→文件管理/存储空间」内清理")
        add("red", "Windows.old", "旧版系统升级备份", ["C:\\Windows.old"], "删后无法回退旧版 Windows，严禁手删", "使用系统自带磁盘清理 (cleanmgr) 或存储感知清理")

    return targets


def scan_docker() -> List[dict]:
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
BRANCH_ENTRY_LIMIT = 160_000
SCAN_ENTRY_LIMIT = 1_200_000
PROTECTED_DIRS = {".git", ".svn", ".hg", ".ssh", ".gnupg", ".kube", ".aws", "keychains",
                  "indexeddb", "local storage", "session storage", "profile_main", "sdk_storage",
                  "database", "db", "volumes", "login data", "cookies", "bookmarks"}
OVERVIEW_DIRS = {"applications", "cloudstorage", "mobile documents", "onedrive", "dropbox",
                 "google drive", "photo booth library"}
PROTECTED_FILES = {"bookmarks", "cookies", "login data", "history", "preferences", "docker.raw", "bookmarks.bak", "cookies-journal",
                   "ext4.vhdx", "credentials.toml"}
PERSONAL_TYPES = ARCHIVE_EXTS | INSTALLER_EXTS | {
    ".pdf", ".docx", ".pptx", ".xlsx", ".pages", ".key", ".mp4", ".mov", ".mkv", ".avi",
    ".wav", ".mp3", ".jpg", ".jpeg", ".png", ".heic", ".psd",
}


@dataclass
class Footprint:
    size: int = 0
    exclusive: int = 0
    unresolved: int = 0
    complete: bool = True
    newest_mtime: float = 0
    contains_decision: bool = False

    def merge(self, child):
        self.size += child.size
        self.exclusive += child.exclusive
        self.unresolved += child.unresolved
        self.newest_mtime = max(self.newest_mtime, child.newest_mtime)
        self.complete &= child.complete
        self.contains_decision |= child.contains_decision


class StorageScan:
    def __init__(self, system, args, home=None):
        self.system = system
        self.home = home or Path.home()
        self.args = args
        self.categories, self.summaries = scan_layout(system, self.home)
        self.overview_paths = {self.home / "Pictures", self.home / "Music"}
        if system == "macOS":
            self.overview_paths.update({self.home / "Library/Mail", self.home / "Library/Messages"})
        self.by_category = {}
        self.partial = set()
        self.home_sizes = []
        self.candidates = []
        self.findings = []
        self.issue_count = 0
        self.total_left = SCAN_ENTRY_LIMIT
        self.issues = []
        self.finding_count = 0
        self.issue_counts = {}
        self.package_sizes = {}
        self.installed_apps = set()
        self.hard_links = set()
        self.device_bytes = {}
        self.rules = {}
        self.wildcards = {}
        self.extra_roots = set()
        self.cutoff = time.time() - args.stale_days * 86400
        self.min_target = args.min_target_mb * MIB
        self.min_finding = max(1, args.min_target_mb) * MIB
        for rule in build_cache_map_targets(system):
            for pattern in rule["patterns"]:
                if pattern.startswith("~/"):
                    path = self.home / pattern[2:]
                else:
                    if system == "Windows":
                        path = Path(ntpath.expandvars(pattern).replace("\\", os.sep))
                    else:
                        path = Path(os.path.expandvars(pattern))
                if not path.is_absolute() or "%" in str(path) or path == self.home or path in self.home.parents:
                    continue
                if "*" in str(path):
                    self.wildcards.setdefault(os.path.normcase(path.name), []).append((path, rule))
                else:
                    self.rules[path] = rule
                    if not path.is_relative_to(self.home):
                        self.extra_roots.add(path)

    def rule_for(self, path):
        if path in self.rules:
            return self.rules[path]
        for pattern, rule in self.wildcards.get(os.path.normcase(path.name), ()):
            if path.match(str(pattern)):
                return rule
        return None

    def issue(self, path, reason, category):
        self.partial.add(category)
        self.issue_count += 1
        self.issue_counts[reason] = self.issue_counts.get(reason, 0) + 1
        if len(self.issues) < 24:
            self.issues.append(dict(path=str(path), reason=reason))
        return Footprint(complete=False)

    def observe(self, path, size, status, reason):
        if size >= self.min_finding:
            support = self.home / "Library/Application Support"
            if status == "未知" and self.installed_apps and path != support and path.is_relative_to(support):
                app = path.relative_to(support).parts[0].casefold()
                if not any(app in name or name in app for name in self.installed_apps if len(name) >= 3):
                    reason += "；未匹配常用安装位置的应用名，疑似残留，仍需核实"
            self.finding_count += 1
            self.findings.append(dict(path=str(path), size_bytes=size, status=status, reason=reason))
            if len(self.findings) > 100:
                self.findings.sort(key=lambda row: -row["size_bytes"])
                del self.findings[50:]
            return True
        return False

    def run(self):
        # Nested roots are visited from their outermost root exactly once.
        external = {p for p in self.categories if p.is_absolute() and not p.is_relative_to(self.home)
                    and p not in self.home.parents}
        external.update(self.extra_roots)
        roots = [self.home] + sorted(p for p in external if not any(a in external for a in p.parents))
        for root in roots:
            category = self.categories.get(root, "其他本地数据")
            try:
                st = root.lstat()
                if root != self.home and root.resolve() != root:
                    self.issue(root, "目标经由链接，仅概览", category)
                    continue
                self.entries_left = BRANCH_ENTRY_LIMIT
                self.walk(root, st, st.st_dev, category, False, 0)
            except FileNotFoundError:
                continue
            except OSError as exc:
                self.issue(root, type(exc).__name__, category)
        self.findings.sort(key=lambda row: -row["size_bytes"])
        del self.findings[50:]

    def walk(self, path, st, device, inherited, inside_rule, depth):
        category = self.categories.get(path, inherited)
        name = path.name.casefold()
        mode = st.st_mode
        is_dir = stat.S_ISDIR(mode)
        if (getattr(st, "st_flags", 0) & getattr(stat, "SF_DATALESS", 0x40000000)
                or getattr(st, "st_file_attributes", 0) & (0x1000 | 0x40000 | 0x400000)):
            return self.issue(path, "云端占位项，未下载", category)
        if (stat.S_ISLNK(mode) or getattr(st, "st_file_attributes", 0) & 0x400
                or st.st_dev != device or depth > 64):
            return self.issue(path, "链接、其他卷或深度上限", category)
        if min(self.entries_left, self.total_left) <= 0:
            return self.issue(path, "扫描条目达到上限", category)
        self.total_left -= 1
        self.entries_left -= 1
        if is_dir and (name in OVERVIEW_DIRS or name.endswith((".app", ".photoslibrary"))
                       or path in self.overview_paths):
            return self.issue(path, "仅概览，未展开", category)
        protected = (name in PROTECTED_DIRS or name in PROTECTED_FILES or name.startswith(".env")
                     or name.endswith((".db", ".sqlite", ".sqlite3", ".keychain-db", ".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm")))
        if is_dir and protected:
            # Do not inspect credential stores or databases to establish their contents.
            return self.issue(path, "受保护目录，仅概览", category)
        rule = self.rule_for(path)
        if not inside_rule and not rule and is_dir:
            rule = self.project_rule(path, st, category)
        if rule and rule["app"] in {"uv", "npm", "pip", "pnpm", "yarn", "Go", "Cargo", "Maven",
                                     "Gradle", "Playwright", "Homebrew", "CocoaPods", "Xcode", "ML / LLM", "LM Studio", "Ollama"}:
            category = "开发者"
        if is_dir:
            result = self.walk_directory(path, device, category, inside_rule or bool(rule), depth)
        elif stat.S_ISREG(mode):
            size = st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size
            # In-use blocks with links elsewhere may survive deleting any one path.
            shared = st.st_nlink > 1
            key = (st.st_dev, st.st_ino)
            if shared and st.st_ino:
                if key in self.hard_links:
                    size = 0
                self.hard_links.add(key)
            self.device_bytes[device] = self.device_bytes.get(device, 0) + size
            self.by_category[category] = self.by_category.get(category, 0) + size
            result = Footprint(size, 0 if shared else size, size)
            if protected:
                self.observe(path, size, "保护", "个人凭据、应用状态或数据库")
                return Footprint(size=size, complete=False)
        else:
            return Footprint(complete=False)

        result.newest_mtime = max(result.newest_mtime, st.st_mtime)
        if rule or not inside_rule:
            self.classify(path, st, result, rule, category)
        if path.parent == self.home and is_dir and result.size > 0:
            self.home_sizes.append(dict(name=path.name, path=str(path), size_bytes=result.size,
                                        truncated=not result.complete))
        return result

    def walk_directory(self, path, device, category, inside_rule, depth):
        result = Footprint()
        reset_budget = path in (self.home, self.home / "Library", self.home / "AppData")
        try:
            with os.scandir(path) as entries:
                # Give priority locations a chance before the shared entry budget runs out.
                ordered = entries
                if reset_budget:
                    priorities = {"Documents", "Downloads", "Desktop", "Developer", "Caches",
                                  "Application Support", "Projects", "Code", "Local"}
                    ordered = sorted(entries, key=lambda entry: (entry.name not in priorities, entry.name))
                for entry in ordered:
                    if self.total_left <= 0:
                        result.merge(self.issue(path, "全局扫描条目达到上限", category))
                        break
                    if reset_budget:
                        self.entries_left = BRANCH_ENTRY_LIMIT
                    elif self.entries_left <= 0:
                        result.merge(self.issue(path, "扫描条目达到上限", category))
                        break
                    child = path / entry.name
                    try:
                        info = child.lstat() if os.name == "nt" else entry.stat(follow_symlinks=False)
                        result.merge(self.walk(child, info, device, category, inside_rule, depth + 1))
                    except OSError as exc:
                        result.merge(self.issue(child, type(exc).__name__, category))
        except OSError as exc:
            result.merge(self.issue(path, type(exc).__name__, category))
        return result

    def classify(self, path, st, result, rule, category):
        is_dir = stat.S_ISDIR(st.st_mode)
        if not rule and result.complete and not is_dir:
            rule = self.personal_rule(path, st, result.size, category)
        minimum = self.min_target
        if rule and rule["app"] in {"Downloads", "个人大文件"}:
            minimum = 0
        if rule and rule["app"] == "闲置项目":
            if result.newest_mtime > self.cutoff:
                self.observe(path, result.size, "保留", "构建目录含近期变动的文件")
                result.unresolved = 0
                return
            minimum = 50 * MIB
        if rule and result.size >= minimum:
            # Reference-only items (wechat, backups, system-managed data) have no release estimate.
            reference = rule["tier"] == "red" or rule["app"] in {"微信", "废纸篓", "回收站"}
            if not result.contains_decision and (result.complete or reference):
                self.candidates.append(Candidate(
                    0, rule["tier"], rule["app"], rule["name"], str(path), result.size,
                    rule["impact"], rule["action"], reclaimable_bytes=0 if reference else result.exclusive))
                result.contains_decision = True
                result.unresolved = 0
                return
        if rule and not result.complete:
            reason = "含保护项或覆盖不完整，保留此项"
        else:
            reason = "用途或删除后果尚未核实"
            if path.name.casefold() in {"cache", "caches"} or path.parent.name.casefold() in {"caches", ".cache"}:
                reason = "缓存位置未匹配已验证的子路径"
            elif path.name == "Documents":
                reason = "含用户文稿，需核实是否仍要保留"
        # Aggregate unrecognized files at the nearest meaningful directory. A large
        # opaque file at the home root still needs a visible owner.
        if (is_dir or path.parent == self.home) and result.unresolved >= self.min_finding:
            # Present mixed directories as disjoint portions; never add them to actionable totals.
            if self.observe(path, result.unresolved, "未知", reason + ("（此目录尚未归因的部分）" if is_dir else "")):
                result.unresolved = 0

    def project_rule(self, path, st, category):
        if (path.name not in STALE_BUILD_DIRS or st.st_mtime > self.cutoff
                or category not in {"开发者", "文稿", "其他本地数据"}):
            return None
        if any((path.parent / manifest).is_file() for manifest in PROJECT_MANIFESTS):
            return dict(tier="yellow", app="闲置项目", name="长期未动的构建目录",
                        impact="下次使用时需重建", action="确认项目闲置后移入废纸篓")
        return None

    def personal_rule(self, path, st, size, category):
        def rule(tier, app, name, impact, action):
            return dict(tier=tier, app=app, name=name, impact=impact, action=action)

        suffix = path.suffix.lower()
        if (self.system == "macOS" and suffix == ".log" and st.st_mtime <= self.cutoff
                and path.is_relative_to(self.home / "Library/Logs")):
            return rule("green", "macOS Logs", "旧日志文件", "清除这份历史日志", "确认后仅清理此文件")
        if path.parent == self.home / "Downloads":
            if suffix in INSTALLER_EXTS and size >= 5 * MIB and st.st_mtime <= self.cutoff:
                return rule("yellow", "Downloads", "旧安装包或磁盘镜像", "需确认仍可取得、且未保存个人备份", "确认无需保留后移入废纸篓")
            if suffix in ARCHIVE_EXTS and size >= 100 * MIB:
                return rule("yellow", "Downloads", "大体积压缩包", "可能含未解压资料", "确认无需保留后移入废纸篓")
        if (category == "文稿" or path.parent == self.home) and suffix in PERSONAL_TYPES and size >= self.args.min_file_mb * MIB:
            return rule("yellow", "个人大文件", "个人大文件", "可能为重要个人资料", "用户逐项确认后移入废纸篓")
        return None

    def top_home(self):
        return sorted(self.home_sizes, key=lambda row: -row["size_bytes"])[:5]

    def category_rows(self):
        rows = [dict(name=k, size_bytes=self.by_category.get(k),
                     status="部分可读" if k in self.partial else "已扫描路径合计")
                for k in self.by_category.keys() | self.partial]
        rows.sort(key=lambda row: -(row["size_bytes"] or 0))
        for name, status in self.summaries.items():
            if name in self.package_sizes:
                rows.append(dict(name=name, **self.package_sizes[name]))
            else:
                rows.append(dict(name=name, size_bytes=None, status=status))
        return rows

    def coverage(self):
        return dict(issue_count=self.issue_count, by_reason=self.issue_counts, examples=self.issues,
                    finding_count=self.finding_count,
                    size_basis="文件分配块；平台未提供分配块时采用文件长度。与系统储存分类近似对应。")


def main() -> int:
    parser = argparse.ArgumentParser(description="Strictly read-only cross-platform disk cleanup scanner.")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--min-file-mb", type=int, default=200, help="Large file threshold in MiB (default: 200)")
    parser.add_argument("--stale-days", type=int, default=30, help="Age threshold in days for stale installers/builds (default: 30)")
    parser.add_argument("--min-target-mb", type=int, default=10, help="Minimum cache target size in MiB to display (default: 10)")
    args = parser.parse_args()
    if min(args.min_file_mb, args.min_target_mb, args.stale_days) < 0:
        parser.error("扫描阈值必须为非负数")

    os_name = detect_os()
    disk, volumes = storage_summary(os_name, safe_run)
    report = StorageScan(os_name, args)
    if os_name == "macOS":
        report.package_sizes = package_overview(report.home, safe_run, report.installed_apps)
    report.run()
    for volume in volumes:
        mount = volume.get("mount")
        if not mount or volume["used_bytes"] is None:
            continue
        try:
            accounted = report.device_bytes.get(os.stat(mount).st_dev, 0)
        except OSError:
            continue
        volume["measured_file_bytes"] = accounted
        if volume["used_bytes"] >= accounted:
            volume["outside_measured_files_bytes"] = volume["used_bytes"] - accounted
    candidates = report.candidates
    top_home = report.top_home()
    docker_info = scan_docker()
    tm_snapshots: List[str] = []
    if os_name == "macOS":
        tm_out = safe_run(["tmutil", "listlocalsnapshots", "/"], timeout=5)
        report.summaries["本地快照"] = "已查询，容量由系统管理" if tm_out is not None else "无法取得快照清单"
        if tm_out:
            tm_snapshots = [ln.strip() for ln in tm_out.splitlines() if "com.apple.TimeMachine" in ln]

    tier_order = {"green": 0, "yellow": 1, "red": 2}
    candidates.sort(key=lambda c: (tier_order[c.tier], -c.size_bytes))
    for idx, c in enumerate(candidates, start=1):
        c.id = idx

    totals = {t: sum(c.size_bytes for c in candidates if c.tier == t) for t in ("green", "yellow", "red")}

    payload = {
        "os": os_name,
        "disk": disk,
        "volumes": volumes,
        "storage_categories": report.category_rows(),
        "findings": report.findings,
        "coverage": report.coverage(),
        "estimated_reclaimable_bytes": sum(c.reclaimable_bytes for c in candidates if c.tier == "green"),
        "top_home_dirs": top_home,
        "totals": totals,
        "candidates": [asdict(c) for c in candidates],
        "docker": docker_info,
        "macos_local_snapshots": tm_snapshots,
    }

    if args.format == "json":
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    # Markdown output aligned with SKILL.md chat template
    top_cand = max(candidates, key=lambda c: c.size_bytes) if candidates else None
    print("## 磁盘现状与 Top 5 占用")
    print(f"- 操作系统：{os_name} ({platform.platform()})")
    if disk.get("status"):
        print(f"- 主磁盘：{disk['status']}")
    else:
        print(
            f"- 主磁盘 (`{disk['mount']}`)：已用 {fmt_bytes(disk['used_bytes'])} / "
            f"总计 {fmt_bytes(disk['total_bytes'])}（可用 {fmt_bytes(disk['free_bytes'])}，使用率 {disk['used_percent']}%）"
        )
    print(
        f"- 绿灯预计可释放（估算）：{fmt_bytes(payload['estimated_reclaimable_bytes'])} | "
        f"🟡 黄灯待判约 {fmt_bytes(totals['yellow'])} | 🔴 红灯参考约 {fmt_bytes(totals['red'])}"
    )
    if top_cand:
        print(f"- 单项最大候选项：`{top_cand.name}`（{fmt_bytes(top_cand.size_bytes)}）")
    if top_home:
        summary_str = " · ".join(f"`~/{r['name']}` ({fmt_bytes(r['size_bytes'])})" for r in top_home)
        print(f"- 家目录 Top 5 大户：{summary_str}")

    print("\n### 储存空间概览")
    print(report.coverage()["size_basis"])
    for volume in volumes:
        amount = fmt_bytes(volume["used_bytes"]) if volume["used_bytes"] is not None else "大小未知"
        gap = volume.get("outside_measured_files_bytes")
        detail = f"，与已扫描文件相差约 {fmt_bytes(gap)}" if gap is not None else ""
        print(f"- {volume['name']}：{amount}（{volume['scope']}{detail}）")
    for row in report.category_rows():
        amount = fmt_bytes(row["size_bytes"]) if row["size_bytes"] is not None else "大小未知"
        print(f"- {row['name']}：{amount}（{row['status']}）")
    if report.findings:
        print(f"\n### 大目录下钻（共 {report.finding_count} 项，列出最大的 {len(report.findings)} 项）")
        for row in report.findings:
            print(f"- {row['status']} · `{row['path']}` · {fmt_bytes(row['size_bytes'])}：{row['reason']}")
    detail = report.coverage()
    if detail["issue_count"]:
        print(f"\n扫描覆盖提示（共 {detail['issue_count']} 项，以下为样例）")
        for issue in detail["examples"]:
            print(f"- {issue['reason']} · `{issue['path']}`")
    headers = {
        "green": "### 🟢 绿灯：安全可清（删后自动重建，无数据丢失）",
        "yellow": "### 🟡 黄灯：需你判断（含用户数据或重建成本高，仅可逆或应用内清理）",
        "red": "### 🔴 红灯：不建议手删（仅参考 / 需正规方式处理）",
    }

    for tier in ("green", "yellow", "red"):
        rows = [c for c in candidates if c.tier == tier]
        print(f"\n{headers[tier]}")
        if not rows:
            print("- 暂未发现超过阈值的项目。")
            continue
        print("| 编号 | 归属应用/工具 | 项目 | 路径 | 占用大小 | 删除后果 / 建议 |")
        print("| :--- | :--- | :--- | :--- | ---: | :--- |")
        for c in rows:
            print(f"| #{c.id} | {c.app} | {c.name} | `{c.path}` | {fmt_bytes(c.size_bytes)} | {c.impact}（建议：{c.action}） |")

    if docker_info:
        print("\n### 🐳 Docker 空间概览（只读 `docker system df`）")
        print("| 类型 | 总数 | 活跃 | 总占用 | 可回收 |")
        print("| :--- | ---: | ---: | ---: | ---: |")
        for d in docker_info:
            print(
                f"| {d.get('Type', '')} | {d.get('TotalCount', '')} | {d.get('Active', '')} | "
                f"{d.get('Size', '')} | {d.get('Reclaimable', '')} |"
            )
        print("> 注意：Docker Volumes 可能存有数据库数据，默认不清理。")

    if tm_snapshots:
        print(f"\n### ⏱️ macOS 本地 Time Machine 快照（共 {len(tm_snapshots)} 个，归入「系统及其他」）")
        for snap in tm_snapshots[:10]:
            print(f"- `{snap}`")

    return 0


if __name__ == "__main__":
    sys.exit(main())
