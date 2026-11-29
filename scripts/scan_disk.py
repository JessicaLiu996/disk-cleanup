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
import glob
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Set, Tuple

SKIP_DIR_NAMES = {
    ".git",
    ".hg",
    ".svn",
    ".Trash",
    "CloudStorage",
    "Mobile Documents",
    "OneDrive",
    "Dropbox",
    "Google Drive",
    "Photos Library.photoslibrary",
    "Photo Booth Library",
    "System",
    "proc",
    "sys",
    "dev",
    "run",
}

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

STALE_BUILD_DIRS = {"node_modules", "target", ".venv", "venv"}
PROJECT_MANIFESTS = {
    "package.json",
    "Cargo.toml",
    "pyproject.toml",
    "requirements.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
}

CODE_ROOT_CANDIDATES = (
    "Projects",
    "projects",
    "Code",
    "code",
    "Workspace",
    "workspace",
    "Workspaces",
    "Developer",
    "dev",
    "src",
    "repos",
    "github",
    "work",
)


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


def fmt_bytes(num: int) -> str:
    if num < 0:
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(num)
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def detect_os() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macOS"
    if sys_name == "windows":
        return "Windows"
    return "Linux"


def dir_size(path: Path, max_entries: int = 250_000, follow_root_symlink: bool = False) -> Tuple[int, bool]:
    """Compute directory or file size without descending into child symlinks."""
    try:
        if path.is_symlink() and not follow_root_symlink:
            return 0, False
        target = path.resolve() if (path.is_symlink() and follow_root_symlink) else path
        if target.is_file():
            return target.stat(follow_symlinks=False).st_size, False
        if not target.is_dir():
            return 0, False
    except OSError:
        return 0, False

    total = 0
    seen_entries = 0
    stack = [str(target)]
    truncated = False

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    seen_entries += 1
                    if seen_entries > max_entries:
                        return total, True
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue

    return total, truncated


def expand_glob_paths(patterns: Sequence[str]) -> List[Path]:
    results: List[Path] = []
    seen: Set[str] = set()
    for pat in patterns:
        expanded = os.path.expandvars(os.path.expanduser(pat))
        matches = glob.glob(expanded) if any(c in expanded for c in "*?[]") else [expanded]
        for m in matches:
            p = Path(m)
            key = str(p)
            if key not in seen and p.exists():
                seen.add(key)
                results.append(p)
    return results


def safe_run(cmd: Sequence[str], timeout: int = 8) -> Optional[str]:
    if not shutil.which(cmd[0]):
        return None
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def get_disk_summary(os_name: str) -> dict:
    mount = "C:\\" if os_name == "Windows" else "/"
    try:
        usage = shutil.disk_usage(mount)
        pct = (usage.used / usage.total * 100.0) if usage.total else 0.0
        return {
            "mount": mount,
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "used_percent": round(pct, 1),
        }
    except OSError:
        return {"mount": mount, "total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "used_percent": 0.0}


def scan_top_home_dirs(limit: int = 5) -> List[dict]:
    """Scan top-level directories under $HOME to surface the biggest space hogs (Top 5)."""
    home = Path.home()
    try:
        home_dev = home.stat().st_dev
    except OSError:
        home_dev = None

    rows: List[dict] = []
    try:
        with os.scandir(home) as it:
            for entry in it:
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name in SKIP_DIR_NAMES:
                        continue
                    if home_dev is not None and entry.stat(follow_symlinks=False).st_dev != home_dev:
                        continue
                    sz, truncated = dir_size(Path(entry.path), max_entries=120_000)
                    if sz >= 10 * 1024 * 1024:
                        rows.append(
                            {
                                "name": entry.name,
                                "path": entry.path,
                                "size_bytes": sz,
                                "truncated": truncated,
                            }
                        )
                except OSError:
                    continue
    except OSError:
        pass

    rows.sort(key=lambda x: x["size_bytes"], reverse=True)
    return rows[:limit]


def build_cache_map_targets(os_name: str) -> List[dict]:
    """Return high-precision targets aligned with references/cache-map.md."""
    home = Path.home()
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
    add("yellow", "Ollama", "Ollama 本地大模型", ["~/.ollama/models"], "删后需重新 ollama pull", "使用 ollama rm <model>")

    if os_name == "macOS":
        # Dev & System
        add("green", "Homebrew", "Homebrew 下载缓存", ["~/Library/Caches/Homebrew"], "已下载安装包缓存", "brew cleanup --prune=all")
        add("green", "CocoaPods", "CocoaPods 缓存", ["~/Library/Caches/CocoaPods"], "Pod 缓存，自动重建", "pod cache clean --all")
        add("green", "macOS Logs", "用户日志 (~/Library/Logs)", ["~/Library/Logs"], "历史日志，无功能影响", "清理旧日志文件")
        add("green", "Xcode", "Xcode DerivedData", ["~/Library/Developer/Xcode/DerivedData"], "编译产物与索引，打开项目自动重建", "清理 DerivedData")
        add("green", "Xcode", "Xcode 模拟器缓存", ["~/Library/Developer/CoreSimulator/Caches"], "模拟器缓存，自动重建", "xcrun simctl delete unavailable & 清理 Caches")
        add("yellow", "Xcode", "iOS DeviceSupport", ["~/Library/Developer/Xcode/iOS DeviceSupport"], "旧版本真机调试符号", "删除不再使用的旧 iOS 版本")
        # Browsers (Precision Subpaths!)
        add("green", "Chrome", "Chrome Service Worker 离线缓存", ["~/Library/Application Support/Google/Chrome/*/Service Worker"], "网页离线缓存（不动 IndexedDB/书签/登录态），先退出 Chrome", "退出 Chrome 后清理 Service Worker")
        add("green", "ChromeDebug", "ChromeDebug 自动化调试目录", ["~/Library/Application Support/Google/ChromeDebug"], "调试实例缓存，确认无调试进程后可整清", "确认无进程后移入废纸篓")
        add("green", "Chrome", "Chrome 常规缓存 (仅 Cache)", ["~/Library/Caches/Google/Chrome/*/Cache", "~/Library/Caches/Google/Chrome/*/Code Cache"], "仅清缓存，不影响书签/密码/登录态", "退出 Chrome 后清理缓存目录")
        add("green", "Edge", "Edge 缓存与 Service Worker", ["~/Library/Caches/Microsoft Edge/*/Cache", "~/Library/Application Support/Microsoft Edge/*/Service Worker"], "仅清缓存与 SW，不动登录态与书签", "退出 Edge 后清理")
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
        add("green", "Chrome", "Chrome/Chromium 缓存与 Service Worker", ["~/.cache/google-chrome/*/Cache", "~/.cache/google-chrome/*/Code Cache", "~/.config/google-chrome/*/Service Worker", "~/.cache/chromium/*/Cache"], "仅清缓存与 SW，不动登录态与书签", "退出浏览器后清理")
        add("green", "Firefox", "Firefox 缓存 (cache2)", ["~/.cache/mozilla/firefox/*/cache2"], "仅清缓存", "退出 Firefox 后清理 cache2")
        add("green", "Edge / Brave", "Edge/Brave 缓存", ["~/.cache/microsoft-edge/*/Cache", "~/.cache/BraveSoftware/Brave-Browser/*/Cache"], "仅清缓存", "退出浏览器后清理")
        add("green", "APT", "APT 软件包缓存（需用户自跑 sudo）", ["/var/cache/apt/archives"], "已下载 .deb 缓存，不代跑 sudo", "请自行运行：sudo apt clean")
        add("yellow", "回收站", "Linux 回收站 (~/.local/share/Trash)", ["~/.local/share/Trash/files"], "清空后不可恢复，请确认无重要文件", "确认后清空回收站")

    elif os_name == "Windows":
        temp_dir = os.environ.get("TEMP", str(home / "AppData/Local/Temp"))
        add("green", "Windows Temp", "用户临时文件 (%TEMP%)", [temp_dir], "临时文件，自动跳过被占用文件", "清理 %TEMP% 非占用项")
        add("green", "GPU 缓存", "DirectX / GPU 着色器缓存", ["%LocalAppData%\\D3DSCache", "%LocalAppData%\\NVIDIA\\DXCache", "%LocalAppData%\\AMD\\DxCache"], "自动重建", "清理着色器缓存目录")
        add("green", "Chrome", "Chrome 缓存与 Service Worker", ["%LocalAppData%\\Google\\Chrome\\User Data\\*\\Cache\\Cache_Data", "%LocalAppData%\\Google\\Chrome\\User Data\\*\\Code Cache", "%LocalAppData%\\Google\\Chrome\\User Data\\*\\Service Worker"], "仅清缓存与 SW，不动 IndexedDB/书签/登录态", "退出 Chrome 后清理")
        add("green", "Edge", "Edge 缓存与 Service Worker", ["%LocalAppData%\\Microsoft\\Edge\\User Data\\*\\Cache\\Cache_Data", "%LocalAppData%\\Microsoft\\Edge\\User Data\\*\\Code Cache", "%LocalAppData%\\Microsoft\\Edge\\User Data\\*\\Service Worker"], "仅清缓存与 SW，不动登录态", "退出 Edge 后清理")
        add("green", "Firefox", "Firefox 缓存 (cache2)", ["%LocalAppData%\\Mozilla\\Firefox\\Profiles\\*\\cache2"], "仅清缓存", "退出 Firefox 后清理")
        add("green", "飞书 / Lark", "飞书文档预览缓存 (profile_explorer)", ["%AppData%\\LarkShell\\aha\\users\\*\\profile_explorer", "%LocalAppData%\\LarkShell\\aha\\users\\*\\profile_explorer"], "仅清预览缓存（不动 profile_main 与数据库）", "退出飞书进程后清理")
        add("yellow", "微信", "微信数据目录（仅统计，勿手删）", ["%UserProfile%\\Documents\\WeChat Files"], "聊天记录与文件混存，严禁手删", "请在微信「设置→文件管理/存储空间」内清理")
        add("red", "Windows.old", "旧版系统升级备份", ["C:\\Windows.old"], "删后无法回退旧版 Windows，严禁手删", "使用系统自带磁盘清理 (cleanmgr) 或存储感知清理")

    return targets


def scan_other_user_caches(os_name: str, counted_paths: Sequence[str], min_mb: int = 80) -> List[dict]:
    """Scan remaining large subdirs in ~/Library/Caches (macOS) or ~/.cache (Linux) without double-counting."""
    cache_root = Path.home() / ("Library/Caches" if os_name == "macOS" else ".cache")
    if os_name == "Windows" or not cache_root.is_dir():
        return []

    min_bytes = min_mb * 1024 * 1024
    norm_counted = [os.path.abspath(p) for p in counted_paths]
    skip_names = {"google", "microsoft edge", "firefox", "mozilla", "google-chrome", "chromium", "bravesoftware", "microsoft-edge", "apple", "cloudkit"}
    found: List[dict] = []

    try:
        with os.scandir(cache_root) as it:
            for entry in it:
                try:
                    if not entry.is_dir(follow_symlinks=True):
                        continue
                    low = entry.name.lower()
                    if low in skip_names or low.startswith("com.apple."):
                        continue
                    abs_ep = os.path.abspath(entry.path)
                    if any(
                        abs_ep == c or abs_ep.startswith(c + os.sep) or c.startswith(abs_ep + os.sep)
                        for c in norm_counted
                    ):
                        continue
                    is_sym = entry.is_symlink()
                    sz, _ = dir_size(Path(entry.path), max_entries=80_000, follow_root_symlink=is_sym)
                    if sz >= min_bytes:
                        found.append({"name": entry.name, "path": entry.path, "size_bytes": sz, "is_symlink": is_sym})
                except OSError:
                    continue
    except OSError:
        pass

    found.sort(key=lambda x: x["size_bytes"], reverse=True)
    return found[:10]


def scan_macos_large_containers(counted_paths: Sequence[str], min_mb: int = 500) -> List[dict]:
    """Surface large macOS sandbox containers (especially UUID containers) for read-only investigation."""
    root = Path.home() / "Library/Containers"
    if not root.is_dir():
        return []

    min_bytes = min_mb * 1024 * 1024
    norm_counted = [os.path.abspath(p) for p in counted_paths]
    found: List[dict] = []

    try:
        with os.scandir(root) as it:
            for entry in it:
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                    low = entry.name.lower()
                    if low.startswith("com.apple."):
                        continue
                    abs_ep = os.path.abspath(entry.path)
                    if any(abs_ep == c or abs_ep.startswith(c + os.sep) for c in norm_counted):
                        continue
                    sz, _ = dir_size(Path(entry.path), max_entries=80_000)
                    if sz >= min_bytes:
                        found.append({"name": entry.name, "path": entry.path, "size_bytes": sz})
                except OSError:
                    continue
    except OSError:
        pass

    found.sort(key=lambda x: x["size_bytes"], reverse=True)
    return found[:8]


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


def scan_downloads(stale_days: int, min_archive_mb: int) -> Tuple[List[dict], List[dict]]:
    downloads = Path.home() / "Downloads"
    if not downloads.is_dir():
        return [], []

    now = time.time()
    cutoff = now - stale_days * 86400
    min_archive_bytes = min_archive_mb * 1024 * 1024
    installers: List[dict] = []
    archives: List[dict] = []

    try:
        with os.scandir(downloads) as it:
            for entry in it:
                try:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                    ext = Path(entry.name).suffix.lower()
                    age_days = int((now - st.st_mtime) / 86400)
                    if ext in INSTALLER_EXTS and st.st_mtime <= cutoff and st.st_size >= 5 * 1024 * 1024:
                        installers.append({"path": entry.path, "size_bytes": st.st_size, "age_days": age_days})
                    elif ext in ARCHIVE_EXTS and st.st_size >= min_archive_bytes:
                        archives.append({"path": entry.path, "size_bytes": st.st_size, "age_days": age_days})
                except OSError:
                    continue
    except OSError:
        pass

    installers.sort(key=lambda x: x["size_bytes"], reverse=True)
    archives.sort(key=lambda x: x["size_bytes"], reverse=True)
    return installers[:20], archives[:15]


def scan_stale_build_dirs(stale_days: int, max_depth: int = 4) -> List[dict]:
    home = Path.home()
    now = time.time()
    cutoff = now - stale_days * 86400
    found: List[dict] = []

    roots = [home / name for name in CODE_ROOT_CANDIDATES if (home / name).is_dir()]
    for root in roots:
        stack: List[Tuple[Path, int]] = [(root, 0)]
        while stack:
            cur, depth = stack.pop()
            if depth > max_depth:
                continue
            try:
                entries = list(os.scandir(cur))
            except OSError:
                continue
            entry_names = {e.name for e in entries}
            has_manifest = bool(entry_names & PROJECT_MANIFESTS)
            for entry in entries:
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name in SKIP_DIR_NAMES:
                        continue
                    if entry.name in STALE_BUILD_DIRS and has_manifest:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_mtime <= cutoff:
                            sz, _ = dir_size(Path(entry.path), max_entries=100_000)
                            if sz >= 50 * 1024 * 1024:
                                found.append({"path": entry.path, "size_bytes": sz, "age_days": int((now - st.st_mtime) / 86400)})
                        continue
                    stack.append((Path(entry.path), depth + 1))
                except OSError:
                    continue

    found.sort(key=lambda x: x["size_bytes"], reverse=True)
    return found[:15]


def scan_large_files(min_mb: int, exclude_prefixes: Sequence[str], max_entries: int = 300_000) -> List[dict]:
    home = Path.home()
    min_bytes = min_mb * 1024 * 1024
    try:
        home_dev = home.stat().st_dev
    except OSError:
        home_dev = None

    norm_excludes = [os.path.abspath(p) for p in exclude_prefixes]
    results: List[dict] = []
    seen = 0
    stack = [str(home)]

    while stack:
        cur = stack.pop()
        abs_cur = os.path.abspath(cur)
        if any(abs_cur == ex or abs_cur.startswith(ex + os.sep) for ex in norm_excludes):
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    seen += 1
                    if seen > max_entries:
                        results.sort(key=lambda x: x["size_bytes"], reverse=True)
                        return results[:20]
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name in SKIP_DIR_NAMES:
                                continue
                            if home_dev is not None and entry.stat(follow_symlinks=False).st_dev != home_dev:
                                continue
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            if st.st_size >= min_bytes:
                                results.append({"path": entry.path, "size_bytes": st.st_size})
                    except OSError:
                        continue
        except OSError:
            continue

    results.sort(key=lambda x: x["size_bytes"], reverse=True)
    return results[:20]


def scan_app_data_top(os_name: str, counted_paths: Sequence[str], min_mb: int = 200) -> List[dict]:
    min_bytes = min_mb * 1024 * 1024
    norm_counted = [os.path.abspath(p) for p in counted_paths]
    roots: List[Path] = []
    installed_names: Set[str] = set()

    if os_name == "macOS":
        roots = [Path.home() / "Library/Application Support"]
        for app_dir in (Path("/Applications"), Path.home() / "Applications"):
            if app_dir.is_dir():
                try:
                    for item in app_dir.iterdir():
                        if item.suffix == ".app":
                            installed_names.add(item.stem.lower())
                except OSError:
                    pass
    elif os_name == "Linux":
        roots = [Path.home() / ".local/share"]
    elif os_name == "Windows":
        for env_var in ("LOCALAPPDATA", "APPDATA"):
            val = os.environ.get(env_var)
            if val:
                roots.append(Path(val))

    protected = {
        "apple", "microsoft", "packages", "programs", "temp", "clouddocs",
        "mobilesync", "crashreporter", "knowledge", "addressbook", "trash",
        "thumbnails", "pip", "uv", "yarn", "pnpm", "huggingface", "torch",
        "google", "larkshell",
    }

    items: List[dict] = []
    for root in roots:
        if not root.is_dir():
            continue
        try:
            with os.scandir(root) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        low = entry.name.lower()
                        if low in protected or low.startswith("com.apple."):
                            continue
                        abs_ep = os.path.abspath(entry.path)
                        if any(abs_ep == c or abs_ep.startswith(c + os.sep) or c.startswith(abs_ep + os.sep) for c in norm_counted):
                            continue
                        sz, _ = dir_size(Path(entry.path), max_entries=80_000)
                        if sz >= min_bytes:
                            suspected_orphan = False
                            if os_name == "macOS" and installed_names:
                                suspected_orphan = not any((app in low or low in app) for app in installed_names if len(app) >= 3)
                            items.append({"path": entry.path, "name": entry.name, "size_bytes": sz, "suspected_orphan": suspected_orphan})
                    except OSError:
                        continue
        except OSError:
            continue

    items.sort(key=lambda x: x["size_bytes"], reverse=True)
    return items[:10]


def main() -> int:
    parser = argparse.ArgumentParser(description="Strictly read-only cross-platform disk cleanup scanner.")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--min-file-mb", type=int, default=200, help="Large file threshold in MB (default: 200)")
    parser.add_argument("--stale-days", type=int, default=30, help="Age threshold in days for stale installers/builds (default: 30)")
    parser.add_argument("--min-target-mb", type=int, default=10, help="Minimum cache target size in MB to display (default: 10)")
    args = parser.parse_args()

    os_name = detect_os()
    disk = get_disk_summary(os_name)
    top_home = scan_top_home_dirs(limit=5)
    min_target_bytes = args.min_target_mb * 1024 * 1024

    candidates: List[Candidate] = []
    counted_paths: List[str] = []
    next_id = 1

    # 1. Cache-Map precision targets
    for spec in build_cache_map_targets(os_name):
        matched_paths = expand_glob_paths(spec["patterns"])
        if not matched_paths:
            continue
        total_sz = 0
        any_symlink = False
        for p in matched_paths:
            is_sym = p.is_symlink()
            any_symlink = any_symlink or is_sym
            sz, _ = dir_size(p, follow_root_symlink=is_sym)
            total_sz += sz
            counted_paths.append(str(p))
        if total_sz >= min_target_bytes:
            display_path = str(matched_paths[0]) if len(matched_paths) == 1 else f"{matched_paths[0]} (+{len(matched_paths) - 1} more)"
            action = spec["action"]
            if any_symlink:
                action += "（检测到软链：仅清内容、保留目录）"
            candidates.append(
                Candidate(
                    id=next_id,
                    tier=spec["tier"],
                    app=spec["app"],
                    name=spec["name"],
                    path=display_path,
                    size_bytes=total_sz,
                    impact=spec["impact"],
                    action=action,
                    is_symlink=any_symlink,
                )
            )
            next_id += 1

    # 1b. Other large user cache subdirs
    for item in scan_other_user_caches(os_name, counted_paths, min_mb=max(50, args.min_target_mb)):
        action = "清理该缓存目录内容（软链保护：仅清内容）" if item["is_symlink"] else "确认应用已关闭后清理缓存内容"
        candidates.append(
            Candidate(
                id=next_id,
                tier="green",
                app=item["name"],
                name=f"应用缓存: {item['name']}",
                path=item["path"],
                size_bytes=item["size_bytes"],
                impact="运行缓存，删后自动重建",
                action=action,
                is_symlink=item["is_symlink"],
            )
        )
        counted_paths.append(item["path"])
        next_id += 1

    # 2. Stale installers (green) & large archives (yellow) in Downloads
    installers, archives = scan_downloads(args.stale_days, min_archive_mb=100)
    for item in installers:
        candidates.append(
            Candidate(
                id=next_id,
                tier="green",
                app="Downloads",
                name=f"旧安装包 ({item['age_days']}天前): {Path(item['path']).name}",
                path=item["path"],
                size_bytes=item["size_bytes"],
                impact="安装后残留包，可移入废纸篓（可逆）",
                action="移入废纸篓/回收站",
            )
        )
        counted_paths.append(item["path"])
        next_id += 1

    for item in archives:
        candidates.append(
            Candidate(
                id=next_id,
                tier="yellow",
                app="Downloads",
                name=f"大体积压缩包 ({item['age_days']}天前): {Path(item['path']).name}",
                path=item["path"],
                size_bytes=item["size_bytes"],
                impact="可能含未解压资料，请核实",
                action="确认无需保留后移入废纸篓",
            )
        )
        counted_paths.append(item["path"])
        next_id += 1

    # 3. Stale project build dirs (yellow)
    for item in scan_stale_build_dirs(args.stale_days):
        candidates.append(
            Candidate(
                id=next_id,
                tier="yellow",
                app="闲置项目",
                name=f"长期未动构建目录 ({item['age_days']}天): {Path(item['path']).parent.name}/{Path(item['path']).name}",
                path=item["path"],
                size_bytes=item["size_bytes"],
                impact="有依赖清单可重建，删后下次开发需重新 install/build",
                action="确认项目暂不活跃后移入废纸篓",
            )
        )
        counted_paths.append(item["path"])
        next_id += 1

    # 4. macOS large unknown/sandbox containers (yellow - investigate first)
    if os_name == "macOS":
        for item in scan_macos_large_containers(counted_paths, min_mb=500):
            candidates.append(
                Candidate(
                    id=next_id,
                    tier="yellow",
                    app="沙盒容器",
                    name=f"待辨认大容器: {item['name']}",
                    path=item["path"],
                    size_bytes=item["size_bytes"],
                    impact="沙盒内可能含离线视频或聊天记录，需先只读下钻查明归属",
                    action="只读下钻确认具体缓存子目录后再决定",
                )
            )
            counted_paths.append(item["path"])
            next_id += 1

    # 5. Suspected orphan / large app data (red) — scan before large files to avoid double-counting
    for item in scan_app_data_top(os_name, counted_paths, min_mb=200):
        label = "疑似已卸载应用残留" if item["suspected_orphan"] else "未知大体积应用数据"
        candidates.append(
            Candidate(
                id=next_id,
                tier="red",
                app=item["name"],
                name=f"{label}: {item['name']}",
                path=item["path"],
                size_bytes=item["size_bytes"],
                impact="未核实应用状态前不建议手删（可能含本地配置或数据）",
                action="先核实应用是否已卸载及目录内容，再决定是否移入废纸篓",
            )
        )
        counted_paths.append(item["path"])
        next_id += 1

    # 6. Large files (yellow)
    for item in scan_large_files(args.min_file_mb, exclude_prefixes=counted_paths):
        candidates.append(
            Candidate(
                id=next_id,
                tier="yellow",
                app="个人大文件",
                name=f"大文件: {Path(item['path']).name}",
                path=item["path"],
                size_bytes=item["size_bytes"],
                impact="可能为重要个人文件，需逐项人工确认",
                action="确认无用后移入废纸篓/回收站",
            )
        )
        next_id += 1

    docker_info = scan_docker()
    tm_snapshots: List[str] = []
    if os_name == "macOS":
        tm_out = safe_run(["tmutil", "listlocalsnapshots", "/"], timeout=5)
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
    print(
        f"- 主磁盘 (`{disk['mount']}`)：已用 {fmt_bytes(disk['used_bytes'])} / "
        f"总计 {fmt_bytes(disk['total_bytes'])}（可用 {fmt_bytes(disk['free_bytes'])}，使用率 {disk['used_percent']}%）"
    )
    print(
        f"- 预计可释放空间：🟢 绿灯约 {fmt_bytes(totals['green'])} | "
        f"🟡 黄灯待判约 {fmt_bytes(totals['yellow'])} | 🔴 红灯参考约 {fmt_bytes(totals['red'])}"
    )
    if top_cand:
        print(f"- 单项最大候选项：`{top_cand.name}`（{fmt_bytes(top_cand.size_bytes)}）")
    if top_home:
        summary_str = " · ".join(f"`~/{r['name']}` ({fmt_bytes(r['size_bytes'])})" for r in top_home)
        print(f"- 家目录 Top 5 大户：{summary_str}")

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
