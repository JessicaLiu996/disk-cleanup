"""Read-only volume statistics and default scan roots."""
import json
import os
import plistlib
import shutil
import time
from pathlib import Path


def usage(path):
    try:
        value = shutil.disk_usage(path)
        return dict(mount=str(path), total_bytes=value.total, used_bytes=value.used,
                    free_bytes=value.free, used_percent=round(100 * value.used / max(value.total, 1), 1))
    except OSError:
        return dict(mount=str(path), total_bytes=0, used_bytes=0, free_bytes=0, used_percent=0,
                    status="无法读取卷统计")


def volume_info(path, scope):
    value = usage(path)
    return dict(name=str(path), mount=str(path),
                used_bytes=None if value.get("status") else value["used_bytes"], scope=scope)


def storage_summary(system, run):
    root = os.environ.get("SystemDrive", "C:") + "\\" if system == "Windows" else "/"
    disk = usage(root)
    volumes = []
    if system == "macOS":
        # Current system volume can be a sealed snapshot. The container includes the Data volume.
        try:
            info = plistlib.loads((run(["diskutil", "info", "-plist", "/"]) or "").encode())
            ref = info["APFSContainerReference"]
            listing = plistlib.loads((run(["diskutil", "apfs", "list", "-plist", ref]) or "").encode())
            container = next(c for c in listing["Containers"] if c["ContainerReference"] == ref)
            capacity, free = container["CapacityCeiling"], container["CapacityFree"]
            disk.update(mount=ref, total_bytes=capacity, free_bytes=free,
                        used_bytes=capacity-free, used_percent=round(100*(capacity-free)/capacity, 1))
            data_id = None
            if any("Data" in (v.get("Roles") or []) and not v.get("MountPoint") for v in container["Volumes"]):
                raw = run(["diskutil", "info", "-plist", "/System/Volumes/Data"])
                if raw:
                    try:
                        data_id = plistlib.loads(raw.encode()).get("DeviceIdentifier")
                    except (ValueError, plistlib.InvalidFileException):
                        pass
            for vol in container["Volumes"]:
                mount = vol.get("MountPoint")
                if not mount and data_id and vol.get("DeviceIdentifier") == data_id:
                    mount = "/System/Volumes/Data"
                volumes.append(dict(name=vol.get("Name", vol.get("DeviceIdentifier")),
                                    used_bytes=vol.get("CapacityInUse"),
                                    mount=mount,
                                    scope="启动磁盘卷 · " + ", ".join(vol.get("Roles") or ["数据"])))
        except (KeyError, ValueError, TypeError, ZeroDivisionError, StopIteration, plistlib.InvalidFileException):
            volumes.append(dict(name=root, mount=root, used_bytes=disk["used_bytes"] if "status" not in disk else None,
                                scope="仅根卷统计，未取得 APFS 容器用量"))
        # Other local data volumes are separate inventory roots. Mounted network
        # shares and disk images are not followed just because they are visible.
        for line in (run(["mount"]) or "").splitlines():
            source, _, target = line.partition(" on ")
            target, _, options = target.rpartition(" (")
            if (source.startswith("/dev/disk") and target.startswith("/Volumes/") and "local" in options
                    and not any(v.get("mount") == target for v in volumes)):
                volumes.append(volume_info(target, "附加本地卷"))
    elif system == "Windows" and os.name == "nt":
        import ctypes
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = letter + ":\\"
            if ctypes.windll.kernel32.GetDriveTypeW(drive) == 3:
                volumes.append(volume_info(drive, "本地固定卷"))
    elif system == "Linux":
        # Real block-backed mounts only. Duplicate mounts can share a filesystem.
        raw = run(["findmnt", "--json", "--list", "--output", "TARGET,SOURCE,MAJ:MIN"])
        seen = set()
        try:
            for item in json.loads(raw or "{}").get("filesystems", []):
                dev = item.get("maj:min")
                if item["target"] == "/" or (item["source"].startswith("/dev/") and not item["source"].startswith("/dev/loop")):
                    if dev in seen:
                        continue
                    seen.add(dev)
                    volumes.append(volume_info(item["target"], "挂载卷概览"))
        except (ValueError, KeyError, TypeError):
            pass
    return disk, volumes or [volume_info(root, "启动卷")]


def scan_layout(system, home):
    """Each path is a category boundary. Roots nested below home are walked only once."""
    categories = {home / name: "文稿" for name in ("Downloads", "Documents", "Desktop", "Movies", "Videos")}
    categories.update({home / name: "开发者" for name in (
        "Developer", "Code", "code", "Projects", "projects", "Workspace", "workspace", "Workspaces",
        "dev", "src", "repos", "github", "work", ".npm", ".cargo", ".gradle", ".m2", ".ollama")})
    categories.update({home: "其他分类", home / "Pictures": "照片", home / "Music": "音乐",
                       home / "Applications": "应用程序", home / "Public": "文稿"})
    summaries = {}
    if system == "macOS":
        categories.update({
            Path("/usr"): "macOS", Path("/usr/local"): "开发者", Path("/bin"): "macOS",
            Path("/sbin"): "macOS", Path("/System"): "macOS", Path("/Applications"): "应用程序", Path("/Library"): "系统数据",
            Path("/Users/Shared"): "其他用户与共享", Path("/private"): "系统数据",
            home / "Library": "系统数据", home / "Library/Developer": "开发者",
            home / "Library/Mobile Documents": "iCloud 云盘", home / "Library/CloudStorage": "云盘",
            home / "Library/Mail": "邮件", home / "Library/Messages": "信息",
            home / "Library/Application Support/MobileSync/Backup": "iOS 备份",
            home / ".Trash": "废纸篓", Path("/Library/Developer"): "开发者",
            Path("/Library/Application Support"): "系统数据",
            Path("/Library/Caches"): "系统数据",
            Path("/private/var/log"): "系统数据",
        })
        tmp_path = Path(os.environ.get("TMPDIR", "/")).resolve()
        if tmp_path.is_relative_to(Path("/private/var/folders")) and tmp_path.name == "T":
            categories[tmp_path] = "系统数据"
    elif system == "Windows":
        categories.update({home / "AppData": "应用数据",
                           Path(os.environ.get("ProgramData", r"C:\ProgramData")): "共享应用数据"})
        for var, name in (("SystemRoot", "Windows"), ("ProgramFiles", "应用程序"), ("ProgramFiles(x86)", "应用程序")):
            if var in os.environ:
                categories[Path(os.environ[var])] = name
    else:
        categories.update({Path("/usr"): "系统", Path("/opt"): "应用程序", Path("/var"): "系统数据",
                           home / ".cache": "用户缓存", home / ".local/share": "应用数据",
                           Path("/var/cache"): "系统缓存", Path("/var/log"): "系统日志"})
    return categories, summaries


def package_overview(home, run, installed_names=None):
    """Read cached metadata for top-level bundles only. Never walk an app or photo library."""
    result = {}
    for name, folders, suffix in (
        ("应用程序", [Path("/Applications"), home / "Applications"], ".app"),
        ("照片图库", [home / "Pictures"], ".photoslibrary"),
    ):
        deadline = time.monotonic() + 2
        total = 0
        known = 0
        partial = False
        for folder in folders:
            try:
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if not entry.name.lower().endswith(suffix) or entry.is_symlink():
                            continue
                        if name == "应用程序" and installed_names is not None:
                            installed_names.add(Path(entry.name).stem.casefold())
                        if time.monotonic() >= deadline:
                            partial = True
                            continue
                        value = run(["mdls", "-raw", "-name", "kMDItemPhysicalSize", entry.path], timeout=1)
                        if value and value.isdecimal() and int(value) > 0:
                            total += int(value)
                            known += 1
                        else:
                            partial = True
            except FileNotFoundError:
                continue
            except OSError:
                partial = True
        if known:
            result[name] = dict(size_bytes=total, status="仅概览，常用位置索引" + ("（部分可读）" if partial else ""))
    return result
