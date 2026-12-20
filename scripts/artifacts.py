"""Read package metadata and compare copies without extracting any files."""
import hashlib
import json
import os
import plistlib
import stat
import struct
import zipfile
import zlib
from collections import defaultdict
from xml.parsers.expat import ExpatError
from pathlib import Path, PurePosixPath

from storage_map import plain_file

# Limits apply to *inspection of the contents*, never to inventory or file sizes.
MAX_PLIST = 2 * 1024**2
MAX_MEMBERS = 50000
MAX_EXPANDED = 4 * 1024**3
MAX_CENTRAL = 16 * 1024**2
SKIP = (ExpatError, OSError, ValueError, TypeError, EOFError, RuntimeError, KeyError, OverflowError,
        zipfile.BadZipFile, zlib.error, plistlib.InvalidFileException, struct.error)


def same_identity(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)


def file_hash(path, expected=None):
    st = path.lstat()
    if (not plain_file(path) or path.resolve(strict=True) != path
            or (expected and same_identity(st) != expected)):
        raise ValueError("文件已变更或经过链接")
    with path.open("rb") as f:
        value = stream_hash(f)
    if same_identity(path.lstat()) != same_identity(st):
        raise ValueError("读取期间文件已变更")
    return value


def stream_hash(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(512 * 1024), b""):
        h.update(block)
    return h.hexdigest()


def local_metadata(path, loader):
    if not plain_file(path) or path.resolve(strict=True) != path or path.stat().st_size > MAX_PLIST:
        return {}
    data = loader(path.read_bytes())
    return data if isinstance(data, dict) else {}


def app_metadata(path):
    for sub in ("Info.plist", "Contents/Info.plist"):
        try:
            data = local_metadata(path / sub, plistlib.loads)
            if data:
                return data.get("ApplicationProperties", data)
        except SKIP:
            continue
    return {}


def checked_zip(path):
    """Bound the central directory before ZipFile allocates per-member objects."""
    if not plain_file(path) or path.resolve(strict=True) != path:
        raise ValueError("压缩包路径无效")
    with path.open("rb") as f:
        # ZIP64 archives need separate validation and remain inventory-only.
        f.seek(max(0, path.stat().st_size - 65557))
        tail = f.read()
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or pos + 22 > len(tail) or tail[max(0, pos-20):pos-16] == b"PK\x06\x07":
        raise ValueError("无效或 ZIP64 目录")
    _, disk, start, _, count, length, _, notes = struct.unpack_from("<4s4H2IH", tail, pos)
    if disk or start or count > MAX_MEMBERS or length > MAX_CENTRAL or pos + 22 + notes != len(tail):
        raise ValueError("多卷、目录过大或格式异常")
    return zipfile.ZipFile(path)


def check_members(z):
    members = {}
    total = 0
    seen = set()
    if len(z.filelist) > MAX_MEMBERS:
        raise ValueError("包内条目过多")
    for item in z.infolist():
        name = item.orig_filename.rstrip("/")
        parts = name.split("/")
        if (not name or name in seen or any(p in ("", ".", "..") for p in parts)
                or "\\" in name or ":" in name or "\x00" in name or name.startswith("/")
                or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or item.flag_bits & 1 or stat.S_ISLNK(item.external_attr >> 16)):
            raise ValueError("重名、不安全路径、加密或链接")
        seen.add(name)
        if item.is_dir():
            continue
        total += item.file_size
        if total > MAX_EXPANDED or item.file_size > 500 * max(item.compress_size, 1):
            raise ValueError("超出解压核对上限")
        members[name] = item
    return members


def metadata_fields(info):
    if not isinstance(info, dict):
        info = {}
    def field(name):
        value = str(info.get(name) or "")
        return value if len(value) <= 180 and value.isprintable() else ""
    return dict(bundle_id=field("CFBundleIdentifier"), version=field("CFBundleShortVersionString"),
                build=field("CFBundleVersion"), platform=field("DTPlatformName"))


def inspect_ipa(path):
    with checked_zip(path) as z:
        files = check_members(z)
        plists = [f for name, f in files.items() if PurePosixPath(name).match("Payload/*.app/Info.plist")
                  and name.count("/") == 2 and f.file_size <= MAX_PLIST]
        if len(plists) != 1:
            raise ValueError("主应用不唯一")
        return metadata_fields(plistlib.loads(z.read(plists[0])))


def verified_tree(folder, package, *, ipa):
    """Match the complete extracted tree, including Symbols, with the retained archive."""
    before = same_identity(package.lstat())
    if (folder.resolve() != folder or not folder.is_dir() or not plain_file(package)
            or package.parent != folder.parent):
        raise ValueError("压缩包必须独立保留在同一父目录")
    with checked_zip(package) as z:
        files = check_members(z)
        if not files or (ipa and not any(k.startswith("Payload/") for k in files)):
            raise ValueError("无可比对的条目")
        verified = 0
        directories = {}
        valid_dirs = {p.as_posix() for name in files for p in PurePosixPath(name).parents}
        valid_dirs.update(f.filename.rstrip("/") for f in z.infolist() if f.is_dir())
        todo = [folder]
        while todo:
            top = todo.pop()
            directories[top] = same_identity(top.lstat())
            for p in top.iterdir():
                st = p.lstat()
                if (st.st_dev != before[0] or stat.S_ISLNK(st.st_mode)
                        or getattr(st, "st_flags", 0) & 0x40000000
                        or getattr(st, "st_file_attributes", 0) & 0x441400):
                    raise ValueError("存在链接、占位项或跨卷数据")
                if stat.S_ISDIR(st.st_mode):
                    if p.relative_to(folder).as_posix() not in valid_dirs:
                        raise ValueError("含包外目录")
                    todo.append(p)
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise ValueError("存在特殊或共享文件")
                name = p.relative_to(folder).as_posix()
                ref = files.get(name)
                if not ref or ref.file_size != st.st_size:
                    raise ValueError("含包外文件或大小不同")
                if os.path.exists(str(p) + "/..namedfork/rsrc") and os.stat(str(p) + "/..namedfork/rsrc").st_size:
                    raise ValueError("含额外资源分支")
                with z.open(ref) as src:
                    if stream_hash(src) != file_hash(p, same_identity(st)):
                        raise ValueError("文件内容不同")
                verified += 1
        if any(same_identity(p.lstat()) != old for p, old in directories.items()):
            raise ValueError("比对期间目录发生变化")
        if verified != len(files) or same_identity(package.lstat()) != before:
            raise ValueError("缺少文件或原包变化")
    return verified


def compare_folder(path, ipa, boundary):
    if path == boundary or not path.parent.is_relative_to(boundary):
        return None
    try:
        if ipa:
            options = [p for p in path.parent.iterdir() if p.suffix.lower() == ".ipa"]
            if not options:
                return None
            if len(options) != 1:
                raise ValueError("同目录有多个 IPA，需人工配对")
            original = options[0]
            details = inspect_ipa(original)
            if not all(details.get(k) for k in ("bundle_id", "version", "build")):
                raise ValueError("无法验证应用标识和构建号")
        else:
            original = path.with_name(path.name + ".zip")
            if not plain_file(original):
                return None
        checked = verified_tree(path, original, ipa=ipa)
        receipt = False
        if ipa:
            evidence = local_metadata(path.parent / "ipa-verification.json", json.loads)
            checksum = evidence.get("ipaSha256") or evidence.get("sha256")
            if checksum:
                if checksum != file_hash(original):
                    raise ValueError("原包与保存的校验值不一致")
                receipt = True
        return dict(path=str(path), original=str(original), verified=True,
                    matched_files=checked, receipt_match=receipt, kind="ipa" if ipa else "zip")
    except SKIP as exc:
        return dict(path=str(path), verified=False, reason=str(exc) if type(exc) is ValueError else type(exc).__name__)


class Inventory:
    """Version evidence and duplicate groups are independent of the size ledger."""
    def __init__(self, releases):
        self.releases = set(releases)
        self.versions = []
        self.copies = []
        self.archives = []
        self.files = defaultdict(list)
        self.hash_errors = 0
        self.bundles = defaultdict(list)

    def build_relation(self, details):
        """Only compare numeric builds of the same application and marketing version."""
        prefix = details["bundle_id"] + "@" + details["version"] + "+"
        others = [r[len(prefix):] for r in self.releases if r.startswith(prefix)]
        if not others:
            return ""
        builds = [details["build"], *others]
        if all(all(part.isascii() and part.isdigit() and len(part) < 15 for part in b.split(".")) for b in builds):
            current, *known = [tuple(map(int, b.split("."))) for b in builds]
            if current < min(known):
                return "历史构建，早于已核实构建"
            if current > max(known):
                return "后续构建，交付待核实"
        return "同版本其他构建，待审"

    def bundle(self, path, size, allow_read=True):
        kind = path.suffix.lower()
        details = metadata_fields({})
        error = ""
        if allow_read:
            try:
                details = inspect_ipa(path) if kind == ".ipa" else metadata_fields(app_metadata(path))
            except SKIP as exc:
                error = type(exc).__name__
        token = "{bundle_id}@{version}+{build}".format(**details)
        row = dict(path=str(path), kind=kind, size_bytes=size, **details)
        if error:
            row["metadata_error"] = error
        complete = all(details[k] for k in ("bundle_id", "version", "build"))
        match = complete and token in self.releases and not details["platform"].casefold().endswith("simulator")
        row["matches_release"] = match
        row["other_build"] = False
        if kind == ".xcarchive":
            label = "保留发布归档"
        elif match:
            label = "匹配交付构建，保留原件"
        elif not complete:
            label = "版本信息不完整"
        elif details["platform"].casefold().endswith("simulator"):
            label = "模拟器构建，不能据此确认交付"
        else:
            relation = self.build_relation(details)
            row["other_build"] = bool(relation)
            label = relation or "构建记录，交付情况未核实"
        row["status"] = label
        self.versions.append(row)
        return row

    def archive(self, path, size):
        item = dict(path=str(path), size_bytes=size)
        try:
            with checked_zip(path) as z:
                contents = check_members(z)
                item.update(entries=len(contents), unpacked_logical_bytes=sum(i.file_size for i in contents.values()))
        except SKIP as exc:
            item["inspection_error"] = type(exc).__name__
        self.archives.append(item)

    def index_file(self, path, st, allocated):
        if st.st_nlink == 1 and st.st_size:
            self.files[st.st_size].append((path, same_identity(st), allocated))

    def index_bundle(self, path, size, protected):
        """Only compare explicitly requested local project apps, never installed system apps."""
        try:
            start = path.lstat()
            todo = [path]
            tree = hashlib.sha256()
            count = 0
            while todo:
                top = todo.pop()
                before = same_identity(top.lstat())
                for child in sorted(top.iterdir(), key=lambda p: p.name):
                    st = child.lstat()
                    count += 1
                    if (count > MAX_MEMBERS or st.st_dev != start.st_dev or protected(child.name.casefold())
                            or getattr(st, "st_file_attributes", 0) & 0x441400
                            or getattr(st, "st_flags", 0) & 0x40000000):
                        raise ValueError("应用含保护项或超过核对上限")
                    relative = child.relative_to(path).as_posix()
                    tree.update(os.fsencode(relative) + b"\x00")
                    if stat.S_ISDIR(st.st_mode):
                        tree.update(b"D")
                        todo.append(child)
                    elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                        tree.update(b"F" + file_hash(child, same_identity(st)).encode("ascii"))
                    else:
                        raise ValueError("应用含特殊项或链接")
                if before != same_identity(top.lstat()):
                    raise ValueError("应用目录已变化")
            if same_identity(start) != same_identity(path.lstat()):
                raise ValueError("应用已变化")
            if count:
                self.bundles[tree.digest()].append((str(path), size))
        except SKIP:
            self.hash_errors += 1

    def duplicates(self):
        matches = []
        for size, paths in self.files.items():
            if len(paths) < 2:
                continue
            content = defaultdict(list)
            for path, identity, blocks in paths:
                try:
                    content[file_hash(path, identity)].append((str(path), blocks))
                except SKIP:
                    self.hash_errors += 1
            for group in content.values():
                if len(group) > 1:
                    matches.append(dict(kind="file", paths=sorted(p for p, _ in group), file_bytes=size,
                                        size_bytes=sum(v for _, v in group), status="内容相同，需确认各自用途"))
        for group in self.bundles.values():
            if len(group) > 1:
                matches.append(dict(kind="app", paths=sorted(p for p, _ in group),
                                    file_bytes=group[0][1], size_bytes=sum(v for _, v in group),
                                    status="应用内相对路径及文件内容相同，需人工核对用途和签名"))
        self.bundles.clear()
        self.files.clear()
        return sorted(matches, key=lambda item: (-item["size_bytes"], item["paths"][0]))
