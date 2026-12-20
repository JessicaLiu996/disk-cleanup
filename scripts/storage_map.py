"""Data-only storage rules. Matching a name never grants permission to delete it."""
import fnmatch
import json
import ntpath
import os
import re
import stat
from pathlib import Path

BUILTIN = Path(__file__).resolve().parents[1] / "references" / "storage-map.json"
LOCAL = ".config/disk-cleanup/storage-map.json"
SYSTEMS = {"macOS", "Windows", "Linux"}
CHECKS = {"cache", "modules", "compiled", "library", "stale-file", "review", "build-review"}
MANIFESTS = {"package.json", "Cargo.toml", "pyproject.toml", "requirements.txt", "pom.xml",
             "build.gradle", "build.gradle.kts", "Package.swift", "Podfile", "go.mod"}
MODULES = {".pcm", ".swiftmodule", ".swiftdoc", ".modulevalidation", ".timestamp",
           ".swiftinterface", ".idx", ".swiftdeps", ".apinotes", ".pch", ".tmp"}
COMPILED = MODULES | {".o", ".d", ".dia", ".scan", ".hmap", ".dep", ".bc", ".air",
                      ".metal-ar", ".swiftconstvalues", ".swiftdeps~", ".dia~", ".resp",
                      ".dat", ".linkfilelist", ".filelist", ".modulemap", ".map", ".tbd",
                      ".yaml", ".json", ".xcfilelist", ".swiftdependency", ".swiftmoduleinterface"}


def plain_file(p):
    try:
        st = p.lstat()
        return (stat.S_ISREG(st.st_mode) and not getattr(st, "st_flags", 0) & 0x40000000
                and not getattr(st, "st_file_attributes", 0) & 0x441400)
    except OSError:
        return False


def plain_directory(p):
    try:
        st = p.lstat()
        return (stat.S_ISDIR(st.st_mode) and not getattr(st, "st_flags", 0) & 0x40000000
                and not getattr(st, "st_file_attributes", 0) & 0x441400)
    except OSError:
        return False


def marker(folder):
    return any(plain_file(folder / m) for m in MANIFESTS)


def load_rules(path, local=False):
    """Reject malformed maps as a whole. Local files cannot promote items to green."""
    if not plain_file(path) or path.stat().st_size > 2_000_000 or path.resolve() != path.absolute():
        raise ValueError("地图必须是无链接的本地 JSON 文件（最多 2 MB）")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("rules"), list):
        raise ValueError("地图必须包含 version=1 和 rules 数组")
    required = {"id", "systems", "tier", "app", "name", "impact", "action", "patterns"}
    ids = set()
    for n, rule in enumerate(data["rules"], 1):
        def invalid(msg):
            raise ValueError(f"地图规则 {n}：{msg}")
        if (not isinstance(rule, dict) or required - rule.keys()
                or rule.keys() - required - {"check", "category", "evidence"}):
            invalid("检查字段名和必填项")
        for key in rule.keys() - {"systems", "patterns"}:
            v = rule[key]
            if not isinstance(v, str) or not v.strip() or len(v) > 500 or not v.isprintable():
                invalid(f"{key} 必须是单行文本")
        if rule["id"] in ids or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", rule["id"]):
            invalid("id 无效或重复")
        ids.add(rule["id"])
        if (not isinstance(rule["systems"], list) or not rule["systems"]
                or not all(isinstance(s, str) and s in SYSTEMS for s in rule["systems"])):
            invalid("系统名无效")
        if rule["tier"] not in {"green", "yellow", "red"} or rule.get("check", "cache") not in CHECKS:
            invalid("未知风险或验证方式")
        if local and (rule["tier"] == "green" or "category" in rule or not rule.get("evidence")):
            invalid("本机规则须记录 evidence，只能标为 yellow/red，不能改分类")
        if not isinstance(rule["patterns"], list) or not rule["patterns"]:
            invalid("patterns 应为非空数组")
        for pattern in rule["patterns"]:
            if (not isinstance(pattern, str) or not pattern.isprintable() or len(pattern) > 500
                    or "\\" in pattern or "**" in pattern or any(
                        x in ("", ".", "..") for x in pattern.lstrip("/").split("/"))
                    or pattern.startswith("//")):
                invalid("路径不合法。使用单层通配符和正斜杠")
            if local and (not pattern.startswith(("~/", "@/")) or len(pattern.split("/")) < 3
                          or any(c in (pattern.split("/")[1] + pattern.split("/")[-1]) for c in "*?[")
                          or ":" in pattern or "~" in pattern[1:]):
                invalid("本机规则应从 ~/ 或 @/ 锚定到具体子路径")
            if not pattern.startswith(("~/", "@/", "/", "%LocalAppData%/", "%AppData%/", "%UserProfile%/", "C:/")):
                invalid("未知路径前缀")
    return data["rules"]


def build_cache_map_targets(system):
    return [r for r in load_rules(BUILTIN) if system in r["systems"]]


def tail_key(name):
    ext = Path(name).suffix.lower()
    return ext if ext and not any(c in ext for c in "*?[") else ""


class StorageMap:
    """Index by literal final component. Wildcards never cross a directory boundary."""
    def __init__(self, system, home, extra=None, use_local=True):
        self.exact = {}
        self.named = {}
        self.globs = {}
        self.children = {}
        self.projects = {}
        self.project_files = {}
        self.system = system
        self.home = home
        self.loaded = []
        self.project_markers = {}
        self.paths = [BUILTIN]
        self.patterns = set()
        if extra:
            self.paths.append(Path(extra).expanduser().absolute())
        elif use_local and os.path.lexists(home / LOCAL):
            self.paths.append(home / LOCAL)
        for idx, path in enumerate(self.paths):
            for item in load_rules(path, local=idx > 0):
                if system not in item["systems"]:
                    continue
                if item["id"] in self.loaded:
                    raise ValueError("本机地图与内置规则 id 冲突")
                self.loaded.append(item["id"])
                rule = dict(item, local=idx > 0)
                for pattern in item["patterns"]:
                    if idx and pattern in self.patterns:
                        raise ValueError("本机地图的路径模式与现有规则重复")
                    self.patterns.add(pattern)
                    self.add(pattern, rule)

    def add(self, pattern, rule):
        if pattern.startswith("@/"):
            parts = tuple(pattern.split("/")[1:])
            if any(c in parts[-1] for c in "*?["):
                self.project_files.setdefault(tail_key(parts[-1]), []).append((parts, rule))
            else:
                self.projects.setdefault(parts[-1], []).append((parts, rule))
            return
        if pattern.startswith("~/"):
            path = self.home / pattern[2:]
        elif self.system == "Windows":
            path = Path(ntpath.expandvars(pattern).replace("\\", os.sep))
        else:
            path = Path(pattern)
        if not path.is_absolute() or path == self.home or path in self.home.parents:
            return
        if all(c not in pattern for c in "*?["):
            self.exact[path] = rule
        elif path.name == "*" and not any(c in str(path.parent) for c in "*?["):
            self.children[path.parent] = rule
        elif any(c in path.name for c in "*?["):
            self.globs.setdefault(tail_key(path.name), []).append((path, rule))
        else:
            self.named.setdefault(path.name, []).append((path, rule))

    def for_path(self, path, is_dir, boundary):
        if path in self.exact:
            return self.exact[path]
        if self.children and is_dir and path.parent in self.children:
            return self.children[path.parent]
        for pattern, rule in self.named.get(path.name, ()):
            if path.match(str(pattern)):
                return rule
        ext = path.suffix.lower()
        for pattern, rule in self.globs.get(ext, ()):
            if fnmatch.fnmatch(path.name, pattern.name) and path.match(str(pattern)):
                return rule
        for pattern, rule in (self.globs.get("", ()) if ext else ()):
            if fnmatch.fnmatch(path.name, pattern.name) and path.match(str(pattern)):
                return rule
        options = self.projects.get(path.name, ())
        patterns = self.project_files.get(ext, ())
        any_ext = self.project_files.get("", ()) if ext else ()
        if not options and not patterns and not any_ext:
            return None
        for parts, rule in (*options, *patterns, *any_ext):
            if not fnmatch.fnmatchcase(path.name, parts[-1]) or len(path.parts) <= len(parts):
                continue
            if not all(fnmatch.fnmatchcase(p, pat) for p, pat in zip(path.parts[-len(parts):], parts)):
                continue
            project = path.parents[len(parts) - 1]
            if not project.is_relative_to(boundary) or (boundary == Path(boundary.anchor) and not project.is_relative_to(self.home)):
                continue
            if project not in self.project_markers:
                self.project_markers[project] = marker(project)
            if self.project_markers[project]:
                return rule
        return None
