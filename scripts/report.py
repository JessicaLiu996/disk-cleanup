"""File allocations, system totals and estimates are separate ledgers."""
import html
import os
from collections import defaultdict
from dataclasses import asdict


def version_summary(records):
    groups = defaultdict(list)
    for record in records:
        if record["bundle_id"]:
            groups[record["bundle_id"]].append(record)
    result = []
    for app, items in groups.items():
        builds = sorted({(r["version"], r["build"]) for r in items if r["version"] and r["build"]})
        result.append(dict(bundle_id=app, copies=len(items), builds=[v + " (" + b + ")" for v, b in builds],
                           contains_ipa=any(r["kind"] == ".ipa" for r in items),
                           matches_release=any(r["matches_release"] for r in items),
                           size_bytes=sum(r["size_bytes"] for r in items)))
    return sorted(result, key=lambda g: (not g["contains_ipa"], -len(g["builds"]), -g["copies"], g["bundle_id"]))


def build_report(report, args, disk, volumes, snapshots, docker):
    for volume in volumes:
        if not volume.get("mount") or volume.get("used_bytes") is None:
            continue
        try:
            measured = report.device_bytes.get(os.stat(volume["mount"]).st_dev, 0)
        except OSError:
            continue
        volume["measured_file_bytes"] = measured
        volume["difference_bytes"] = volume["used_bytes"] - measured
        volume["outside_measured_files_bytes"] = max(0, volume["difference_bytes"])
    rows = report.category_rows(dict(args.category_total))
    coverage = report.coverage()
    measured = sum(row["size_bytes"] for row in rows)
    unknown = sum(row["unknown_bytes"] for row in rows)
    coverage.update(measured_bytes=measured, unknown_bytes=unknown, classified_bytes=measured - unknown)
    if report.scope == "all" and not report.requested and disk.get("used_bytes") and not disk.get("status"):
        # Never compare several disks' combined allocations to the boot disk alone.
        if report.system == "macOS" and any(v["scope"].startswith("启动磁盘卷") for v in volumes):
            roots = report.root_sizes
            primary = roots[0]["size_bytes"] if roots and roots[0]["path"] == "/" else None
        else:
            try:
                primary = report.device_bytes.get(os.stat(disk["mount"]).st_dev)
            except OSError:
                primary = None
        if primary is not None:
            coverage.update(boot_measured_bytes=primary, boot_difference_bytes=disk["used_bytes"] - primary,
                            boot_coverage_pct=round(100 * primary / disk["used_bytes"], 2))
    totals = {tier: sum(c.size_bytes for c in report.candidates if c.tier == tier)
              for tier in ("green", "yellow", "red")}
    groups = version_summary(report.artifacts.versions)
    rank = {g["bundle_id"]: i for i, g in enumerate(groups)}
    def order(record):
        return (rank.get(record["bundle_id"], len(rank)), record["kind"] != ".ipa",
                record["version"], record["build"], record["path"])
    return dict(os=report.system, disk=disk, volumes=volumes, storage_categories=rows,
                coverage=coverage, directory_rollups=report.directories_by_size, summaries=report.summaries, findings=report.findings,
                estimated_reclaimable_bytes=sum(row["safe_bytes"] for row in rows),
                totals=totals, candidates=[asdict(c) for c in report.candidates],
                top_home_dirs=sorted(report.home_sizes, key=lambda row: -row["size_bytes"]),
                large_files=sorted(report.large_files, key=lambda row: -row["size_bytes"]),
                version_groups=groups, versions=sorted(report.artifacts.versions, key=order),
                verified_copies=report.artifacts.copies, archives=report.artifacts.archives,
                duplicates=report.duplicates, rule_map=dict(sources=len(report.map.paths), active_rules=len(report.map.loaded)),
                docker=docker, macos_local_snapshots=snapshots)


def clean(text):
    # Paths, plist fields and rule labels are data, even if they look like Markdown.
    text = "".join(c if c.isprintable() else "�" for c in str(text))
    return html.escape(text, quote=False).replace("|", "&#124;").replace(chr(96), "&#96;")


def path(row):
    return chr(96) + clean(row["path"]) + chr(96)


def render(data, args, fmt):
    cov = data["coverage"]
    disk = data["disk"]
    scope = {"all": "本地卷", "home": "用户目录", "roots": "指定路径", "focused": "快速检查"}[cov["scope"]]
    print("## 储存空间盘点 · " + data["os"] + " · " + scope)
    if disk and not disk.get("status"):
        print(f"\n主盘已用 {fmt(disk['used_bytes'])}，可用 {fmt(disk['free_bytes'])}。")
    print(f"\n已统计 {cov['files']:,} 个文件，合计 {fmt(cov['measured_bytes'])}。"
          f"安全可清估算 **{fmt(data['estimated_reclaimable_bytes'])}**，"
          f"建议审查 {fmt(data['totals']['yellow'])}，已测但用途未明 {fmt(cov['unknown_bytes'])}。")
    if "boot_difference_bytes" in cov:
        delta = cov["boot_difference_bytes"]
        label = "未对齐" if delta >= 0 else "实测超出卷统计"
        print(f"\n主盘文件占已用空间 {cov['boot_coverage_pct']}%，{label} {fmt(abs(delta))}。"
              "系统管理数据、快照、克隆、权限和统计口径都会影响差额。")
    print("\n| 储存分类 | 总占用 | 实测 | 安全可清 | 建议审查 | 需要保留 | 尚未判明 | 判明率 | 覆盖率 | 未覆盖 | 状态 |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for row in data["storage_categories"]:
        has_base = row["reference_bytes"] is not None
        known = bool(row["files"])
        total = fmt(row["total_bytes"]) if has_base or known else "—"
        cells = [fmt(row[k]) if known else "—" for k in (
            "size_bytes", "safe_bytes", "review_bytes", "keep_bytes", "unknown_bytes")]
        ratio = "—" if row["coverage_pct"] is None else str(row["coverage_pct"]) + "%"
        analyzed = "—" if row["analyzed_pct"] is None else str(row["analyzed_pct"]) + "%"
        gap = fmt(row["gap_bytes"])
        if (row["difference_bytes"] or 0) < 0:
            gap = "超出 " + fmt(-row["difference_bytes"])
        print("| " + " | ".join([clean(row["name"]), total + ("¹" if has_base else ""),
                                    *cells, analyzed, ratio, gap, row["status"]]) + " |")
    print("\n¹ 代表提供的分类参考值。其余总占用为实测值。判明率按已判明占实测计算，覆盖率按实测与参考值计算，"
          "未覆盖的差额不能当作可清空间。分类按路径近似，四项判断合计等于实测。")
    if cov["issue_count"] or cov["ignored"]:
        reasons = {**cov["by_reason"], **cov["ignored"]}
        print("\n跳过或未完整统计的项目包括" + "、".join(f"{clean(k)} × {v}" for k, v in reasons.items()) + "。")
        for item in cov["examples"][:3]:
            print(f"- {clean(item['reason'])} · {path(item)}")

    def section(title, rows, line, minimum=0):
        if not rows:
            return
        print("\n### " + title + f"（共 {len(rows)} 项）\n")
        n = 0
        for item in rows:
            if minimum and item["size_bytes"] < minimum:
                continue
            if args.limit and n == args.limit:
                break
            print("- " + line(item))
            n += 1
        if n < len(rows):
            print(f"\n另有 {len(rows) - n} 项未展开。用 --limit 0 --min-target-mb 0 或 JSON 查看。")

    for tier, title in (("green", "安全可清候选"), ("yellow", "建议审查"), ("red", "保留")):
        section(title, [c for c in data["candidates"] if c["tier"] == tier],
                lambda r: f"#{r['id']} {clean(r['app'])} · {clean(r['name'])} · {clean(r['category'])} · "
                f"{fmt(r['size_bytes'])}（{r['files']} 个文件）"
                + (f" · 预计可回收 {fmt(r['reclaimable_bytes'])}" if tier == "green" else "")
                + (" · 只审查，勿整项删除" if r["review_only"] else "")
                + (f" · 含共享文件 {fmt(r['shared_bytes'])}" if r["shared_bytes"] else "")
                + (f" · {clean(r['evidence'])}" if r["evidence"] else "")
                + (" · 部分统计" if r["partial"] else "") +
                f" · {path(r)} · {clean(r['impact'])} · {clean(r['action'])}", args.min_target_mb * 1024**2)
    section("应用版本对照", [g for g in data["version_groups"] if g["copies"] > 1 or g["contains_ipa"]],
            lambda r: f"{clean(r['bundle_id'])} · {r['copies']} 份 · "
            + clean("、".join(r["builds"]) or "版本不完整")
            + (" · 有交付记录匹配" if r["matches_release"] else " · 交付未核实"))
    section("构建与交付凭据", data["versions"],
            lambda r: f"{clean(r['bundle_id'] or '未识别')} {clean(r['version'] or '?')} "
            f"({clean(r['build'] or '?')}) · {clean(r['platform'] or '平台未知')} · {r['status']} · {fmt(r['size_bytes'])} · {path(r)}")
    section("解压副本核对", data["verified_copies"],
            lambda r: path(r) + (" · 已与 " + clean(r["original"]) + " 逐文件核对"
                                 if r["verified"] else " · 保留，" + clean(r["reason"])))
    section("文件内容相同，需核对用途", data["duplicates"],
            lambda r: f"{fmt(r['file_bytes'])} × {len(r['paths'])} · " + "、".join(clean(p) for p in r["paths"]))
    section("逐层占用（包含子目录，不能相加）", data["directory_rollups"],
            lambda r: f"{path(r)} · {fmt(r['size_bytes'])} · {r['files']} 个文件"
            + (" · 部分统计" if r["partial"] else ""))
    section("个人目录中的大文件（已计入分类）", data["large_files"],
            lambda r: f"{path(r)} · {fmt(r['size_bytes'])} · {clean(r['category'])}")
    for state, title in (("未知", "尚未判明的子路径"), ("保护", "保留项")):
        section(title, [r for r in data["findings"] if r["status"] == state],
                lambda r: f"{path(r)} · {fmt(r['size_bytes'])} · {r['files']} 个文件 · {clean(r['reason'])}")
    if data["docker"] or data["macos_local_snapshots"]:
        print(f"\n另有 {len(data['docker'])} 组 Docker 统计、{len(data['macos_local_snapshots'])} 个本地快照，"
              "不重复计入候选。")
    print("\n本次仅盘点。确认具体编号、路径与处理方式后再清理。")
