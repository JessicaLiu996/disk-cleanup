# disk-cleanup

用于 macOS、Windows 和 Linux 的 Agent Skill。先盘点本地储存空间，按类别解释占用，再给出可确认的清理建议。扫描脚本只读，清理由 Agent 在用户明确确认范围和方式后执行。

## 首先看到什么

- **全局盘点表**列出各类实测、可回收估算、需要审查和保护的体积、已测但用途未知的空间。提供同范围的系统分类读数后，还会显示覆盖率和差额。
- **子目录和小文件**按用途归组。默认遍历可访问的本地卷，计入所有大小、后缀、隐藏文件及无扩展名文件。保护区、云端占位、不可读目录、链接、虚拟入口及无法识别的挂载会单独说明。
- **应用和交付包**按 Bundle ID、版本、构建号和平台对照。识别 IPA、App、Xcode 归档和已核验的解压副本。没有交付凭据时保留原包。
- **可复用的地图**由扫描器实际读取。公共规则来自 [storage-map.json](references/storage-map.json)，私人补充规则保存在本机，不能自动升级为安全可清。

示意数据如下，单位为 GB。实际表格随扫描结果生成。

| 储存分类 | 总占用 | 实测 | 安全可清 | 建议审查 | 需要保留 | 尚未判明 | 判明率 | 覆盖率 | 未覆盖 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 文稿 | 24 | 20 | 1 | 3 | 14 | 2 | 90% | 83.33% | 4 |
| 开发者 | 10 | 10 | 2 | 2 | 6 | 0 | 100% | 100% | 0 |

四项判断合计等于实测。判明率表示实测中已能判断用途的比例。覆盖率用实测除以同一范围的系统参考值。没有系统参考时只显示实测，覆盖率与差额留空。路径分类无法精确复刻系统索引，超出参考值时报告偏差。快照、克隆、稀疏文件、共享链接、权限和统计时点都会影响对账，不能把差额计入可释放空间。

## 安装方式

### 方式 1：直接让你的 AI Agent 安装（推荐）
把本仓库地址发给 Antigravity / Claude Code / Codex / Cursor 等 Agent：
```text
帮我安装这个 skill：https://github.com/JessicaLiu996/disk-cleanup
```

### 方式 2：使用 Agent Skills CLI 一行安装
```bash
npx skills add JessicaLiu996/disk-cleanup
```

### 方式 3：手动克隆到本地 Skills 目录
```bash
# Antigravity
git clone https://github.com/JessicaLiu996/disk-cleanup.git ~/.gemini/antigravity/skills/disk-cleanup

# Claude Code
git clone https://github.com/JessicaLiu996/disk-cleanup.git ~/.claude/skills/disk-cleanup

# Codex
git clone https://github.com/JessicaLiu996/disk-cleanup.git ~/.codex/skills/disk-cleanup
```

---

## 在对话中使用

- “盘点电脑储存空间，先给每类总表，再把大量小文件和未知目录拆开看。”
- “这个项目有几个同名 App 和 IPA，哪些是测试构建，哪些能确认交付？先只读。”
- “仅处理刚才确认的两项缓存并复测。保留下载、交付原件和个人资料。”

Agent 遵循 [SKILL.md](SKILL.md) 的四步流程。绿灯仍需确认，黄灯先审查，受保护或未核实的项目不动。优先可逆方式，移入废纸篓的体积与卷可用空间净变化分开报告。

## 单独运行只读扫描器

在仓库根目录用 Python 3.9 或更新版本执行，仅使用标准库。Windows 可将 `python3` 换为 `py -3`。

```bash
# 默认扫描可识别的本地卷
python3 -B scripts/scan_disk.py

# 仅盘点指定项目，展开逐层占用与未知项
python3 -B scripts/scan_disk.py --root "$HOME/Projects/demo" --group-mb 0 --format json

# 分类对照示例，请换成同设备、同范围、同一时点的真实读数
python3 -B scripts/scan_disk.py --category-total '文稿=24GB' --category-total '开发者=10GB'

# 用已核实的交付记录核对指定项目，并读取同大小文件做内容比对
python3 -B scripts/scan_disk.py --root "$HOME/Projects/demo" --release 'org.example.app@1.2+22' --verify-duplicates

# 仅校验规则，不遍历磁盘
python3 -B scripts/scan_disk.py --check-map
```

| 选项 | 行为 |
|---|---|
| `--scope all`、`home`、`focused` | 默认为全部可见本地卷。后两者仅检查用户目录或快速抽查。具体平台限制见 [系统参考](references/os-guides.md)。 |
| `--root PATH` | 只扫描指定路径，可重复。用真实绝对路径，避免软链。项目规则需在范围内找到项目清单。 |
| `--category-total 名称=大小` | 可重复，支持 B、MB、GB、MiB、GiB 等单位。用系统设置或用户提供的读数作参考。 |
| `--metadata-only` | 仅统计文件系统属性，不读文件或应用包内容。 |
| `--verify-duplicates` | 可选。读取指定范围内适用的个人文件和项目 App，比对内容，并核对下载目录的同名 ZIP 解压副本。可能耗时，优先限定范围。 |
| `--release ID@版本+构建号` | 可重复。核对用户已确认的交付构建，不按最新时间或最大版本推断。 |
| `--group-mb 0` | 逐层列出未知项与目录总量。目录总量包含子项，不能相加。默认按 1 MiB 粒度汇总未知项。 |
| `--limit 0`、`--min-target-mb`、`--min-file-mb` | 取消 Markdown 明细行数限制、调整展示门槛或个人大文件标记。均不排除小文件，也不改变可清估算。 |
| `--stale-days`、`--max-entries` | 默认 30 天仅作审查线索。条目上限默认 0，即不限。诊断限额导致的部分扫描不得用于整目录清理。 |
| `--map FILE` | 载入指定补充地图，规则和样例见 [缓存地图](references/cache-map.md)。 |
| `--docker` | 额外查询本机 Docker 的汇总统计，不计入可回收估算。 |

JSON 保留完整候选和观察记录。`storage_categories` 是不重复的分类账，`coverage` 提供主盘差额、未覆盖原因和样例。`directory_rollups`、`version_groups`、`versions`、`verified_copies`、`duplicates` 和 `archives` 是同一批文件的不同视图。压缩包只按落盘占用计一次。接口不写报告文件，分享输出前自行去除敏感信息。

## 开发和验证

```bash
python3 -B -m unittest discover -s tests -v
```

测试使用隔离的临时目录和模拟卷数据。脚本入口为 [scan_disk.py](scripts/scan_disk.py)，分卷统计、规则加载、包核验和输出分别位于 `scripts/storage_overview.py`、`scripts/storage_map.py`、`scripts/artifacts.py` 和 `scripts/report.py`。

## License

[MIT](LICENSE)
