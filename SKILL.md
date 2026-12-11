---
name: disk-cleanup
description: Safely diagnose and free up disk space across macOS, Windows, and Linux without accidental deletion. Enforces a 4-step workflow (read-only full scan & unknown-folder investigation → cache-map matching & Green/Yellow/Red decision table → explicit user confirmation in chat → safe reversible cleanup, before/after verification & cache-map evolution). Covers dev caches (uv/pip/npm/pnpm/Homebrew/Docker/Xcode/Gradle/Cargo/Go), browser caches & Service Workers, high-usage apps (WeChat, Lark/Feishu, Telegram, DingTalk, WeCom, Bilibili), stale installers, large files, and leftover app data. Use whenever the user asks to clean their computer, free up disk space, diagnose storage hogs, or purge caches.
---

# Disk Cleanup (`disk-cleanup`)

跨 **macOS / Windows / Linux** 的安全磁盘诊断与清理助手。核心目标：**绝不误删重要数据，同时精准清掉真正占空间的无用大头。**

---

## 6 条防误删铁律（违反任何一条立即停手）

1. **第一轮纯只读**：用户明确确认前，一个字节都不删、不改、不移动。
2. **地图优先，未知不动**：清理任何路径前先查 `references/cache-map.md`。地图里没有的大目录，先只读下钻查清归属与内容；**查不清楚一律标为「未知，不建议动」**。
3. **状态神圣**：登录态、聊天/消息数据库、书签、密码、Cookie、IndexedDB、钥匙串、`.ssh`/`.env`/`.git`、Docker Volumes、个人文档/照片，**永远不自动清理**。
4. **先退场再动手**：涉及正在运行的浏览器、飞书、Telegram 等应用，先提醒或优雅退出进程再清，避免边删边重建或文件损坏。
5. **可逆优先 & 不代跑 `sudo`**：
   - 能用工具原生清理命令（如 `uv cache clean`、`brew cleanup`、`docker builder prune`）绝不粗暴 `rm -rf`。
   - 涉及下载文件、大文件、黄灯用户文件或疑似残留，**默认移入废纸篓/回收站**（可逆），除非用户明确要求永久删除。
   - 涉及 `sudo` / 管理员权限的系统级命令（`apt clean`、`journalctl`、`DISM` 等），**只输出命令让用户自行执行，绝不代跑**。
6. **删除前报数，删后复测**：每项必须标清编号、占用大小、归属应用、风险等级和删除后果；删完必须复测磁盘空间报真实战果。

---

## 标准 4 步闭环

### Step 1：全盘只读体检 & 追查「神秘大目录」

1. 识别操作系统（`macOS` / `Windows` / `Linux`），读取对应系统布局参考 `references/os-guides.md` 和活缓存地图 `references/cache-map.md`。
2. 运行内置只读扫描脚本（Python 3 标准库零依赖，无任何删除代码）：
   ```bash
   python3 <skill_dir>/scripts/scan_disk.py --format markdown
   ```
   *(Windows 上改用 `python` 或 `py -3`；可用 `--min-file-mb 200` 调整大文件阈值、`--stale-days 30` 调整旧安装包/闲置项目天数。若目标机器无 Python 3，则使用 `references/os-guides.md` 中的只读命令采集同等数据。)*
3. **先看卷用量和分类概览，再追查大项。** 优先查看开发者数据、文稿和可定位的应用支持数据、缓存与日志。macOS 的应用本体和照片图库默认仅查索引总量，系统卷和快照只作概览。用户提供的系统储存截图可补充同一设备的分类数字，注明来源；索引缺失或权限不足时标明覆盖范围。
4. **按缓存地图逐层辨认。** 从大目录向内查到有明确用途和处理后果的子路径；数据库、凭据、个人资料和云端占位项遵守保护规则。混合目录本身只解释占用。未知项给出路径、可测占用和原因，只出现在只读观察中。仅按后缀和时间识别的安装包或磁盘镜像先交用户审查。达到扫描限额的结果标为部分统计。软链或联接指向的目标要另行只读核实归属、占用、保护项并确认范围后才可处理。原生命令的作用范围也必须落在已确认的路径内。地图新增的人工规则也要由 Agent 核对实际路径与保护项后再用于决策。
5. **读数口径。** 各类别是本次访问路径的合计，可能与系统设置不同。卷用量与已扫描文件的差额含系统管理数据、未访问区域及文件系统计量差异。绿灯数字按候选的本机文件占用估算，排除已知共享硬链接，原生清理命令可能只回收其中一部分；黄灯给出待审占用。入废纸篓的大小另记，实际释放量以第四步复测为准。

### Step 2：对照缓存地图，输出三灯决策清单（纯对话）

**三灯是「清理决策清单」，不是全盘点**——操作系统本体、日常在用的普通应用、APFS 快照/WinSxS 等无直接手删决策的项不进红灯，归入「系统及其他」，优化建议放末尾。

按以下 3 级归类并统一编排连续编号（`#1`, `#2`, ...）：

- **🟢 绿灯（安全可清）**：纯缓存、临时文件、已核实可重新取得的过期安装包、已验证可再生的精准子目录（如 `uv`/`pip`/`npm`/`Homebrew`/Xcode `DerivedData`/Chrome 的 `Service Worker/ScriptCache` 和调试配置下的 `Cache/Cache_Data`/飞书 `profile_explorer`/Telegram `postbox/media`）。
- **🟡 黄灯（需人工判断，只允许可逆操作或引导应用内清理）**：
  - 微信/QQ/钉钉/企业微信 → **优先引导走 App 内「设置 → 存储空间」清理**，不手删沙盒数据库。
  - 长期未动项目的 `node_modules`/`target`/`.venv`、下载压缩包、大文件（> 200 MB）、ML 大模型缓存、废纸篓/回收站、B站等离线视频子目录 → 说明内容画像与重建成本，最多建议「移入废纸篓」或「自行打开审查」，**绝不直接 `rm`**。
- **🔴 红灯（不建议手删 / 仅给间接方案）**：疑似卸载残留但未核实、Docker Volumes、旧系统备份（`Windows.old`）、大体积/重复应用本体 → 说明原因，仅提供正规卸载或系统工具命令。

#### 纯对话输出模板（结论先行）

```markdown
## 一句话结论
> 最大占用为 **<最大项与大小>**；预计安全可释放 **🟢 约 X GB**，需人工审查的项目占用 **🟡 约 Y GB**。建议优先清理：**#1、#2、#3**。

## 磁盘现状与 Top 5 占用
- 系统：<OS> | 主盘：已用 A GB / 总计 B GB（可用 C GB，使用率 P%）
- Top 5 大户：1. `<目录>` (X GB) · 2. ...

### 🟢 绿灯：安全可清（删后自动重建，无数据丢失）
| 编号 | 归属应用/工具 | 清理内容与路径 | 占用大小 | 删除后果 / 清理方式 |
| :--- | :--- | :--- | ---: | :--- |
| #1 | ... | `...` | 12.4 GB | `uv cache clean`，下次装包重下 |

### 🟡 黄灯：需你判断（含用户数据或重建成本高）
| 编号 | 归属应用/类型 | 路径 | 占用大小 | 说明 / 建议处置 |
| :--- | :--- | :--- | ---: | :--- |
| #5 | 微信 | `...` | 38.2 GB | 聊天记录与缓存混存，建议在微信「设置→通用→存储空间」内清理 |
| #6 | 大文件 | `...` | 4.6 GB | 确认无用后移入废纸篓（可逆） |

### 🔴 红灯：不建议手删（仅参考）
| 编号 | 项目 | 路径 | 占用大小 | 原因 / 正规处理方式 |
| :--- | :--- | :--- | ---: | :--- |
| #9 | ... | `...` | 15.0 GB | ... |

> **请回复你要清理的编号或等级**（未确认前不会删除任何文件）：
> - 例：`清理全部绿灯` / `清理绿灯和 #6` / `把 #6 移入废纸篓` / `深入查看某个目录`
```

### Step 3：人工确认（硬门控）

停止操作，等待用户明确回复确认范围。绝不擅自扩大清理范围。

### Step 4：安全执行、复测战果与活地图沉淀

仅执行用户明确批准的项目，并严格遵守：

1. **进程检查（先退场再动手）**：若要清理 Chrome/Edge/飞书/Telegram 等缓存，先检查进程是否存在，提醒用户退出或征得同意后优雅关闭再清。
2. **路径与软链安全校验**：
   - 执行前校验路径非空、规范化，绝不允许是 `/`、`$HOME`、磁盘根目录、`.git`/项目源码根目录。
   - **符号链接保护**：若目标本身是符号链接目录（如用户把 `~/.cache` 或 `~/.npm` 软链到外置盘/集中目录），**只清目录内容、保留目录本身**（`clear_contents`），防止软链悬空。
3. **执行优先级**：
   - 绿灯工具缓存 → 优先运行官方原生命令（见 `references/cache-map.md`）；若原生 CLI 缺失或对残缺缓存报错，再针对明确子目录安全清理。
   - 黄灯/用户文件 → 统一走**移入废纸篓/回收站**命令（见 `references/os-guides.md`）。
   - 系统级 `sudo`/管理员命令 → 仅整理成代码块供用户自行复制运行。
4. **战果复测**：
   - 立即复测清理后的磁盘可用空间，输出**「清理前 vs 清理后」真实释放量**、成功/跳过/失败项明细（跳过被占用文件时给出说明，不强杀无关进程）。
   - 按需附 1–2 条该平台的长期优化提示（如 macOS APFS 本地快照、Docker/WSL2 虚拟磁盘压缩、Windows 存储感知）。
5. **活的缓存地图沉淀**：
   - 如果本次新排查出一个原地图里没有的大户，且经验证清理安全有效，**清理结束后顺手询问用户是否将这条路径和避坑规则追加写入 `references/cache-map.md`**，让工具越用越懂这台电脑。
