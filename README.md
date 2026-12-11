# disk-cleanup

跨平台（**macOS / Windows / Linux**）安全磁盘诊断与空间清理 Agent Skill。

核心理念：**绝不误删重要数据，同时精准清掉真正占空间的无用大头。**

---

## 核心特性

1. **严格 4 步闭环，未经确认绝不删一个字节**
   - **Step 1 只读体检**：按平台读取卷用量，汇总重点目录与家目录 Top 5，标明未知和未覆盖部分；遇到地图未收录的神秘大目录（如 macOS UUID Container），只读下钻查清归属，查不清标「未知，不动」。
   - **Step 2 活的缓存地图 + 三灯决策表**：纯对话输出「一句话结论 + 🟢🟡🔴 编号表」，标清占用大小、归属应用与删除后果。
   - **Step 3 人工确认硬门控**：直接回复编号（如 `清理全部绿灯` 或 `清理绿灯和 #6`）才会执行。
   - **Step 4 安全执行与战果复测**：先退运行中进程再清、优先原生 CLI、用户文件一律先移废纸篓/回收站（可逆）、软链目录只清内容保留目录、绝不代跑 `sudo`、清理完复测前后真实释放量。
2. **精准「活的缓存地图」（[`references/cache-map.md`](references/cache-map.md)）**
   - **开发工具链**：`uv` / `pip` / `npm` / `pnpm` / `yarn` / `Homebrew` / `Xcode DerivedData` / `Docker`（保护 Volumes） / `Cargo` / `Gradle` / `Maven` / `Go` / `Playwright` / 闲置项目 `node_modules` / ML 本地大模型。
   - **浏览器隐藏大户**：定位已识别的浏览器缓存子路径（如 `Service Worker/ScriptCache` 和 ChromeDebug 配置下的磁盘缓存），严禁碰同级 `IndexedDB` / 书签 / 密码 / 登录态。
   - **高频中文/办公应用**：飞书仅清 `profile_explorer`（保登录态与消息库）、Telegram 仅清 `postbox/media`（保 `postbox/db`）、微信/QQ/钉钉/企业微信引导走 App 内存储管理、B站等离线缓存容器辨认。
   - **可持续进化**：每次新摸清安全大户后可追加沉淀进 `cache-map.md`，越用越懂你的电脑。

---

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

## 使用方式

安装完成后，直接在对话中说：
- 「帮我扫描清理一下电脑空间」
- 「看看我电脑哪些缓存和大文件占空间」

Agent 会先做只读扫描并给出 🟢🟡🔴 三灯编号清单，你确认编号后再执行清理。

也可单独运行只读扫描脚本体验体检输出（零修改、零第三方依赖）：
```bash
python3 scripts/scan_disk.py --format markdown
```

---

## 目录结构

```text
disk-cleanup/
├── SKILL.md                  # Agent 入口手册（6 条防误删铁律 + 4 步工作流）
├── references/
│   ├── cache-map.md          # 活的跨平台缓存排雷地图
│   └── os-guides.md          # macOS / Windows / Linux 布局与可逆删除参考
└── scripts/
    ├── scan_disk.py          # 只读扫描、缓存子路径判断与报告
    └── storage_overview.py   # 平台卷统计与默认扫描范围
```

---

## License

MIT
