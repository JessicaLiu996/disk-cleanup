# 活的缓存地图（Cache Map）

跨平台（macOS / Windows / Linux）排雷手册。每条记录明确写清：**是什么、精准可清子路径、同级绝不能碰的路径、删除前提与推荐命令**。

> **地图原则**：地图上没有的路径，查清归属和用途前一律标「未知，不动」。每次实测发现新的安全大户，经用户确认后可按末尾模板追加到本文件。

---

## 1. 开发工具链

### 🟢 uv（Python 包缓存）— 常见几十 GB 大户
- **路径**：macOS `~/Library/Caches/uv` · Linux `~/.cache/uv` · Windows `%LocalAppData%\uv\cache`
- **推荐命令**：`uv cache prune`（仅清未用）或 `uv cache clean`（全清）
- **踩坑提示**：`uv cache clean` 遇到残缺缓存可能报 `No such file or directory`，报错不代表没清掉，清完复测目录体积即可。
- **后果**：下次装包重新下载，无项目状态丢失。

### 🟢 npm / pnpm / yarn / pip / conda
| 工具 | 常见路径（macOS / Linux / Windows） | 推荐原生命令 | 说明 |
| :--- | :--- | :--- | :--- |
| **npm** | `~/.npm/_cacache` / `%LocalAppData%\npm-cache` | `npm cache clean --force` | 仅清 tarball 缓存，不动项目 `node_modules` |
| **pnpm** | `~/Library/pnpm/store` · `~/.local/share/pnpm/store` · `%LocalAppData%\pnpm\store` | `pnpm store prune` | 仅移除未被引用的包 |
| **yarn** | `~/Library/Caches/Yarn` · `~/.cache/yarn` · `%LocalAppData%\Yarn\Cache` | `yarn cache clean` | 自动重建 |
| **pip** | `~/Library/Caches/pip` · `~/.cache/pip` · `%LocalAppData%\pip\Cache` | `pip cache purge` | 仅清 wheel/HTTP 缓存 |
| **conda** | `~/miniconda3/pkgs`、`~/anaconda3/pkgs` | 先 `conda clean --all --dry-run` 再 `conda clean --all -y` | 保留已有虚拟环境 |

### 🟢 Homebrew / CocoaPods / Go
- **Homebrew**（macOS/Linux）：先 `brew cleanup -n` 预览，确认后 `brew cleanup --prune=all`（路径 `~/Library/Caches/Homebrew`）。
- **CocoaPods**（macOS）：`pod cache clean --all`（路径 `~/Library/Caches/CocoaPods`）。
- **Go**：`go clean -cache`（🟢 构建缓存）；`go clean -modcache`（🟡 模块缓存，删后下次编译重拉）。

### 🟢 / 🟡 Xcode & 移动端构建（macOS）
- **🟢 `~/Library/Developer/Xcode/DerivedData`**：编译产物与索引，动辄 10–40 GB，删后下次打开项目重编。
- **🟢 `~/Library/Developer/CoreSimulator/Caches`** & 失效模拟器：`xcrun simctl list devices unavailable` 查看，`xcrun simctl delete unavailable` 清理。
- **🟡 `~/Library/Developer/Xcode/iOS DeviceSupport`**：旧版真机调试符号，可删不再连接的旧 iOS 版本。
- **🔴 `~/Library/Developer/Xcode/Archives`**：历史打包归档（含 dSYM），需确认无发版追溯需求再动。

### 🟡 Cargo / Gradle / Maven / Playwright
- **Cargo（Rust）**：可清 `~/.cargo/registry/cache` 与 `~/.cargo/git/checkouts`；**🚫 绝不碰 `~/.cargo/bin` 和 `~/.cargo/credentials.toml`**。
- **Gradle / Maven**：`~/.gradle/caches`、`~/.m2/repository`（重下依赖，较耗时）。
- **Playwright / Puppeteer**：`~/Library/Caches/ms-playwright` / `~/.cache/ms-playwright` / `%LocalAppData%\ms-playwright`（每个浏览器内核 500 MB – 2 GB）。

### 🟡 Docker
- **只读体检**：`docker system df`
- **安全清理**：`docker builder prune -f`（构建缓存）、`docker image prune -f`（悬空镜像）；确认无用旧镜像后再考虑 `docker image prune -a`。
- **🚫 绝对红线**：**绝不默认执行 `docker system prune --volumes`**（Volumes 可能存放本地数据库数据），且**绝不直接手删 `Docker.raw` / `ext4.vhdx`**。

### 🟡 闲置项目构建目录
- `node_modules`、`target`、`.venv`、`venv`、`.next`、`build`、`dist`：必须满足**父目录存在依赖清单**（`package.json`、`Cargo.toml`、`pyproject.toml` 等）且长期未修改（默认 > 30 天），归 🟡 经确认再删。

### 🟡 ML / LLM 本地模型缓存
- `~/.cache/huggingface`、`~/.cache/torch`、`~/.ollama/models`、`~/.lmstudio/models`：单模型动辄 5–50 GB、重下极耗时，**必须列出子目录/模型名由用户逐项选择**（Ollama 优先用 `ollama rm <model>`）。

---

## 2. 浏览器（极易藏 20–30 GB 隐藏大户）

> **通用前提**：清理浏览器缓存前**必须先退出对应浏览器进程**，否则边删边重建或锁文件报错。
> **通用红线（🚫 绝不能碰）**：`Bookmarks`、`Login Data`、`Cookies`、`History`、`Preferences`、`IndexedDB`（网页应用本地数据库/草稿/登录态）、`Local Storage`。

### 🟢 Chrome / Chromium 系 `Service Worker`（隐藏大户，实战可达 20–30 GB）
- **是什么**：在线文档站（飞书文档/Notion/Figma 等）与 Web 应用堆积的离线缓存。
- **可清子路径**：
  - macOS：`~/Library/Application Support/Google/Chrome/*/Service Worker`
  - Windows：`%LocalAppData%\Google\Chrome\User Data\*\Service Worker`
  - Linux：`~/.config/google-chrome/*/Service Worker`
  - Edge / Brave / Arc 同构路径下的 `Service Worker`
- **后果**：网页下次访问自动重建，不丢书签、密码和登录态。

### 🟢 ChromeDebug（自动化调试遗留，实战可达 20 GB）
- **路径**：macOS `~/Library/Application Support/Google/ChromeDebug`（或自定义 CDP 调试 user-data-dir）
- **前提**：确认当前无调试浏览器进程运行；整个目录可清，下次调试自动重建。

### 🟢 浏览器常规 Cache（纯缓存目录）
- **macOS**：`~/Library/Caches/Google/Chrome/*/Cache`、`Code Cache`；Edge / Arc / Firefox (`cache2`) 同理；Safari 缓存若报 Full Disk Access 权限不足则跳过。
- **Windows**：`%LocalAppData%\Google\Chrome\User Data\*\Cache\Cache_Data`、`Code Cache`；Edge / Firefox (`cache2`) 同理。
- **Linux**：`~/.cache/google-chrome/*/Cache`、`~/.cache/chromium/*/Cache`、`~/.cache/mozilla/firefox/*/cache2`。

---

## 3. 高频中文 / 办公 / 国民应用

### 🟢 飞书 / Lark（实战可从 48 GB 压到 9.5 GB）
- **路径**：macOS `~/Library/Application Support/LarkShell` · Windows `%AppData%\LarkShell` / `%LocalAppData%\LarkShell`
- **🟢 仅可清子路径**：`aha/users/<user-id>/profile_explorer`（纯文档预览缓存；多账号用户每个 `<user-id>` 都需查看）。
- **🚫 同级绝不能碰**：`profile_main`（登录态，删了需重扫码）、`sdk_storage`、`database`（本地消息库）。
- **前提**：必须先彻底退出飞书及全部 `Lark Helper` 进程再清理。

### 🟢 Telegram Desktop（媒体缓存永不自动清理，可达几十 GB）
- **路径**：macOS `~/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/account-*/postbox/media`（Windows/Linux 位于 `tdata/user_data` 媒体缓存目录）
- **🟢 可清**：仅清理 `postbox/media` 下的缓存内容，查看时自动重新下载。
- **🚫 同级绝不能碰**：`postbox/db`（本地消息数据库与索引）、`tdata` 账号认证文件。
- **前提**：先退出 Telegram。

### 🟡 微信（WeChat）— 绝不盲删沙盒
- **路径**：macOS `~/Library/Containers/com.tencent.xinWeChat` · Windows `Documents\WeChat Files`
- **安全处置**：聊天记录、图片视频缓存、接收文件混在哈希目录内，手动删极易损坏消息库。**始终优先引导走微信客户端内：设置 → 通用 → 存储空间 → 管理**，由微信自行清理缓存。
- **🚫 绝对红线**：禁止碰任何哈希命名的消息数据库目录。

### 🟡 QQ / 钉钉 / 企业微信
- **同微信原则**：优先引导走各自 App 内的「设置 → 存储空间」清理；仅在用户明确要求时清理确认无误的 `Caches` 子目录，绝不碰消息库与接收文件目录。

### 🟡 B站客户端 / 视频类离线缓存容器
- **辨认方式**：macOS 常藏在 `~/Library/Containers/<UUID>/Data/Documents/` 或 `Data/Library/` 下带 `com.bilibili.*` 标识的目录，大头在隐藏目录（如 `.Downloads/*.bilitask`）。
- **处置**：归 🟡（用户可能还要看离线视频），确认不再观看后**移入废纸篓**或在客户端内删除。

---

## 4. 绝对禁止清单（任何情况下都不动）

- 密钥与凭据：`~/Library/Keychains`、`~/.ssh`、`~/.gnupg`、`~/.aws`、`~/.kube`、`.env*`
- 个人数据根目录：`Documents`、`Desktop`、`Pictures`/`Photos`、`Music`、`Movies`、iCloud/OneDrive/Dropbox 云盘同步目录（仅在发现超大单个文件时作为 🟡 提醒用户自行判断，绝不批量清理）
- 应用状态与消息库：浏览器 `Bookmarks`/`Login Data`/`Cookies`/`IndexedDB`/`Local Storage`、微信哈希库、飞书 `sdk_storage`/`database`、Telegram `postbox/db`
- 源码与系统核心：`.git` 目录、本地数据库（`.sqlite`/`.db`）、Docker Volumes、`/System`、`/usr`、`/bin`、`/etc`、`C:\Windows\System32`、`C:\Windows\WinSxS`、`C:\Program Files`

---

## 5. 活地图沉淀模板（发现新大户经验证安全后追加）

```markdown
### 🟢 / 🟡 <应用名> — <完整路径>
- **是什么**：<用途说明>
- **可清子路径**：`<精确子路径>`
- **🚫 同级禁碰**：`<绝不能删的同级目录/文件>`
- **清理前提与命令**：<是否需先退进程 / 原生命令>
- **实战备注**：<实测释放量与重建成本>
```
