# OS 数据布局与安全执行参考（macOS / Windows / Linux）

分析扫描结果与执行删除时，按当前系统查阅对应章节。

---

## 1. macOS

### 数据布局与排查要点
- **神秘 UUID Container 追查**：`~/Library/Containers/` 下若出现几十 GB 的 UUID 目录，只读检查其 `Data/Documents/`、`Data/Library/` 里的 bundle id 或 `.plist` 确认归属应用，并留意隐藏目录（如 `.Downloads/`）。
- **大户常见分布**：`~/Library/Caches/*`、`~/Library/Application Support/*`、`~/Library/Developer/Xcode/*`、`~/Library/Group Containers/*`、`~/Downloads`（`.dmg`/`.pkg`）、`~/.Trash`。
- **iOS 备份**：`~/Library/Application Support/MobileSync/Backup` 属于高价值个人数据，归 🔴 仅提示不自动清理。

### 系统级空间（不上红灯，归「系统及其他」）
- **APFS 本地 Time Machine 快照**：只读查看 `tmutil listlocalsnapshots /`。若删除大文件后 `df` 剩余空间未立刻上升，向用户解释 APFS 可清除空间/本地快照机制；如需手动清理，仅提供 `tmutil deletelocalsnapshots <date>` 由用户自定。
- **Docker Desktop (`Docker.raw`)**：删镜像后宿主机空间未立刻回落属正常，提示在 Docker Desktop 中回收空间或等待自动压缩。

### 安全可逆删除（移入废纸篓）
```bash
# 优先用 Finder 入废纸篓（首次会弹自动化授权，点允许）
osascript -e 'tell application "Finder" to delete POSIX file "/absolute/path/to/item"'
# 或已安装 trash CLI 时：
trash "/absolute/path/to/item"
```

---

## 2. Windows

### 数据布局与排查要点
- **多盘符原则**：列出所有盘符水位，但**诊断与自动清理聚焦系统盘 `C:`**（缓存、AppData、Temp 基本都在 `C:`）。其他盘（`D:`、`E:` 等）多为个人资料或游戏，仅作 🟡 展示，不自动建议清理。
- **大户常见分布**：`%LocalAppData%`（`Temp`、浏览器缓存、`pip`/`uv`/着色器缓存）、`%AppData%`（Roaming 应用数据）、`%UserProfile%\Downloads`（`.exe`/`.msi`/`.iso`）、`%UserProfile%\.gradle`/`.m2`/`.cargo`、`C:\$Recycle.Bin`。
- **联接目录（Junction）与项目保护**：清理前检查符号链接/联接（`Get-Item -Force` 查看 `LinkType`），联接不计入实体大小，不跟随删除；`.git` 文件也是 worktree 标识，绝不把活跃项目仅因体积大标为可清理。

### 系统级空间（不上红灯，绝不手删，仅给系统工具命令）
- **`C:\Windows\WinSxS`**：组件存储，**绝对禁止手删**；可建议管理员运行 `DISM /Online /Cleanup-Image /StartComponentCleanup`。
- **`C:\Windows\SoftwareDistribution\Download` / `C:\Windows.old`**：建议走 Windows **设置 → 系统 → 存储 → 存储感知** 或 `cleanmgr`（磁盘清理）安全处理。
- **`hiberfil.sys` / `pagefile.sys`**：系统休眠与虚拟内存，禁止手删。
- **WSL2 / Docker Desktop (`ext4.vhdx`)**：在 WSL2 内删文件后虚拟磁盘不会自动缩容，可提示 `wsl --shutdown` 后通过 `Optimize-VHD` 或 `diskpart compact vdisk` 回收。

### 安全可逆删除（移入回收站，PowerShell）
```powershell
Add-Type -AssemblyName Microsoft.VisualBasic
# 文件：
[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile("C:\absolute\path\to\file", 'OnlyErrorDialogs', 'SendToRecycleBin')
# 目录：
[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory("C:\absolute\path\to\dir", 'OnlyErrorDialogs', 'SendToRecycleBin')
```
*(清空回收站仅在用户明确批准后执行：`Clear-RecycleBin -Confirm:$false`。)*

---

## 3. Linux

### 数据布局与排查要点
- **大户常见分布**：`~/.cache/*`、`~/.npm`、`~/.cargo`、`~/.gradle`、`~/.m2`、`~/go/pkg`、`~/.local/share/Trash`、`~/.local/share/*`、`~/snap/*/current/.cache`、`~/Downloads`（`.deb`/`.rpm`/`.AppImage`/`.iso`）。
- **挂载点校验**：家目录下可能挂载网络盘、移动硬盘或独立 ZFS/btrfs 子卷；判断大目录归属前可用 `findmnt -T <路径>` 核对所属文件系统。
- **符号链接布局（`clear_contents`）**：若 `~/.cache`、`~/.npm`、`~/.cargo` 等本身是指向集中目录的符号链接，清理时**只删其内部内容、保留软链与目录本身**，防止链接悬空。
- **权限受限目录**：普通用户无权读取 `/var/lib/docker`、`/root` 时静默跳过并注明「无权限未计入」，绝不擅自提权。

### 系统级清理命令（需要 `sudo`，只给命令不代跑）
- **包缓存**：
  - Debian / Ubuntu：`sudo apt autoremove && sudo apt clean`
  - Fedora / RHEL：`sudo dnf autoremove && sudo dnf clean all`
  - Arch：`sudo pacman -Sc`（或 `paccache -rk2`）
- **Systemd 日志**：先 `journalctl --disk-usage` 查看，建议 `sudo journalctl --vacuum-size=200M` 或 `--vacuum-time=7d`。
- **Snap 旧禁用版本（Ubuntu 等）**：`snap list --all | awk '/disabled/{print $1, $3}'` 查看后按需 `sudo snap remove <name> --revision=<rev>`。
- **Flatpak 无用运行时**：`flatpak uninstall --unused`。

### 安全可逆删除（移入回收站）
```bash
# GNOME / KDE 通用（优先）
gio trash "/absolute/path/to/item"
# 回退方案（若安装了 trash-cli）
trash-put "/absolute/path/to/item"
```
