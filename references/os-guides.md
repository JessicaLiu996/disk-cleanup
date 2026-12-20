# 各系统的扫描范围和可逆处理

优先运行 `scripts/scan_disk.py`。手工查找时先看卷与文件系统边界，再检查对应目录。所有路径都视作数据，保留原始参数，不把文件名拼进脚本。扫描前后用同一卷和同一工具取值。禁止自动提权、跟随链接、触发云端下载或为了扫描去挂载磁盘。

## macOS

- 从「系统设置 → 通用 → 储存空间」核对分类，记录设备、时间和单位。系统分类会变化，路径分类与苹果索引口径不完全相同。没有读数时不要猜测。`diskutil info -plist /` 与 `diskutil apfs list -plist` 可核对启动容器和各卷，`df -k /` 只作补充。`tmutil listlocalsnapshots /` 只读查看本地快照，不能从条数推断大小。
- 检查 `/Applications`、`~/Applications`、`/System`、`/Library`、`/private`、用户目录及可识别的本地数据卷。不要把 `/System/Volumes/Data` 与根目录下映射到同一数据卷的文件重复相加。云端占位、其他用户、虚拟入口及受保护目录列为未覆盖。附加卷、磁盘镜像和网络盘要核实来源。
- 开发者数据重点检查 `~/Library/Developer`、`/Library/Developer`、项目构建子目录和临时编译目录。对 `CoreSimulator` 先核对设备、运行时与用途，保留 App 数据和照片。用 Xcode 的设备与平台管理界面审查，禁止直接删除模拟器、运行时、dyld 或发布归档目录。
- 文稿检查桌面、下载、文稿、影片和项目文件夹。系统数据区分 `Application Support`、`Containers`、`Group Containers`、`Caches`、`Logs` 和系统管理数据。容器按应用和具体子路径核实，不能删除整个用户配置。照片图库仅汇总，整理原件需通过「照片」。备份走访达设备管理。
- 获批的可逆处理优先使用访达「移到废纸篓」，或在已安装并验证适用于当前卷的情况下用 `trash` 工具传入单个精确绝对路径。不要用永久删除作回退，不自动清空废纸篓。应用本体与扩展优先使用官方卸载方式。

## Windows

- 「设置 → 系统 → 存储」对照类别，`Get-Volume` 检查本地固定卷。所有可读固定盘都纳入默认扫描。文件长度可能不同于 NTFS 的实际分配，尤其是压缩、稀疏和共享文件。不要跟随重解析点、联接、卷挂载点或 OneDrive 占位项。
- 检查 `%LocalAppData%`、`%AppData%`、个人文件夹、项目与其他固定盘。使用 `Get-Item -Force -LiteralPath` 和 `Get-ChildItem -Force -LiteralPath` 逐级查看。聊天记录、用户配置、备份和其他用户数据保留。
- Windows.old、WinSxS、更新、休眠文件、虚拟内存由系统管理。系统清理通过存储感知或磁盘清理界面。WSL 和 Docker 虚拟磁盘只汇总。不要直接处理 `ext4.vhdx`，压缩和删除虚拟磁盘是两种不同操作。
- 获批的个人文件使用资源管理器「删除」并确认能进入回收站。程序化处理可用 Microsoft.VisualBasic.FileIO.FileSystem 的 `DeleteFile` 或 `DeleteDirectory`，明确指定 `SendToRecycleBin`，先确认当前卷可恢复。出现永久删除提示时停止。

## Linux

- 使用 `findmnt --json --list --output TARGET,SOURCE,MAJ:MIN` 和 `df -k` 对照本地卷。避免绑定挂载重复、虚拟目录、远程文件系统和容器镜像内层。必要时用 `du -x -k --max-depth=1 -- /绝对路径` 逐级查明占用，记录权限错误，不把重叠结果相加。
- 检查 `~/.cache`、`~/.local/share`、项目、下载、`/var/cache`、`/var/log`、`/opt` 等。包管理器缓存、系统日志和其他用户目录只提示正规管理方式。日志占用可用 `journalctl --disk-usage` 查看。
- 获批且支持回收站的文件可用 `gio trash -- /绝对路径` 或已安装的 `trash-put`，不支持则跳过。确认工具作用范围和实际结果，不能改为永久删除。

## 复测

同一次操作分别记录候选估算、移入回收站的体积和可用空间净变化。实际净变化等于操作后可用空间减去操作前可用空间。硬链接、文件系统克隆、快照、打开但已删除的文件、后台写入和索引刷新都可能导致三者不同。禁止用预估值替代实测。
