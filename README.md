# Petaic MOC-5157（`28e9:5157`）Linux 指纹驱动

面向 Petaic MOC-5157 / GDMicroelectronics Match-on-Chip 指纹传感器的 Linux
libfprint 驱动。项目协议由 AI Agent 结合 **IDA** 对 Windows UMDF 驱动
（`PetaicTouchFP.dll`）的静态分析，以及 **Wireshark** USB 抓包的交叉验证
逆向分析并移植，已在真实硬件上验证。

> **非商业用途声明**
>
> 本项目是一个学习、研究和测试项目，仅用于个人学习、研究、测试和实验等
> 非商业用途。未经版权人书面许可，不得将本项目及其衍生作品用于任何商业
> 用途或生产环境。本项目按 [Petaic Non-Commercial GPL License 1.0](LICENSE)
> 发布（基于 GPL-3.0，附加非商业使用限制），完整条款见 [`LICENSE`](LICENSE)。

- 仓库：<https://github.com/MENGHENx/Petaic-MOC-5157-fingerprint-sensor-28e9-5157-driver-for-Linux>
- 适用设备：USB `28e9:5157`（Petaic MOC-5157）
- 目标 API：libfprint 1.94（在 1.94.100 快照 `0d4cdd5f15760ba2eee89a4d3af7ff0eb1dc8a57` 上验证）

指纹模板始终保存在传感器芯片内，主机不接收或比对模板；驱动只负责采集、匹配、
录入、删除和记录管理。

## 仓库结构

| 路径 | 说明 |
|---|---|
| `build.sh` | 接入驱动、编译并安装 libfprint 与 udev 规则 |
| `petaic-driver/petaic.c` / `petaic.h` | 基于 libusb 的协议核心：初始化、恢复、数据库、录入、验证 |
| `petaic-driver/petaic-fp.c` | libfprint `FpDevice` 驱动：异步 enroll/verify/identify、取消、休眠/唤醒 |
| `petaic-driver/petaic-cli.c` | 独立命令行调试工具：`list` / `verify` / `enroll` / `delete` / `reset` |
| `petaic-driver/70-petaic.rules` | udev `uaccess` 规则，必须早于 `73-seat-late.rules` |
| `commands.csv` | 从 Windows 驱动恢复的 MOC 子命令表及证据地址 |
| `LICENSE` | Petaic Non-Commercial GPL License 1.0 全文 |

## 部署方法

以下步骤在仓库根目录执行。首先克隆仓库：

```bash
git clone https://github.com/MENGHENx/Petaic-MOC-5157-fingerprint-sensor-28e9-5157-driver-for-Linux.git
cd Petaic-MOC-5157-fingerprint-sensor-28e9-5157-driver-for-Linux
```

### 1. 安装构建依赖（Fedora）

```bash
sudo dnf install -y git meson ninja-build gcc gcc-c++ pkgconf-pkg-config python3 \
  glib2-devel libusb1-devel libgusb-devel systemd-devel libgudev-devel \
  fprintd fprintd-pam
```

其他发行版请安装对应的包：`meson`、`ninja`、`gcc`、`pkg-config`、`python3`、
`glib2`/`gio` 开发包、`libusb-1.0` 开发包、`libgusb` 开发包、`systemd`/`libudev`
开发包、`libgudev` 开发包、`fprintd` 及 PAM 集成包。

### 2. 将 libfprint 源码放到仓库根目录

```bash
git clone https://gitlab.freedesktop.org/libfprint/libfprint.git libfprint
git -C libfprint checkout 0d4cdd5f15760ba2eee89a4d3af7ff0eb1dc8a57
```

### 3. 编译并安装

```bash
./build.sh
```

`build.sh` 默认使用仓库根目录下的 `libfprint/`，会自动接入 Petaic 驱动、编译
libfprint、安装库文件和 `70-petaic.rules`，并重启 `fprintd`。也可以指定其他
libfprint 源码路径：

```bash
./build.sh --libfprint /path/to/libfprint
```

安装后可使用 `fprintd-list`、`fprintd-enroll`、`fprintd-verify`：

```bash
fprintd-list "$USER"
fprintd-enroll
fprintd-verify
```

## 注意事项

- **非商业学习/研究/测试项目。** 本项目仅供学习、研究、测试和实验等非商业
  用途；它不是 Petaic / GDMicroelectronics 的官方驱动，也不是生产级方案。
- **实验性驱动，尚未上游化。** 仅在 Petaic MOC-5157（固件 `0x080B0005`）及
  Fedora / Arch 系环境验证；`identify` 缺少独立端到端验收，PAM/GDM 登录未验证，
  不要将其作为唯一登录方式。
- **不要清空芯片数据库。** 数据库可能与 Windows Hello 共用；驱动不提供
  `DB_REMOVE_ALL`，测试时只删除自己录入的指纹。
- **删除会让后续槽位前移。** 芯片数据库删除记录后会压缩槽位，驱动因此保存稳定的
  32 位 `tail` 来标识记录，不依赖易变的 slot。
- **录入需要 12 次被接受的采集。** 被算法拒绝的采集会自动重试，实际按压次数会更多。
- **取消依赖 `CANCEL (0x0C)`。** USB 复位不会清除固件的 capture 状态；如果驱动
  异常退出或进程被杀导致设备卡死，先运行 `CANCEL`，仍无响应则彻底断电后再上电。
- **udev 规则必须是 `70-petaic.rules`。** 安装为 `99-*` 会晚于 systemd 的
  `73-seat-late.rules`，普通用户拿不到 `/dev/bus/usb` 权限；修改后需重新插拔设备
  或重新登录刷新 ACL。
- **仅支持 `28e9:5157`。** 其他 Petaic 型号、IAP/固件升级、USB autosuspend、
  指纹唤醒以及跨睡眠保留 capture 均不支持。
- **安装会替换系统 libfprint。** 升级或回滚时请重新安装发行版 `libfprint` 包并
  重启 `fprintd`；不要在库目录留下同 SONAME 的 `.bak` 备份。
- 本仓库仅包含重新实现的 Linux 驱动、构建脚本、README、命令表和许可证，不包含
  厂商原始 Windows 驱动、IDA 导出或 USB 抓包文件；与本项目无关的厂商资料不在
  本许可证覆盖范围内。

## 许可证

本项目采用 **Petaic Non-Commercial GPL License 1.0**
（SPDX：`LicenseRef-Petaic-NonCommercial-GPL-3.0`）：以 GPL-3.0 为基础并附加
非商业使用限制，仅限个人学习、研究、测试和实验等非商业用途。任何商业用途均需
事先取得版权人书面许可。详见仓库根目录的 [`LICENSE`](LICENSE)。
