<div align="center">

<img src="docs/assets/banner.png" alt="NakedSB" width="560">

# NakedSB

**稳定、克制、可回滚的 sing-box 透明代理管理模块**

官方 sing-box 原版核心 · 事务式网络接管 · 不占用 VpnService · 离线 WebUI

[![Build](https://img.shields.io/github/actions/workflow/status/xxxHello4A/NakedSB/build.yml?branch=main&style=flat-square&label=build)](https://github.com/xxxHello4A/NakedSB/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/xxxHello4A/NakedSB?style=flat-square)](https://github.com/xxxHello4A/NakedSB/releases)
[![sing-box](https://img.shields.io/badge/sing--box-1.14.x-blue?style=flat-square)](https://github.com/SagerNet/sing-box)
[![Root](https://img.shields.io/badge/KernelSU%20%7C%20APatch%20%7C%20Magisk-supported-green?style=flat-square)](#-环境要求)
[![License](https://img.shields.io/badge/license-GPL--3.0-orange?style=flat-square)](LICENSE)

[下载最新版](https://github.com/xxxHello4A/NakedSB/releases/latest) · [快速上手](#-快速上手) · [工作原理](#-工作原理) · [常见问题](#-常见问题)

</div>

---

## 为什么是 NakedSB

在 Android 上做系统级透明代理，最怕的往往不是「功能不够」，而是「出了问题收不了场」：

- 核心意外退出，**整机网络中断**，只能重启；
- 卸载模块后 **iptables 规则残留**，部分应用一直连不上；
- 两个网络类模块**争用同一个 fwmark / 路由表**，结果互相干扰；
- 切换 Wi-Fi 或移动数据后**接管悄悄失效**，界面却仍显示「运行中」。

NakedSB 只专注一件事：**把你自己的 sing-box 配置，安全、可预期地运行成系统级透明代理。** 所有改动网络的操作都按事务处理：

> **只读预检 → 写前租约 → 逐项创建 → 读回校验 → 失败回滚 → 精确撤销**
>
> 只要有一项系统状态无法确认，就一条规则都不写；撤销时只删除能证明属于自己的对象，从不执行全局 flush。

## 适合谁

| ✅ 推荐使用 | ⚠️ 可能需要其他方案 |
|---|---|
| 已有一份**完整的 sing-box JSON 配置**（自己编写，或用 Sub-Store 等工具生成） | 希望在手机上图形化导入、编辑和管理出站服务器 |
| 希望使用 **SagerNet 官方原版** sing-box，配置原样运行、不被改写 | 需要 Clash / Mihomo / Xray 等其他核心 |
| 需要同时使用企业 VPN、WireGuard 等占用 VpnService 的应用 | 设备内核不支持 `TPROXY` |
| 看重**稳定与可恢复性**，不希望网络被模块「弄坏」 | 设备不是 arm64 架构 |

## ✨ 功能

### 透明代理
- IPv4 / IPv6 双栈，TCP / UDP / DNS 全接管，基于 `iptables-legacy`
- 两种接管模式：
  - **hybrid**（新安装默认）：IPv4 TCP 走 `REDIRECT`，IPv4 UDP 和 IPv6 走 `TPROXY`，兼容性更好
  - **tproxy**：全部走 `TPROXY`
- 四种接管范围：**全部应用 / 指定应用 / 排除指定应用 / 仅核心运行**，按 UID 区分，支持多用户与应用分身
- 可选把 **热点 / USB 共享** 的下游设备也纳入接管
- 不改动 netd 与厂商路由标记，不全局 flush，不修改全局 IPv6 开关，**SELinux 保持 Enforcing**

### 管理与可靠性
- 单个 Go 原生管理器（纯标准库、零第三方依赖），命令行和守护进程共用同一个二进制
- **事件驱动**：通过 netlink 感知网络变化，通过 inotify 感知模块启用/禁用；空闲时不轮询、不扫描 PID
- 核心异常退出时**先撤销接管、再处理**，网络不会被卡死；内置带退避的自动重启
- 远程配置流程：下载 → 结构校验 → 原子切换 → 运行验证，**失败自动回滚**到上一份可用配置
- 可选的定时配置更新，间隔 15 分钟到 30 天
- **本地核心安装**：自动识别下载目录中的 sing-box Android arm64 压缩包或可执行文件，校验架构、版本和可选的 SHA-256 后原子替换，失败自动恢复旧核心；不匹配的文件会注明跳过原因

### 界面
- 离线 Miuix 风格 WebUI（首页 / 配置 / 日志 / 设置），深浅色自适应，界面缩放 80–120%
- 管理器「操作」按钮一键启停
- 手动触发的连通诊断（本地入口 / DNS / 直连 / 经代理）与只读 `doctor` 自检
- 可选外部面板（MetaCubeXD、zashboard 等，自行放置），随机密钥，仅监听本机回环地址

<p align="center">
  <img src="docs/assets/home.jpeg" alt="NakedSB 首页" width="23%">
  <img src="docs/assets/config.jpeg" alt="NakedSB 配置" width="23%">
  <img src="docs/assets/logs.jpeg" alt="NakedSB 日志" width="23%">
  <img src="docs/assets/settings.jpeg" alt="NakedSB 设置" width="23%">
</p>

## 🛡️ 设计承诺

| 承诺 | 实现方式 |
|---|---|
| 状态不明时不动网络 | mark / table / pref 三态预检（可用 / 占用 / 未知），**任一未知就在第一条写命令前中止** |
| 不误删其他模块的规则 | 写前租约 + sha256 记录自有对象，撤销时只删自己的；运行中持续检测资源冲突 |
| 卸载后不留残留 | 卸载时先停服、撤销接管；租约没撤干净就**拒绝清理状态**，保留现场便于恢复 |
| 不改写你的配置 | 原始配置原样保存，只派生运行时副本 `run/effective.json` |
| 不泄露敏感信息 | 配置链接与面板密钥在日志、状态和界面中全程脱敏；下载仅限 HTTPS、TLS 1.2+、8 MiB 上限，每一跳重定向都校验目标为公网地址 |
| 不执行拼接命令 | 外部命令以固定绝对路径加参数数组调用；WebUI 端使用命令白名单并逐个校验参数 |
| 不删除你的数据 | 卸载默认保留 `/data/adb/sing-box`，只有显式 `--purge-data` 才会清空 |

## 📋 环境要求

| 项目 | 要求 |
|---|---|
| 架构 | Android **arm64-v8a** |
| Root 方案 | **KernelSU**（含 SukiSU、KernelSU Next）、**APatch**、**Magisk**（v20.4+，含 Delta / Kitsune） |
| 内核 | 支持 `TPROXY`（主流 GKI 内核通常已支持） |
| 核心 | SagerNet 官方 [sing-box](https://github.com/SagerNet/sing-box/releases) Android arm64 版本，1.14.x |
| 配置 | 一个可通过 HTTPS 获取的**完整 sing-box JSON 配置**地址 |

**WebUI 打开方式**

| Root 方案 | 方式 |
|---|---|
| KernelSU / SukiSU / KernelSU Next / APatch | 管理器内置 WebUI，直接打开 |
| Magisk | 官方管理器没有内置 WebUI，可使用 [KsuWebUIStandalone](https://github.com/5ec1cff/KsuWebUIStandalone)、WebUI X 或 [MMRL](https://github.com/MMRLApp/MMRL) 打开；也可以通过「操作」按钮或命令行控制 |

## 📦 快速上手

1. **安装模块**：从 [最新发行版](https://github.com/xxxHello4A/NakedSB/releases/latest) 的 Assets 下载模块安装包（例如 [NakedSB-v0.3.11.zip](https://github.com/xxxHello4A/NakedSB/releases/download/v0.3.11/NakedSB-v0.3.11.zip)），在 Root 管理器中刷入并重启。请勿刷入 GitHub 自动生成的 Source code 压缩包。
2. **放入核心**（二选一）：
   - 把 sing-box 可执行文件放到 `/data/adb/sing-box/bin/sing-box`；
   - 或把下载好的官方压缩包放进 `/sdcard/Download`，在 WebUI 的「设置 → 核心管理」中一键安装。
3. **配置并启动**：打开 WebUI →「配置」页填入配置地址 → 保存 → 下载并应用 → 回到首页点击「启动服务」。

> [!NOTE]
> 新安装时，开机自启、透明接管、自动更新、外部面板**全部默认关闭**。建议先确认服务运行正常，再按需逐项开启。

> [!IMPORTANT]
> 如果开启了 Android 的「私人 DNS」，DNS 请求不会经过 sing-box，建议关闭。

## 🔧 工作原理

```mermaid
flowchart LR
  subgraph MOD["NakedSB 模块"]
    UI["WebUI / 操作按钮 / sb 命令"] -->|"sb verb"| CLI["manager 客户端"]
    CLI -->|"Unix socket + SO_PEERCRED"| D["manager 守护进程<br/>单一事件循环"]
  end
  D -->|"exec + Wait"| Core["sing-box 官方核心"]
  D -->|"预检 / 租约 / 读回 / 撤销"| NF["iptables-legacy<br/>ip rule / route"]
  NL["netlink 网络事件"] --> D
  IN["inotify 模块事件"] --> D
  Apps["应用流量"] --> NF --> Core
```

- **一个进程，一条写入路径**：所有状态变更都经过同一个事件循环，不会出现多个脚本同时改规则的竞态。
- **期望与实际分离**：`state.json` 分别记录「你希望的状态」和「系统实际的状态」，健康状态为 `ok / core_only / degraded / unknown / stopped` 之一。界面只展示核验过的结果，不会显示虚假的「运行中」。
- **防回环**：核心进程以 uid 0 + 专属主 gid 17999 联合排除；DNS 规则优先于局域网例外；FakeIP 网段 `198.19.0.0/16` 不会被误排除。
- **开机自启**：KernelSU / APatch 使用 `boot-completed.sh`，Magisk 使用 `service.sh`（等待系统启动完成后再拉起）。是否真正启动由管理器根据已保存的状态判断。

默认端口：Mixed `7890`、TPROXY `7893`、hybrid REDIRECT `7892`、外部面板 `127.0.0.1:9090`。

## ⌨️ 命令行（可选）

```sh
su
alias sb='sh /data/adb/modules/NakedSB/sb'

sb status --json          # 运行状态（期望 / 实际分离）
sb start | stop | restart
sb doctor --json          # 只读自检：核心、配置、规则预检、进程归属、监听
sb probe                  # 连通诊断（手动触发，不定时运行）
sb recover                # 恢复系统网络
sb mode hybrid|tproxy     # 停服后切换接管模式
sb scope off|all|uid-list|exclude
sb tether on|off
sb update | rollback config
sb core-list              # 列出可安装的本地核心
sb logs --category net --tail 200
```

安装本地核心时，先运行 `sb core-list`，再运行 `sb core-install` 并在命令后加上列表中的实际文件名。完整用法见 `sb --help`。

## 📁 目录结构

```text
/data/adb/modules/NakedSB/      模块本体（升级时替换）
  bin/manager  sb  action.sh  service.sh  boot-completed.sh  webroot/

/data/adb/sing-box/             用户数据（卸载默认保留）
  bin/sing-box                  核心（自行放置；安装器从不下载或覆盖）
  config/                       配置、配置地址、面板密钥、备份
  cache/  logs/  run/           缓存、日志、运行状态与租约
  ui/                           可选：外部面板静态文件
```

## ❓ 常见问题

<details>
<summary><b>网络异常时怎么快速恢复？</b></summary>

在 WebUI「设置 → 恢复系统网络」，或执行 `sb recover`。如果仍无法恢复，在 Root 管理器中禁用模块：NakedSB 会通过 inotify 感知，然后撤销接管并停止核心。
</details>

<details>
<summary><b>为什么不用 TUN？</b></summary>

TUN 需要占用 Android 的 VpnService，状态栏会出现钥匙图标，也无法与其他占用 VpnService 的应用同时开启。NakedSB 直接基于内核 netfilter 工作，不创建虚拟网卡；代价是需要内核支持 TPROXY。
</details>

<details>
<summary><b>hybrid 和 tproxy 怎么选？</b></summary>

优先使用默认的 hybrid，它对各类内核的兼容性更好。如果 `sb doctor` 显示 TPROXY 路径一切正常，也可以停服后切换到 tproxy。从旧版本升级的用户会沿用原有模式，不会被自动切换。
</details>

<details>
<summary><b>可以和其他代理类模块共存吗？</b></summary>

可以同时安装，但不建议同时**运行**。NakedSB 启动前会预检 fwmark、路由表和规则优先级，发现被占用就拒绝接管；运行中如果检测到资源被其他模块占用，会报告 `conflict` 并列出冲突对象，不会悄悄覆盖。
</details>

<details>
<summary><b>一定要用 Sub-Store 吗？</b></summary>

不需要。任何能通过 HTTPS 返回**完整 sing-box JSON** 的地址都可以，例如自建的静态文件服务或私有代码托管。需要注意的是，非 sing-box 格式（如 Base64 列表、Clash YAML）不能直接使用。
</details>

<details>
<summary><b>「核心管理」里为什么看不到我下载的文件？</b></summary>

列表只显示 sing-box 的 Android arm64 压缩包或 arm64 可执行文件。其他平台、其他架构、客户端 APK 或损坏的压缩包会被过滤，并在下方注明跳过原因。
</details>

<details>
<summary><b>反馈问题时需要附带什么？</b></summary>

请附上 `sb doctor --json` 与 `sb status --json` 的输出（已自动脱敏），以及机型、Android 版本、内核版本、Root 方案及版本。
</details>

## 🗑️ 卸载

直接在 Root 管理器中卸载即可。模块会先停止服务、撤销接管，并**默认保留** `/data/adb/sing-box`。如需连同数据一起删除，请在卸载前执行：

```sh
sh /data/adb/modules/NakedSB/uninstall.sh --purge-data
```

## 🧪 质量保障

- **持续集成**：每次提交都由 GitHub Actions 执行 `gofmt` / `go vet` / Go 单元与集成测试（近 400 个测试函数）、WebUI 行为测试、安装与卸载探针、管理器 CLI 契约测试、sing-box 配置字段同步检查，并构建 arm64 安装包、生成 `SHA256SUMS.txt`。
- **配置兼容**：sing-box 1.14.10 的路由 / DNS 条件字段表固定在测试中，核心升级时漏改会直接导致测试失败。
### 真机运行记录

| 模块版本 | Root 方案 | sing-box 核心 | 接管模式 | 接管范围 | 验证结果 |
|---|---|---|---|---|---|
| v0.3.11 | KernelSU | 1.14.12 | hybrid（混合模式） | 全部应用 | [首页](docs/assets/home.jpeg)显示运行正常、已核验接管，[配置页](docs/assets/config.jpeg)显示配置已应用 |

欢迎通过 [GitHub Issues](https://github.com/xxxHello4A/NakedSB/issues/new) 补充兼容性记录。请注明机型、Android 版本、内核版本、Root 方案及版本、模块与核心版本、接管模式和实际运行结果。提交前请隐去订阅链接和密钥。

## 🛠️ 从源码构建

```sh
# 构建 manager（Android arm64）
cd src/manager
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags='-s -w' -o ../assets/manager .
cd ../..

# 测试
(cd src/manager && go test ./...)
node src/tests/webroot_test.js src/module/webroot .
NAKEDSB_ROOT="$PWD" python3 src/tests/installer_probe.py

# 打包
python3 src/package.py --install-only --out dist
```

需要 Go 1.23+、Node.js 22、Python 3.12。

## 🙏 致谢

- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)：核心
- [KernelSU](https://kernelsu.org)、[APatch](https://github.com/bmax121/APatch)、[Magisk](https://github.com/topjohnwu/Magisk)：模块框架
- [CHIZI-0618/box4magisk](https://github.com/CHIZI-0618/box4magisk)、[ipv6disabler](https://github.com/CHIZI-0618/ipv6disabler)：设计参考
- [Phosphor Icons](https://phosphoricons.com)（MIT）、Miuix 设计语言

## 📄 许可

NakedSB 以 [GPL-3.0](LICENSE) 发布。sing-box 核心与外部面板不随包分发，各自遵循其原始许可；第三方许可详见 [src/module/licenses/](src/module/licenses/README.md)。

> [!CAUTION]
> 本项目仅供网络技术学习与研究使用，请在遵守当地法律法规的前提下使用。修改系统网络存在一定风险，因配置不当或设备兼容性问题造成的任何损失，作者不承担责任。
