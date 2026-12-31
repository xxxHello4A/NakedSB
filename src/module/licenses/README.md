# NakedSB 第三方许可说明

NakedSB 是独立的个人项目，不属于下列上游项目。NakedSB 自身的模块脚本与 manager 代码按
GPL-3.0（`GPL-3.0.txt`）提供；下列文件为随包/被调用组件的许可原文，逐字保留，未作修改。

| 文件 | 对应组件 | 说明 |
| --- | --- | --- |
| `sing-box.txt` | sing-box（SagerNet） | 用户自行放置的核心 `/data/adb/sing-box/bin/sing-box` 的许可。NakedSB 不再随包分发核心，安装器不下载、不替换该文件；`GPL-3.0.txt` 为其主许可正文。 |
| `MetaCubeXD.txt` | MetaCubeXD（MetaCubeX） | 可选面板 `/data/adb/sing-box/ui/` 的许可。面板由用户自行放置，NakedSB 不再随包分发面板文件。 |
| `Go.txt` | Go 标准库（The Go Authors） | manager 二进制由 Go 构建，包含 Go 标准库代码，按 BSD-3-Clause 分发。 |
| `GPL-3.0.txt` | GNU GPL v3 | NakedSB 自身许可，同时适用于 sing-box 核心。 |
| `LICENSE-phosphor.txt` | Phosphor Icons | WebUI 内联 SVG 图标（`src/module/webroot/index.html` 的 sprite，46 个 fill 图标）的许可，MIT。 |

## 分发边界

- 本模块安装包只包含模块脚本、manager 二进制、WebUI 骨架与许可文本，不含 sing-box 核心与面板静态资源。
- 核心与面板由用户自行放置到 `/data/adb/sing-box/bin/`、`/data/adb/sing-box/ui/`，归各自的许可约束。
- 卸载默认保留上述用户文件（见 `uninstall.sh`），只有显式 `--purge-data` 才删除数据目录。

## 变更

- 若将来随包分发任何第三方二进制或静态资源，必须同时把对应许可原文与版本说明加入本目录。
