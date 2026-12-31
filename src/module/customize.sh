#!/system/bin/sh
# NakedSB - 模块安装脚本（KernelSU / SukiSU / APatch / Magisk）
#
# KernelSU 会把模块解压到 $MODPATH 后 source 本文件，因此这里不 exit，只用 abort 终止。
#
# 职责（全部幂等，可重复执行）：
#   - 校验模块自身文件摘要
#   - 只创建 /data/adb/sing-box 及其子目录 bin config cache logs run ui，写入 .nakedsb-owner
#   - 不下载核心、不覆盖用户核心/配置/面板、不递归修改用户文件权限
#   - 已存在的非本项目数据目录一律中止安装并保持原样（旧目录标识不做迁移）

# Root 管理框架：KernelSU（含 SukiSU / KernelSU Next）、APatch、Magisk（含 Delta / Kitsune）。
# 判定顺序固定，仅用于安装后提示；后续使用的命令入口与数据目录对所有框架一致。
_NSB_ROOT=''
if [ -n "${KSU:-}" ]; then
	_NSB_ROOT=kernelsu
elif [ -n "${APATCH:-}" ]; then
	_NSB_ROOT=apatch
elif [ -n "${MAGISK_VER_CODE:-}" ] || [ -n "${MAGISK_VER:-}" ]; then
	_NSB_ROOT=magisk
else
	abort '仅支持 KernelSU / SukiSU / APatch / Magisk 环境安装'
fi
[ "$(getprop ro.product.cpu.abi)" = arm64-v8a ] || abort '需要 Android ARM64 (arm64-v8a)'

D=/data/adb/sing-box
OWNER=.nakedsb-owner
MBIN="$MODPATH/bin/manager"
umask 077

# 版本号只从 module.prop 读取，避免脚本里再出现硬编码版本；读不到时只显示模块名
_NSB_VERSION=''
if [ -r "$MODPATH/module.prop" ]; then
	while IFS='=' read -r _k _v; do
		[ "$_k" = version ] || continue
		[ -n "$_v" ] || continue
		_NSB_VERSION=$_v
		break
	done < "$MODPATH/module.prop"
fi
if [ -n "$_NSB_VERSION" ]; then
	ui_print "- NakedSB $_NSB_VERSION"
else
	ui_print '- NakedSB'
fi

if [ -s "$MODPATH/manifest.sha256" ]; then
	(cd "$MODPATH" && sha256sum -c manifest.sha256 >/dev/null 2>&1) || abort '模块文件摘要不匹配，安装已中止'
	ui_print '- 模块文件摘要校验通过'
fi

[ ! -L "$D" ] || abort "拒绝使用符号链接数据目录：$D"

if [ -e "$D" ]; then
	[ -d "$D" ] || abort "$D 不是目录，未做任何改动，请先手动处理"
	if [ "$(cat "$D/$OWNER" 2>/dev/null)" != NakedSB ]; then
		abort "$D 已存在但不是 NakedSB 数据目录，未做任何改动；请手工备份/迁移后再安装"
	fi
	# 六个子目录都必须真实存在；run 也在其中，符号链接一律拒绝
	for sub in bin config cache logs run ui; do
		[ ! -L "$D/$sub" ] || abort "$D/$sub 不能是符号链接，未做任何改动"
	done
	# 网络接管仍在生效时不要更换模块文件：交还给用户先停止服务
	# manager 的租约文件为 netrules-lease.json；同时兼容历史 *.lease 命名。
	_lease_found=0
	for l in "$D"/run/*.lease "$D"/run/netrules-lease.json; do
		[ -e "$l" ] || continue
		[ ! -s "$l" ] || _lease_found=1
	done
	[ "$_lease_found" -eq 0 ] || abort '检测到未撤销的网络接管租约，请先执行 sb stop 后重试'
	ui_print '- 沿用既有 NakedSB 数据目录，保留用户核心、配置、远程链接与面板'
else
	mkdir -m 700 "$D" || abort "无法创建 $D"
	printf '%s\n' NakedSB > "$D/$OWNER" || abort "无法写入 $D/$OWNER"
	ui_print "- 已创建数据目录 $D"
fi

for sub in bin config cache logs run ui; do
	[ ! -L "$D/$sub" ] || abort "$D/$sub 不能是符号链接，未做任何改动"
	mkdir -p "$D/$sub" || abort "无法创建 $D/$sub"
done

# 只设置这些目录自身与标识文件的权限；目录内已有文件（用户核心、配置、面板）保持原样
set_perm "$D" 0 0 0700 u:object_r:adb_data_file:s0
set_perm "$D/$OWNER" 0 0 0600 u:object_r:adb_data_file:s0
for sub in bin config cache logs run ui; do
	set_perm "$D/$sub" 0 0 0700 u:object_r:adb_data_file:s0
done

# 模块自带的可执行文件
for f in "$MODPATH/sb" "$MODPATH"/*.sh; do
	[ -f "$f" ] || continue
	set_perm "$f" 0 0 0700 || abort "无法设置权限：$f"
done

# bin/manager 由打包脚本注入；骨架包中只有说明文本，不设置可执行位
if [ -f "$MBIN" ]; then
	if [ "$(head -c 4 "$MBIN" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')" = 7f454c46 ]; then
		set_perm "$MBIN" 0 0 0700 || abort "无法设置权限：$MBIN"
	else
		ui_print '- 本包未包含 manager 二进制（骨架包），跳过可执行权限设置'
	fi
fi

ui_print '- 安装完成。首次使用请在模块 WebUI 配置 HTTPS 配置链接；自启与透明接管默认关闭。'
if [ "$_NSB_ROOT" = magisk ]; then
	ui_print '- Magisk 官方管理器不含内置 WebUI，请安装 KSUWebUIStandalone / WebUI-X / MMRL 打开本模块 WebUI（或通过 action.sh / sb 命令行控制）。'
fi
ui_print "- 数据目录：$D（卸载默认保留用户核心与配置）"
