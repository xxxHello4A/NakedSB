#!/system/bin/sh
# NakedSB · Magisk 开机自启入口（late_service）。
# KernelSU / SukiSU / KernelSU Next / APatch 由 boot-completed.sh 负责，这里直接退出，避免重复拉起。
# 是否真正启动核心与接管由 manager daemon --boot 按已保存的期望状态权威判定，脚本不解析 state.json。

if [ -n "${KSU:-}" ] || [ -n "${APATCH:-}" ]; then
	exit 0
fi

# 极简 ROM 的 service 环境 PATH 可能不含系统工具目录；补齐后 getprop / sleep 才可靠可用。
PATH="/system/bin:/vendor/bin:$PATH"

MODDIR=${0%/*}
[ -f "$MODDIR/module.prop" ] || exit 1
[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
MGR="$MODDIR/bin/manager"
[ -x "$MGR" ] || exit 1
[ -s /data/adb/sing-box/run/state.json ] || exit 0

# 后台等待 sys.boot_completed=1（最多约 180 秒），不阻塞 Magisk 的 service 阶段；
# 等到后再次确认模块未被禁用/卸载标记，再交给管理器判定开机意图。
(
	_i=0
	while [ "$(getprop sys.boot_completed)" != "1" ]; do
		_i=$((_i + 1))
		[ "$_i" -ge 90 ] && break
		sleep 2
	done
	[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
	exec "$MGR" daemon --boot
) </dev/null >/dev/null 2>&1 &
exit 0
