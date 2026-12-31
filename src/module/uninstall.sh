#!/system/bin/sh
# NakedSB - KernelSU 卸载脚本
#
# 顺序：
#   1. 请 manager 自行停止（sb stop，超时 60s）：停核心并撤销网络接管
#   2. 仍然存在接管租约时，请求 `sb scope off` 再撤一次；撤不掉就保留全部状态并返回失败，
#      交给用户在 WebUI/MT 里恢复，绝不强删租约、绝不按 cmdline 模糊杀进程
#   3. run/ 必须是真实目录：符号链接或非目录一律拒绝清理数据
#   4. 等 manager 释放 run/manager.lock（最多 LOCK_WAIT 秒，flock 非阻塞探测）；
#      仍被持有时保留数据、socket 与锁，返回失败并提示
#   5. 只按白名单逐个删除 NakedSB 自有的运行文件
#      （state.json effective.json sb.sock netrules-lease.json manager.lock），
#      不使用任何通配删除；删除前再次确认 .nakedsb-owner 标识
#   6. 默认保留 /data/adb/sing-box（用户手动核心、配置、远程链接、面板密钥、面板目录）
#   7. 只有显式 `--purge-data` 才删除带 .nakedsb-owner 标识的数据目录
#
# KernelSU 卸载模块时不传参数；需要清空数据时手工执行：
#   sh /data/adb/modules/NakedSB/uninstall.sh --purge-data

MODDIR=${MODDIR:-${0%/*}}
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/NakedSB

D=/data/adb/sing-box
OWNER=.nakedsb-owner
RUN="$D/run"
LOCK="$RUN/manager.lock"
MGR="$MODDIR/bin/manager"
STOP_TIMEOUT=60
LOCK_WAIT=10
# NakedSB 自有运行文件白名单（固定名字、不含通配；未列出的文件一律不动）
RUN_OWNED="state.json effective.json sb.sock netrules-lease.json manager.lock"

PURGE=0
for a in "$@"; do
	[ "$a" = --purge-data ] && PURGE=1
done

out() { printf 'nakedsb-uninstall: %s\n' "$*"; }

# 带超时的前台调用；标准输出丢弃，只关心是否完成
run_limited() {
	if command -v timeout >/dev/null 2>&1; then
		timeout "$STOP_TIMEOUT" "$@" >/dev/null 2>&1
		return $?
	fi
	"$@" >/dev/null 2>&1 &
	_rl_pid=$!
	_rl_n=0
	while kill -0 "$_rl_pid" 2>/dev/null; do
		if [ "$_rl_n" -ge "$STOP_TIMEOUT" ]; then
			kill -TERM "$_rl_pid" 2>/dev/null
			sleep 1
			kill -KILL "$_rl_pid" 2>/dev/null
			wait "$_rl_pid" 2>/dev/null
			return 124
		fi
		sleep 1
		_rl_n=$((_rl_n + 1))
	done
	wait "$_rl_pid"
	return $?
}

# 是否仍有未撤销的网络接管租约（run/netrules-lease.json 或历史 run/*.lease，只做探测）
# 或 state.json 仍记录网络启用
net_active() {
	for _l in "$RUN"/*.lease "$RUN/netrules-lease.json"; do
		[ -e "$_l" ] || continue
		[ ! -s "$_l" ] || return 0
	done
	if [ -f "$RUN/state.json" ]; then
		_flat=$(tr -d ' \n\r\t' < "$RUN/state.json" 2>/dev/null)
		case "$_flat" in
			*'"network":{'*'"state":"up'*) return 0 ;;
		esac
	fi
	return 1
}

# 数据目录是否确实属于 NakedSB（真实目录 + 归属标识）
owned() {
	[ ! -L "$D" ] && [ -d "$D" ] && [ "$(cat "$D/$OWNER" 2>/dev/null)" = NakedSB ]
}

# daemon 对 run/manager.lock 持有 flock(2)；退出路径会先删除 sb.sock 再释放锁。
lock_held() {
	[ -e "$LOCK" ] || return 1
	if command -v flock >/dev/null 2>&1 && command -v true >/dev/null 2>&1; then
		flock -n "$LOCK" true >/dev/null 2>&1 && return 1
		return 0
	fi
	# 无法直接探测 flock 时：socket 还在就按“仍持锁”处理（保守）
	[ -e "$RUN/sb.sock" ]
}

# 等待 manager 退出并释放锁；超时返回 1
wait_lock_released() {
	_w=0
	while lock_held; do
		if [ "$_w" -ge "$LOCK_WAIT" ]; then
			return 1
		fi
		sleep 1
		_w=$((_w + 1))
	done
	return 0
}

if [ -x "$MGR" ]; then
	out "sb stop (timeout ${STOP_TIMEOUT}s)"
	run_limited "$MGR" stop
	rc=$?
	[ "$rc" -eq 0 ] || out "sb stop rc=$rc"
else
	out "manager not executable, skipping stop: $MGR"
fi

if net_active; then
	if [ -x "$MGR" ]; then
		out 'lease still present, requesting scope off'
		run_limited "$MGR" scope off
	fi
	if net_active; then
		out 'network lease not revoked: keeping manager state and data, recover manually'
		exit 1
	fi
fi

# `sb stop` schedules the daemon exit, but a daemon that is still shutting down
# (or a build where stop does not exit) would keep run/manager.lock held and
# make wait_lock_released fail. Ask it to exit explicitly when the lock is still
# held, then let the normal lock wait below confirm it.
if [ -x "$MGR" ] && lock_held; then
	out "sb stop-daemon (timeout ${STOP_TIMEOUT}s)"
	run_limited "$MGR" stop-daemon
fi

if [ -L "$D" ]; then
	out "$D is a symlink, refusing to touch it"
	exit 0
fi

OWNED=0
owned && OWNED=1

if [ "$OWNED" -ne 1 ]; then
	if [ "$PURGE" -eq 1 ]; then
		out "$D has no NakedSB owner marker, --purge-data ignored"
	else
		out "no NakedSB owner marker in $D, nothing deleted"
	fi
	exit 0
fi

if [ -L "$RUN" ]; then
	out "$RUN is a symlink, refusing to clean manager state; data kept"
	exit 1
fi
if [ -e "$RUN" ] && [ ! -d "$RUN" ]; then
	out "$RUN is not a directory, refusing to clean manager state; data kept"
	exit 1
fi

if ! wait_lock_released; then
	out "manager lock still held after ${LOCK_WAIT}s: keeping run/, data and socket; stop NakedSB then retry"
	exit 1
fi

# 删除前再次确认归属；按白名单逐个删除，符号链接与目录一律跳过
if owned && [ -d "$RUN" ]; then
	for _f in $RUN_OWNED; do
		_p="$RUN/$_f"
		[ -e "$_p" ] || continue
		[ -L "$_p" ] && continue
		[ -d "$_p" ] && continue
		rm -f "$_p"
	done
	rmdir "$RUN" 2>/dev/null
fi

if [ "$PURGE" -eq 1 ]; then
	case "$D" in
		/data/adb/sing-box) ;;
		*)
			out "unexpected data dir, refusing to purge: $D"
			exit 1
			;;
	esac
	rm -rf "$D" || {
		out "failed to purge $D"
		exit 1
	}
	out "purged $D"
	exit 0
fi

out "kept $D (user core, config, remote link, panel left untouched)"
exit 0
