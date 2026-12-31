#!/system/bin/sh
# NakedSB · KernelSU 一键启停
#   sb status --json 判定运行状态：期望运行且核心实际在跑 → sb stop；其它情况 → sb start。
#   管理器处于繁忙核验（service.busy）或遗留核心（core.orphan）时不绕过门禁，只输出原因。
#   所有参数都不做字符串拼接；仅调用模块内 sb 入口的固定 verb。

MODDIR=${MODDIR:-${0%/*}}
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/NakedSB
SB=${NAKEDSB_SB:-$MODDIR/sb}

if [ ! -x "$SB" ]; then
	printf 'NakedSB：未找到管理器入口 %s\n' "$SB"
	exit 127
fi

# 1) 读取状态（--json）。读取失败时不做任何启停动作。
status_json=$("$SB" status --json 2>/dev/null)
if [ -z "$status_json" ]; then
	printf 'NakedSB：未能读取运行状态，请稍后重试或在 WebUI 查看诊断\n'
	exit 1
fi

# 2) 压平成单行：去掉空白与换行，字段判定只用 shell 匹配（不依赖 jq / 外部解析器）。
flat=$(printf '%s' "$status_json" | tr -d ' \t\r\n')

case "$flat" in
	*'"health"'*) ;;
	*)
		printf 'NakedSB：状态输出无法识别，请在 WebUI 查看诊断\n'
		exit 1
		;;
esac

# 3) 门禁：服务繁忙 / 遗留核心不绕过，直接给出中文原因。
case "$flat" in
	*'"stage":"service.busy"'*)
		printf 'NakedSB：管理器正在核验或切换服务，请稍后重试\n'
		exit 1
		;;
	*'"stage":"core.orphan"'*)
		printf 'NakedSB：存在遗留核心进程，请先在 WebUI 执行“恢复系统网络”\n'
		exit 1
		;;
esac

# 4) 运行状态：期望运行（desired.running=true）且核心实际在跑（actual.core=running）才算运行中。
running=no
case "$flat" in
	*'"running":true'*)
		case "$flat" in
			*'"core":"running"'*) running=yes ;;
		esac
		;;
esac

# 只列出 stderr 里的 cause（管理器失败时输出 stage/cause/hint 的 key=value 行）。
fail_reason() {
	reason=$(printf '%s\n' "$1" | sed -n 's/^cause=//p' | head -n 1)
	if [ -z "$reason" ]; then
		reason=$(printf '%s\n' "$1" | sed -n 's/^hint=//p' | head -n 1)
	fi
	[ -n "$reason" ] || reason="操作未能完成，请在 WebUI 查看日志或运行诊断"
	printf '%s' "$reason"
}

# 5) 运行中 → 停止；否则 → 启动。
if [ "$running" = yes ]; then
	printf 'NakedSB：服务运行中，正在停止…\n'
	out=$("$SB" stop 2>&1)
	rc=$?
	if [ "$rc" -eq 0 ]; then
		printf 'NakedSB：已停止服务并恢复系统网络\n'
		exit 0
	fi
	printf 'NakedSB：停止失败（%s）\n' "$(fail_reason "$out")"
	exit 1
fi

# 期望运行但核心没起来：留下真实原因，交给 sb start 重新拉起（管理器会自己核验）。
case "$flat" in
	*'"running":true'*)
		printf 'NakedSB：核心尚未运行，正在重新启动…\n'
		;;
	*)
		printf 'NakedSB：服务未运行，正在启动…\n'
		;;
esac

out=$("$SB" start 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then
	printf 'NakedSB：已启动服务并应用透明接管\n'
	exit 0
fi
printf 'NakedSB：启动失败（%s）\n' "$(fail_reason "$out")"
exit 1
