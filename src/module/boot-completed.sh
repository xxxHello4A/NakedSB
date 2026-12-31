#!/system/bin/sh
# Only the manager may interpret saved state and authorize a boot.
MODDIR=${0%/*}
[ -f "$MODDIR/module.prop" ] || exit 1
[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] || exit 0
MGR="$MODDIR/bin/manager"
[ -x "$MGR" ] || exit 1
[ -s /data/adb/sing-box/run/state.json ] || exit 0
( exec "$MGR" daemon --boot ) </dev/null >/dev/null 2>&1 &
exit 0
