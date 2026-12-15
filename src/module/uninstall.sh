#!/system/bin/sh
# KeyBox — uninstall housekeeping.
# Author: Rocker14427c 😋   v0.2.0
#
# Stops the bundled engine, re-enables any modules the conflict shield
# disabled, restores the pristine module.prop description, and leaves the
# user's keybox/fingerprint data in /data/adb/keybox untouched (it is private
# 0700 root data and belongs to the user, not to the module package).

MODDIR="${0%/*}"
case "$MODDIR" in */*) ;; *) MODDIR="/data/adb/modules/keybox";; esac
[ -f "$MODDIR/common/kb_lib.sh" ] || MODDIR="/data/adb/modules/keybox"
[ -f "$MODDIR/common/kb_lib.sh" ] || exit 0
. "$MODDIR/common/kb_lib.sh"
[ -f "$MODDIR/common/kb_conflict.sh" ] && . "$MODDIR/common/kb_conflict.sh"

KB_ROOT="${KB_ROOT:-/data/adb}"
KB_MOD="${KB_MOD:-$MODDIR}"
KB_DATA="${KB_DATA:-$KB_ROOT/keybox}"

# re-enable modules the conflict shield disabled (reversible by design)
if command -v kb_conflict_restore >/dev/null 2>&1; then
    kb_conflict_restore
fi

# stop the bundled engine (supervisor + daemon) if it is ours
for _pid in $(pidof TEESimulator 2>/dev/null); do
    case "$(tr '\0' ' ' < "/proc/$_pid/cmdline" 2>/dev/null)" in
        *"$MODDIR"*|*tee_classes.dex*) kill -9 "$_pid" 2>/dev/null ;;
    esac
done
for _pid in $(pidof supervisor 2>/dev/null); do
    case "$(tr '\0' ' ' < "/proc/$_pid/cmdline" 2>/dev/null)" in
        *"$MODDIR"*) kill -9 "$_pid" 2>/dev/null ;;
    esac
done

# stop the service loop if it is ours
for _pid in $(pidof sh 2>/dev/null); do
    _cmd=$(tr '\0' ' ' < "/proc/$_pid/cmdline" 2>/dev/null)
    case "$_cmd" in *"keybox/service.sh"*|*"modules/keybox/service.sh"*) kill "$_pid" 2>/dev/null ;; esac
done

# restore the pristine description (no dots, no stale state)
_prop="$MODDIR/module.prop"
if [ -f "$_prop" ]; then
    awk -v new="description=KeyBox — real integrity check + working keybox auto-update" '
        !done && /^description=/ { print new; done=1; next }
        { print }
    ' "$_prop" > "$_prop.tmp" 2>/dev/null && mv -f "$_prop.tmp" "$_prop" 2>/dev/null
    chmod 644 "$_prop" 2>/dev/null
fi

kb_log "module uninstalled; keybox + fingerprint data left in $KB_DATA"
exit 0
