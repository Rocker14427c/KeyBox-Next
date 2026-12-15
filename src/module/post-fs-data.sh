#!/system/bin/sh
# KeyBox — post-fs-data (early boot, runs before most services).
# Author: Rocker14427c 😋   v0.2.0
#
# Minimal: private data dir + config defaults + early seeding of the bundled
# engine's config, plus the early "sensitive props" the bundled fingerprint
# hook expects (same set the PlayIntegrityFork post-fs-data applies). The real
# work (engine start, checks, refreshes) happens in service.sh after boot.

MODDIR="${0%/*}"
case "$MODDIR" in */*) ;; *) MODDIR="/data/adb/modules/keybox";; esac
[ -f "$MODDIR/common/kb_lib.sh" ] || MODDIR="/data/adb/modules/keybox"
[ -f "$MODDIR/common/kb_lib.sh" ] || exit 0
. "$MODDIR/common/kb_lib.sh"
. "$MODDIR/common/kb_eval.sh"
. "$MODDIR/common/kb_engine.sh"
. "$MODDIR/common/kb_pif.sh" 2>/dev/null
. "$MODDIR/common/kb_conflict.sh" 2>/dev/null

KB_ROOT="${KB_ROOT:-/data/adb}"
KB_MOD="${KB_MOD:-$MODDIR}"
KB_DATA="${KB_DATA:-$KB_ROOT/keybox}"

# root-manager tools (resetprop etc.)
for _b in "$KB_ROOT/ksu/bin" "$KB_ROOT/ap/bin" "$KB_ROOT/magisk"; do
    case ":$PATH:" in *":$_b:"*) ;; *) [ -d "$_b" ] && PATH="$PATH:$_b" ;; esac
done
export PATH

kb_mkdirs 2>/dev/null
kb_cfg_defaults 2>/dev/null
kb_state_set boot_id "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" 2>/dev/null

# conflict shield: mark conflicting modules so the root manager skips them
[ -f "$MODDIR/common/kb_conflict.sh" ] && kb_conflict_scan >/dev/null 2>&1

# Magisk: the bundled fingerprint hook needs GMS + Play Store OUT of the
# denylist when "Enforce DenyList" is on (PIFork-compatible behaviour).
if command -v magisk >/dev/null 2>&1 && magisk --denylist status >/dev/null 2>&1; then
    magisk --denylist rm com.google.android.gms >/dev/null 2>&1
    magisk --denylist rm com.android.vending >/dev/null 2>&1
fi

# bundled engine config must exist before the daemon starts after boot
[ -f "$MODDIR/common/kb_engine.sh" ] && kb_tee_seed >/dev/null 2>&1

# ---- early sensitive props (PlayIntegrityFork-compatible set) --------------
if command -v resetprop >/dev/null 2>&1; then
    _rp() { # name expected
        _cur=$(resetprop "$1" 2>/dev/null)
        [ -z "$_cur" ] || [ "$_cur" = "$2" ] || resetprop -n "$1" "$2" 2>/dev/null
    }
    # Samsung
    _rp ro.boot.warranty_bit 0; _rp ro.vendor.boot.warranty_bit 0
    _rp ro.vendor.warranty_bit 0; _rp ro.warranty_bit 0
    # Realme / OnePlus
    _rp ro.boot.realmebootstate green; _rp ro.is_ever_orange 0
    # build.tags / build.type (all partitions)
    for _p in $(resetprop 2>/dev/null | grep -oE 'ro.*\.build\.tags' 2>/dev/null); do _rp "$_p" release-keys; done
    for _p in $(resetprop 2>/dev/null | grep -oE 'ro.*\.build\.type' 2>/dev/null); do _rp "$_p" user; done
    _rp ro.adb.secure 1
    _rp ro.boot.veritymode.managed yes
    _rp ro.debuggable 0; _rp ro.force.debuggable 0; _rp ro.secure 1
fi

kb_log "post-fs-data ok"
exit 0
