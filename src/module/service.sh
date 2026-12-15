#!/system/bin/sh
# KeyBox — service (boot + background).
# Author: Rocker14427c 😋   v0.2.0
#
# All-in-one: starts the bundled TEESimulator-RS daemon (unless an external
# engine is active), seeds its private config, and runs ONE battery-friendly
# loop that verifies BOTH halves of STRONG integrity:
#
#   * the keybox    — real chain/CRL/expiry verification, auto-replace
#   * the fingerprint — real prop validation + expiry, auto-refresh
#
# Battery-friendly design:
#   * ONE lightweight loop; sleeps in 60 s slices (so a WebUI interval change
#     applies within a minute) but only does work when a check is due.
#   * Between checks: a local re-read of two small files. No network, no wakeups.
#   * CRL at most once per crl_ttl (6 h) · catalog per catalog_ttl (30 min).
#   * Keybox expiring ≤ 1 day or fingerprint expiring ≤ 2 days → hourly re-check.
#   * Bundled daemon liveness is checked in the same wake-up (a `pidof`), and
#     restarted if it died; nothing else runs in the background.

MODDIR="${0%/*}"
case "$MODDIR" in */*) ;; *) MODDIR="/data/adb/modules/keybox";; esac
[ -f "$MODDIR/common/kb_lib.sh" ] || MODDIR="/data/adb/modules/keybox"
KB_LIB="$MODDIR/common/kb_lib.sh"
[ -f "$KB_LIB" ] || { sleep 60; exit 0; }
KB_MOD="${KB_MOD:-$MODDIR}"
. "$KB_LIB"
. "$MODDIR/common/kb_sources.sh"
. "$MODDIR/common/kb_eval.sh"
. "$MODDIR/common/kb_engine.sh"
. "$MODDIR/common/kb_core.sh"
. "$MODDIR/common/kb_pif.sh"
. "$MODDIR/common/kb_conflict.sh"

KB_ROOT="${KB_ROOT:-/data/adb}"
KB_MOD="${KB_MOD:-$MODDIR}"
KB_DATA="${KB_DATA:-$KB_ROOT/keybox}"

for _b in "$KB_ROOT/ksu/bin" "$KB_ROOT/ap/bin" "$KB_ROOT/magisk"; do
    case ":$PATH:" in *":$_b:"*) ;; *) [ -d "$_b" ] && PATH="$PATH:$_b" ;; esac
done
export PATH

kb_log "service start (pid $$)"

# wait for boot to complete before touching anything
_waited=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$_waited" -lt 180 ]; do
    sleep 2; _waited=$((_waited + 2))
done
sleep 12

kb_cfg_defaults
kb_mkdirs

# ---- conflict shield + bundled engine seed --------------------------------
_n=$(kb_conflict_scan 2>/dev/null)
[ "${_n:-0}" -gt 0 ] && kb_log "conflict shield disabled $_n module(s)"
kb_tee_seed

# ---- late sensitive props (after boot; some OEMs reset them during boot) ---
if command -v resetprop >/dev/null 2>&1; then
    _rp() {
        _cur=$(resetprop "$1" 2>/dev/null)
        [ -z "$_cur" ] || [ "$_cur" = "$2" ] || resetprop -n "$1" "$2" 2>/dev/null
    }
    _rp ro.boot.mode unknown 2>/dev/null || :
    _rp ro.boot.selinux enforcing
    _rp ro.secureboot.lockstate locked
    _rp ro.boot.flash.locked 1
    _rp ro.boot.realme.lockstate 1
    _rp ro.boot.vbmeta.device_state locked
    _rp vendor.boot.verifiedbootstate green
    _rp ro.boot.verifiedbootstate green
    _rp ro.boot.veritymode enforcing
    _rp vendor.boot.veritymode enforcing
    _rp vendor.boot.vbmeta.device_state locked
    _rp sys.oem_unlock_allowed 0
fi

# ---- start the bundled attestation engine ----------------------------------
kb_bundled_ensure

# ---- first run: ground truth + initial evaluation ---------------------------
_bid=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
if [ "$(kb_state_get boot_checked 0)" != "1" ] || [ "$(kb_state_get boot_id)" != "$_bid" ]; then
    kb_state_set boot_id "$_bid"
    kb_state_set boot_checked 1
    kb_crl_refresh
    kb_roots_refresh
    kb_catalog_refresh
    kb_repair
    kb_pif_repair
    kb_status_eval
    kb_status_write_desc
fi

# ---- main loop ---------------------------------------------------------------
_next=0
_applied_int=0
_wd_ticks=0
while true; do
    _now=$(kb_now)
    _int=$(kb_interval)

    # bundled daemon watchdog (cheap pidof; only when our engine is active)
    _wd_ticks=$((_wd_ticks + 1))
    if [ "$_wd_ticks" -ge 5 ]; then
        _wd_ticks=0
        kb_detect_engine >/dev/null 2>&1
        [ "$KB_ENGINE" = "bundled" ] && [ "$KB_ENGINE_RUN" = "0" ] && kb_bundled_ensure
    fi

    if [ "$_next" -le "$_now" ] 2>/dev/null; then
        # never run alongside a manual Action / WebUI update: one shared lock
        if ! kb_lock action 2>/dev/null; then
            kb_log "daemon check skipped: another operation holds the lock"
            sleep "${KB_TICK:-60}"
            continue
        fi
        kb_crl_refresh
        kb_roots_refresh
        kb_catalog_refresh

        # --- keybox half ---
        _ev=$(kb_check_current 2>/dev/null)
        _v=$(printf '%s\n' "$_ev" | sed -n 's/^verdict=//p')
        _days=$(printf '%s\n' "$_ev" | sed -n 's/^days_left=//p')
        case "$_days" in ''|*[!0-9]*) _days=0;; esac

        if [ "$_v" = "ok" ] && [ "$_days" -ge 2 ]; then
            kb_state_set last_check "$_now"
            kb_log "daemon check ok (${_days}d left)"
        else
            kb_log "daemon check: verdict=$_v days=$_days -> repairing"
            kb_repair
            _ev=$(kb_check_current 2>/dev/null)
            _v=$(printf '%s\n' "$_ev" | sed -n 's/^verdict=//p')
            _days=$(printf '%s\n' "$_ev" | sed -n 's/^days_left=//p')
            case "$_days" in ''|*[!0-9]*) _days=0;; esac
            kb_state_set last_check "$_now"
        fi

        # --- fingerprint half ---
        if kb_pif_healthy; then
            kb_state_set pif_check "$_now"
        else
            kb_log "daemon check: PIF unhealthy -> repairing"
            kb_pif_repair
            kb_state_set pif_check "$_now"
        fi

        kb_status_eval
        kb_status_write_desc
        kb_notify_status_change

        # expiring keybox (≤1d) or fingerprint (≤2d) → hourly re-check;
        # otherwise honour the interval.
        _pdays="${ST_PIF_DAYS:-0}"
        if [ "$_days" -le 1 ] 2>/dev/null || [ "$_pdays" -le 2 ] 2>/dev/null; then
            _next=$(( _now + 3600 ))
        else
            _next=$(( _now + _int ))
        fi
        _applied_int="$_int"
        kb_state_set next_check "$_next"
        kb_unlock action
    fi

    sleep "${KB_TICK:-60}"

    _bump=$(kb_state_get bump 0)
    if [ "$_bump" = "1" ]; then
        kb_state_set bump 0
        _next=0
    fi
    _newint=$(kb_interval)
    if [ "$_newint" != "$_applied_int" ]; then
        _last=$(kb_state_get last_check 0)
        _next=$(( _last + _newint ))
        [ "$_next" -lt "$(kb_now)" ] && _next=0
        _applied_int="$_newint"
        kb_log "interval changed to ${_newint}s"
    fi
done
