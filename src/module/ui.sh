#!/system/bin/sh
# KeyBox — WebUI bridge. The webroot calls:  sh ui.sh <cmd> [args]
# Output is line-oriented key=value or JSON, cheap to parse in JS.
#
#   status         → JSON snapshot of the integrity estimate
#   config         → key=value of all settings
#   set KEY VALUE  → update one setting
#   check          → re-evaluate locally and refresh module.prop (fast, no network)
#   update         → kick off the full keybox+fingerprint check+repair (background)
#   pif-update     → refresh only the fingerprint (background)
#   pif-status     → JSON snapshot of the fingerprint state
#   pif-restore    → restore the previous fingerprint from backup
#   log            → last 100 log lines
#   sources        → JSON list of keybox sources with enabled flags
#   pif-sources    → JSON list of fingerprint sources with enabled flags
#   backup         → restore the most recent backup keybox (best effort)

MODDIR="${0%/*}"
case "$MODDIR" in */*) ;; *) MODDIR="/data/adb/modules/keybox";; esac
# KSU WebUI may run this from an arbitrary cwd; make sure the libs are reachable
[ -f "$MODDIR/common/kb_lib.sh" ] || MODDIR="/data/adb/modules/keybox"
. "$MODDIR/common/kb_lib.sh"
. "$MODDIR/common/kb_sources.sh"
. "$MODDIR/common/kb_eval.sh"
. "$MODDIR/common/kb_engine.sh"
. "$MODDIR/common/kb_core.sh"
. "$MODDIR/common/kb_pif.sh"
. "$MODDIR/common/kb_conflict.sh"

cmd="$1"; shift 2>/dev/null

case "$cmd" in
    status)
        kb_status_eval
        kb_status_json
        ;;
    config)
        kb_cfg_defaults
        grep -v '^$' "$KB_CFG" 2>/dev/null
        ;;
    set)
        _k="$1"; _v="$2"
        case "$_k" in
            interval)
                case "$_v" in ''|*[!0-9]*) echo "ERR bad interval"; exit 1;; esac
                [ "$_v" -lt 900 ] && _v=900
                [ "$_v" -gt 86400 ] && _v=86400
                ;;
            auto_update|custom_keybox|notify|src_takr|src_specter|src_alwaysstrong|src_yurikey|src_integritybox|src_ddex|\
            auto_update_pif|custom_pif|src_pif_canary|src_pif_meow|conflicts|use_bundled)
                case "$_v" in 0|1) ;; *) echo "ERR bad value"; exit 1;; esac
                ;;
            *) echo "ERR unknown key"; exit 1;;
        esac
        kb_cfg_set "$_k" "$_v"
        echo "OK $_k=$_v"
        ;;
    check)
        kb_status_eval
        kb_status_write_desc
        echo "OK"
        ;;
    update)
        # background full check+repair (keybox + fingerprint); the WebUI polls
        # status afterwards. Detach like the KSU webview expects.
        if kb_lock action 2>/dev/null; then
            kb_state_set bump 0
            ( kb_repair_all force >/dev/null 2>&1
              kb_status_eval; kb_status_write_desc; kb_notify_status_change
              kb_state_set bump 1
              kb_unlock action ) >/dev/null 2>&1 &
            echo "OK started"
        else
            echo "OK already running"
        fi
        ;;
    pif-update)
        if kb_lock action 2>/dev/null; then
            kb_state_set bump 0
            ( kb_pif_repair force >/dev/null 2>&1
              kb_status_eval; kb_status_write_desc
              kb_state_set bump 1
              kb_unlock action ) >/dev/null 2>&1 &
            echo "OK started"
        else
            echo "OK already running"
        fi
        ;;
    pif-status)
        kb_pif_state
        kb_pif_tee_patch
        _j() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\n\r')"; }
        _pf=$(kb_pif_file)
        _model=""; [ -s "$_pf" ] && _model=$(kb_pif_get "$_pf" MODEL)
        _sfp=$(grep -o 'ro.build.fingerprint=.*' "$_pf" 2>/dev/null | head -1 | cut -d= -f2-)
        printf '{"ok":%s,"device":%s,"model":%s,"fp":%s,"patch":%s,"days":%s,"source":%s,"zygisk":%s,"tee_patch":%s,"file":%s,"note":%s}\n' \
            "${PIF_OK:-0}" "$(_j "${PIF_DEVICE:-}")" "$(_j "$_model")" "$(_j "${PIF_FP:-}")" "$(_j "${PIF_PATCH:-}")" "${PIF_DAYS:-0}" "$(_j "${PIF_SRC:-}")" "${PIF_ZYG:-0}" "$(_j "${PIF_TEE_PATCH:-}")" "$(_j "$_pf")" "$(_j "${PIF_NOTE:-}")"
        ;;
    pif-restore)
        if kb_pif_restore; then echo "OK restored"; else echo "ERR no backup"; fi
        ;;
    pif-sources)
        kb_cfg_defaults
        printf '['
        _first=1
        for _s in canary meow; do
            _on=$(kb_cfg_get "src_pif_$_s" 1)
            case "$_s" in
                canary) _nm="Canary miner"; _ds="get_the_canary_miner — live Google Canary fingerprints (one .pif.prop per Pixel device)";;
                meow)   _nm="Integrity-Box beta"; _ds="MeowDump/Integrity-Box — Pixel 11 (cubs) beta fingerprint";;
            esac
            [ "$_first" = "1" ] || printf ','
            _first=0
            printf '{"id":"%s","name":"%s","desc":"%s","on":%s}' "$_s" "$(printf '%s' "$_nm" | sed 's/"/\\"/g')" "$(printf '%s' "$_ds" | sed 's/"/\\"/g')" "$_on"
        done
        printf ']\n'
        ;;
    log)
        tail -n 100 "$KB_LOGS/keybox.log" 2>/dev/null
        ;;
    sources)
        kb_cfg_defaults
        printf '['
        _first=1
        for _s in takr specter alwaysstrong yurikey integritybox ddex; do
            _on=$(kb_cfg_get "src_$_s" 1)
            case "$_s" in
                takr)         _nm="TAKR (keybox.kowx712.cc)"; _ds="Live keybox list from the kowx712 database — newest expiries first";;
                specter)      _nm="Specter catalog";            _ds="rawbin.dpejoh.com catalog — providers other than TAKR";;
                alwaysstrong) _nm="AlwaysStrong";               _ds="evoker.qzz.io — AlwaysStrong's rotating keybox";;
                yurikey)      _nm="YuriKey";                    _ds="github.com/Yurii0307/yurikey main/key";;
                integritybox) _nm="Integrity-Box";              _ds="MeowDump/Integrity-Box — Megatron feed (multi-layer encoded)";;
                ddex)         _nm="ddex";                       _ds="dare-devil-ex/keyboxxBot keybox.xml";;
            esac
            [ "$_first" = "1" ] || printf ','
            _first=0
            printf '{"id":"%s","name":"%s","desc":"%s","on":%s}' "$_s" "$(printf '%s' "$_nm" | sed 's/"/\\"/g')" "$(printf '%s' "$_ds" | sed 's/"/\\"/g')" "$_on"
        done
        printf ']\n'
        ;;
    backup)
        _b=$(ls -1t "$KB_BACKUP"/keybox_*.xml 2>/dev/null | head -1)
        if [ -n "$_b" ] && [ -s "$_b" ]; then
            _dest=$(kb_keybox_write_path)
            cp -f "$_b" "$_dest.tmp" && mv -f "$_dest.tmp" "$_dest" && chmod 600 "$_dest"
            kb_tell_engine
            echo "OK restored ${_b##*/}"
        else
            echo "ERR no backup"
        fi
        ;;
    backup-list)
        ls -1t "$KB_BACKUP"/keybox_*.xml 2>/dev/null | head -10 | while read -r _b; do
            echo "${_b##*/}|$(wc -c < "$_b" | tr -d ' ')"
        done
        ;;
    *)
        echo "ERR unknown command"; exit 1
        ;;
esac
exit 0
