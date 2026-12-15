#!/system/bin/sh
# KeyBox — Action button (manual update).
# Author: Rocker14427c 😋   v0.2.1
#
# Tapping Action in the root manager (KernelSU / APatch / MMRL / Magisk) runs
# this: it verifies the current keybox AND the current fingerprint with the
# real evaluators, repairs whichever half is missing / revoked / expiring,
# restarts the attestation engine + Play services, and prints a live report.

MODDIR="${0%/*}"
case "$MODDIR" in */*) ;; *) MODDIR="/data/adb/modules/keybox";; esac
[ -f "$MODDIR/common/kb_lib.sh" ] || MODDIR="/data/adb/modules/keybox"
. "$MODDIR/common/kb_lib.sh"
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

# ------------------------------------------------------------------ pretty ---
G='\033[0;32m'; R='\033[0;31m'; Y='\033[1;33m'; C='\033[0;36m'; N='\033[0m'; B='\033[1m'
if [ ! -t 1 ]; then G=""; R=""; Y=""; C=""; N=""; B=""; fi
say()  { printf '%b\n' "$*"; }
step() { say "${C}▸${N} $*"; }
ok()   { say "${G}✔${N} $*"; }
bad()  { say "${R}✘${N} $*"; }
warn() { say "${Y}!${N} $*"; }

say ""
say "${B}KeyBox-Next ${KB_VERSION}${N}  —  manual integrity check & update"
say ""

if ! kb_lock action; then
    warn "another KeyBox operation is running — try again in a moment."
    exit 1
fi
trap 'kb_unlock action' EXIT INT TERM

kb_cfg_defaults
kb_mkdirs

# ------------------------------------------------------------------ step 1 ---
step "Inspecting current setup..."
_n=$(kb_conflict_scan 2>/dev/null)
[ "${_n:-0}" -gt 0 ] && say "  conflict shield    : disabled ${_n} conflicting module(s)"
kb_tee_seed
kb_bundled_ensure

kb_detect_engine >/dev/null
_engstate="not running"
[ "$KB_ENGINE_RUN" = "1" ] && _engstate="running"
[ "$KB_ENGINE_RUN" = "2" ] && _engstate="injected into keystore2"
say "  attestation engine : ${KB_ENGINE_NAME} (${_engstate})"
if kb_zygisk_provider >/dev/null 2>&1; then
    say "  zygisk host        : $(kb_zygisk_provider | cut -d'|' -f1)"
else
    warn "  zygisk host        : missing — the bundled fingerprint hook needs a Zygisk provider"
fi
_kbp=$(kb_keybox_write_path)
say "  keybox path        : $_kbp"
if [ -s "$_kbp" ]; then
    say "  keybox size        : $(wc -c < "$_kbp" | tr -d ' ') bytes"
else
    warn "  keybox             : missing"
fi

# ------------------------------------------------------------------ step 2 ---
step "Fetching Google ground truth (revocation list · roots · catalog)..."
kb_crl_refresh && say "  revocation list    : $(kb_state_get crl_n '?') entries" || warn "  revocation list    : unavailable (offline?)"
kb_roots_refresh && say "  attestation roots  : $(wc -l < "$KB_CACHE/root_pins" 2>/dev/null | tr -d ' ') pinned" || warn "  roots              : using built-in pins"
kb_catalog_refresh && say "  catalog            : ok" || warn "  catalog            : offline"

# ------------------------------------------------------------------ step 3 ---
step "Evaluating the current keybox (real X.509 verification)..."
_ev=$(kb_check_current 2>/dev/null)
_v=$(printf '%s\n' "$_ev" | sed -n 's/^verdict=//p')
_vl=$(printf '%s\n' "$_ev" | sed -n 's/^label=//p')
_ser=$(printf '%s\n' "$_ev" | sed -n 's/^serial=//p')
_d=$(printf '%s\n' "$_ev" | sed -n 's/^days_left=//p')
case "$_d" in ''|*[!0-9]*) _d=0;; esac
[ "$_vl" = "$_v" ] && _vl=""
say "  verdict            : $_v ${_vl:+($_vl)}"
say "  leaf serial        : ${_ser:-n/a}"
say "  expires in         : ${_d} day(s)"

_need=0
case "$_v" in ok) [ "$_d" -lt 1 ] && _need=1 ;; *) _need=1 ;; esac

if [ "$_need" = "0" ]; then
    ok "keybox is healthy — no update needed."
else
    if [ "$(kb_cfg_get custom_keybox 0)" = "1" ]; then
        warn "custom_keybox mode is ON — KeyBox will not overwrite your own keybox."
        warn "turn it off in the WebUI to let KeyBox manage the keybox."
    else
        step "Searching enabled sources for a valid keybox..."
        _cands=$(kb_build_candidates)
        if [ -z "$_cands" ]; then
            bad "no sources enabled — enable some in the WebUI."
        else
            _results="$KB_DATA/last_candidates"
            : > "$_results"
            printf '%s\n' "$_cands" | while IFS='|' read -r _src _lab _url _hint; do
                [ -n "$_url" ] || continue
                printf '  trying %-14s %-12s ... ' "$_src" "$_lab"
                _line=$(kb_try_candidate "$_src" "$_lab" "$_url" "$_hint")
                printf '%s\n' "$_line" >> "$_results"
                _st=$(printf '%s' "$_line" | cut -d'|' -f1)
                _why=$(printf '%s' "$_line" | cut -d'|' -f6)
                if [ "$_st" = "OK" ]; then
                    say "${G}OK${N} (${_why}d left)"
                else
                    say "${R}rejected${N} (${_why})"
                fi
            done

            _best=$(awk -F'|' '$1=="OK" && $2+0 > best { best = $2+0; line = $0 } END { print line }' "$_results" 2>/dev/null)
            if [ -z "$_best" ]; then
                bad "no working keybox found in any enabled source."
                warn "all sources are revoked/expired right now — try again later."
            else
                _bsrc=$(printf '%s' "$_best" | cut -d'|' -f3)
                _blab=$(printf '%s' "$_best" | cut -d'|' -f4)
                _bdays=$(printf '%s' "$_best" | cut -d'|' -f6)
                _bser=$(printf '%s' "$_best" | cut -d'|' -f7)
                _bxml=$(printf '%s' "$_best" | cut -d'|' -f8)

                step "Installing best keybox: ${_blab} [${_bsrc}] (${_bdays}d left, serial ${_bser})"
                if kb_install_keybox "$_bxml" "$_bsrc" "$_blab" "$_bser" "$_bdays"; then
                    ok "keybox installed and services restarted."
                    rm -f "$KB_TMP"/ok_*.xml 2>/dev/null
                else
                    bad "installation failed — old keybox kept."
                fi
            fi
        fi
    fi
fi

# ------------------------------------------------------------------ step 4 ---
step "Evaluating the current fingerprint (PlayIntegrityFix)..."
kb_pif_state
if [ "$PIF_OK" = "1" ]; then
    say "  fingerprint        : ${PIF_DEVICE} · ${PIF_FP}"
    say "  expires in         : ${PIF_DAYS} day(s)"
else
    say "  fingerprint        : ${PIF_NOTE:-none installed}"
fi

_pif_need=0
[ "$PIF_OK" = "1" ] && [ "${PIF_DAYS:-0}" -ge 2 ] 2>/dev/null || _pif_need=1

if [ "$_pif_need" = "0" ]; then
    ok "fingerprint is healthy — no update needed."
else
    if [ "$(kb_cfg_get custom_pif 0)" = "1" ]; then
        warn "custom_pif mode is ON — KeyBox will not overwrite your own fingerprint."
    else
        step "Searching enabled fingerprint sources..."
        _pcands=$(kb_pif_candidates)
        if [ -z "$_pcands" ]; then
            bad "no fingerprint sources enabled."
        else
            _pres="$KB_DATA/last_pif_candidates"
            : > "$_pres"
            printf '%s\n' "$_pcands" | while IFS='|' read -r _src _lab _url; do
                [ -n "$_url" ] || continue
                printf '  trying %-14s %-12s ... ' "$_src" "$_lab"
                _line=$(kb_pif_try "$_src" "$_lab" "$_url")
                printf '%s\n' "$_line" >> "$_pres"
                _st=$(printf '%s' "$_line" | cut -d'|' -f1)
                if [ "$_st" = "OK" ]; then
                    say "${G}OK${N} ($(printf '%s' "$_line" | cut -d'|' -f5)d left)"
                else
                    say "${R}rejected${N} ($(printf '%s' "$_line" | cut -d'|' -f2))"
                fi
            done

            _pbest=$(awk -F'|' '$1=="OK" && $2+0 > best { best = $2+0; line = $0 } END { print line }' "$_pres" 2>/dev/null)
            if [ -z "$_pbest" ]; then
                bad "no valid fingerprint found in any enabled source."
            else
                _psrc=$(printf '%s' "$_pbest" | cut -d'|' -f3)
                _plab=$(printf '%s' "$_pbest" | cut -d'|' -f4)
                _pdays=$(printf '%s' "$_pbest" | cut -d'|' -f5)
                _pdev=$(printf '%s' "$_pbest" | cut -d'|' -f6)
                _pfile=$(printf '%s' "$_pbest" | cut -d'|' -f8)
                step "Installing fingerprint: ${_pdev} [${_psrc}] (${_pdays}d left)"
                if kb_pif_install "$_pfile" "$_psrc" "$_plab"; then
                    ok "fingerprint installed, patch level synced, Play services restarted."
                    rm -f "$KB_TMP"/pif_ok_*.prop 2>/dev/null
                else
                    bad "fingerprint install failed — previous kept."
                fi
            fi
        fi
    fi
fi

# ------------------------------------------------------------------ final ----
step "Refreshing status..."
kb_status_eval
kb_status_write_desc
say ""
say "  ${B}Integrity estimate${N} : ${ST_DOTS}  ${B}${ST_LEVEL}${N}"
_kblab="$ST_LABEL"; [ "$_kblab" = "ok" ] && _kblab="valid"
say "  keybox               : ${ST_VERDICT} — ${_kblab} (${ST_KEYBOX_DAYS:-0}d left)"
_engstate2="not running"
[ "${ST_ENGINE_RUN:-0}" = "1" ] && _engstate2="running"
[ "${ST_ENGINE_RUN:-0}" = "2" ] && _engstate2="injected into keystore2"
say "  engine               : ${ST_ENGINE_NAME} (${_engstate2})"
say "  fingerprint          : $([ "${ST_PIF:-0}" = 1 ] && echo "${ST_PIF_DEVICE:-ok} (${ST_PIF_DAYS}d left)" || echo missing)"
say "  patch (fp / tee)     : ${ST_PIF_PATCH:-—} / ${ST_PATCH_TEE:-—}$([ "${ST_PATCH_MATCH:-2}" = 1 ] && echo " — match" || { [ "${ST_PATCH_MATCH:-2}" = 0 ] && echo " — MISMATCH" || true; })"
[ -n "${ST_NOTE:-}" ] && say "  note                 : ${ST_NOTE}"
say ""
say "  Verdict with a checker app (Play Integrity API Checker) to confirm."
say ""

kb_log "action finished: verdict=$ST_VERDICT level=$ST_LEVEL pif=$([ "${ST_PIF:-0}" = 1 ] && echo "${ST_PIF_DEVICE:-ok}" || echo missing)"
kb_state_set bump 1
kb_unlock action
trap - EXIT INT TERM
exit 0
