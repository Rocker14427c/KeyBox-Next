#!/system/bin/sh
# KeyBox — core logic: check keybox, find the best valid replacement from the
# enabled sources, install it, tell the attestation engine and refresh status.

# ----------------------------------------------------------------- ranking ---
# Scoring for candidate selection: higher is better.
#   validity days_left (capped) + source reliability + RKP freshness bonus
#   A revoked / expired / tampered / aosp candidate is never installable.
kb_score() { # verdict=ok days=N source=X root_pinned=1
    _days="$1"; _src="$2"
    [ "$_days" -lt 0 ] 2>/dev/null && _days=0
    [ "$_days" -gt 90 ] && _days=90
    _s=$((_days * 4))
    case "$_src" in
        takr)         _s=$((_s + 40)) ;;
        specter)      _s=$((_s + 30)) ;;
        integritybox) _s=$((_s + 22)) ;;
        yurikey)      _s=$((_s + 18)) ;;
        alwaysstrong) _s=$((_s + 14)) ;;
        ddex)         _s=$((_s + 8)) ;;
        *)            _s=$((_s + 5)) ;;
    esac
    echo "$_s"
}

# --------------------------------------------------------------- check ------
# Evaluates the live keybox with all real checks (Java crypto verifier if
# present). Prints the evaluator's key=value lines. Returns 0 if healthy.
kb_check_current() {
    _kbp=$(kb_keybox_write_path)
    KB_CURRENT_KEYBOX="$_kbp"
    KB_CUR_SER=""
    if [ ! -s "$_kbp" ]; then
        echo "verdict=missing"
        echo "label=no keybox at $_kbp"
        return 1
    fi
    _ev=$(kb_eval_xml "$_kbp")
    printf '%s\n' "$_ev"
    KB_CUR_SER=$(printf '%s\n' "$_ev" | sed -n 's/^serial=//p')
    case "$_ev" in *"verdict=ok"*) return 0 ;; *) return 1 ;; esac
}

# Healthy = verdict ok AND not expiring within 24h
kb_current_healthy() {
    _ev=$(kb_check_current 2>/dev/null)
    _v=$(printf '%s\n' "$_ev" | sed -n 's/^verdict=//p')
    _d=$(printf '%s\n' "$_ev" | sed -n 's/^days_left=//p')
    case "$_d" in ''|*[!0-9]*) _d=0;; esac
    [ "$_v" = "ok" ] && [ "$_d" -ge 1 ] && return 0
    return 1
}

# ------------------------------------------------------------ candidates ----
# Download one candidate URL (raw bytes), decode to XML, evaluate it.
# Echoes a single result line:
#   "OK|score|source|label|url|days|serial|xmlfile"
#   "NO|0|source|label|url|<reason>|"
kb_try_candidate() { # source|label|url|hint
    _src="$1"; _lab="$2"; _url="$3"; _hint="$4"
    _raw="$KB_TMP/cand.$$.raw"
    _xml="$KB_TMP/cand.$$.xml"
    rm -f "$_raw" "$_xml"

    if ! kb_dl "$_url" "$_raw" 25; then
        echo "NO|0|$_src|$_lab|$_url|download failed|"
        return 1
    fi
    # sanity: reject HTML error pages early
    if head -c 200 "$_raw" 2>/dev/null | grep -qi "<!doctype html\|<html"; then
        rm -f "$_raw"
        echo "NO|0|$_src|$_lab|$_url|HTML page, not a keybox|"
        return 1
    fi
    if ! kb_decode "$_raw" "$_xml"; then
        rm -f "$_raw" "$_xml"
        echo "NO|0|$_src|$_lab|$_url|decode failed|"
        return 1
    fi
    rm -f "$_raw"

    # catalog-side hints for this source (shadow-ban awareness): the hint from
    # the source builder is authoritative; otherwise consult the catalog.
    if [ -z "$_hint" ] && [ -s "$KB_CACHE/catalog.json" ]; then
        _h=$(kb_catalog_lookup "$(kb_eval_xml "$_xml" 2>/dev/null | sed -n 's/^serial=//p')" 2>/dev/null)
        case "$_h" in
            *softbanned=1*) _hint="softbanned=1" ;;
            *revoked=1*) _hint="revoked=1" ;;
        esac
    fi
    _ev=$(kb_eval_xml "$_xml" "$_hint" 2>/dev/null)
    _v=$(printf '%s\n' "$_ev" | sed -n 's/^verdict=//p')
    _vl=$(printf '%s\n' "$_ev" | sed -n 's/^label=//p')
    _d=$(printf '%s\n' "$_ev" | sed -n 's/^days_left=//p')
    _ser=$(printf '%s\n' "$_ev" | sed -n 's/^serial=//p')
    _rootp=$(printf '%s\n' "$_ev" | sed -n 's/^root_pinned=//p')
    case "$_d" in ''|*[!0-9]*) _d=0;; esac

    if [ "$_v" != "ok" ]; then
        rm -f "$_xml"
        echo "NO|0|$_src|$_lab|$_url|$_vl|$_ser"
        return 1
    fi

    # never pick the keybox we already have (same leaf serial); the serial is
    # cached by kb_check_current so it is evaluated at most once per run
    _cur_ser="${KB_CUR_SER:-}"
    if [ -z "$_cur_ser" ]; then
        if [ -z "${KB_CURRENT_KEYBOX:-}" ]; then KB_CURRENT_KEYBOX=$(kb_keybox_write_path); fi
        if [ -s "$KB_CURRENT_KEYBOX" ]; then
            _cur_ser=$(kb_eval_xml "$KB_CURRENT_KEYBOX" 2>/dev/null | sed -n 's/^serial=//p')
        fi
    fi
    if [ -n "$_cur_ser" ] && [ "$_ser" = "$_cur_ser" ]; then
        rm -f "$_xml"
        echo "NO|0|$_src|$_lab|$_url|same key as current|$_ser"
        return 1
    fi

    # keep the decoded candidate for the installer (unique per leaf serial so
    # later candidates can never overwrite an earlier better one)
    _keep="$KB_TMP/ok_${_ser}.xml"
    cp -f "$_xml" "$_keep" 2>/dev/null || { rm -f "$_xml"; echo "NO|0|$_src|$_lab|$_url|tmp write failed|"; return 1; }
    rm -f "$_xml"
    _sc=$(kb_score "$_d" "$_src")
    echo "OK|$_sc|$_src|$_lab|$_url|$_d|$_ser|$_keep"
    return 0
}

# --------------------------------------------------------- find & install ---
# kb_find_best → downloads + evaluates candidates from enabled sources,
# installs the best-scoring valid one. Stops early once a strong candidate
# with a comfortable lifetime is found (avoid hammering every endpoint).
#   $1 = "quiet" to suppress console output
kb_find_best() { # [quiet]
    _quiet="${1:-}"
    kb_cfg_defaults
    kb_mkdirs
    _say() { [ "$_quiet" = "quiet" ] || echo "$@"; }

    kb_crl_refresh
    kb_roots_refresh
    kb_catalog_refresh

    _cands=$(kb_build_candidates)
    if [ -z "$_cands" ]; then _say "! no sources enabled"; return 1; fi

    _best_score=0; _best_out=""
    _results="$KB_DATA/last_candidates"
    : > "$_results"

    printf '%s\n' "$_cands" | while IFS='|' read -r _src _lab _url _hint; do
        [ -n "$_url" ] || continue
        _line=$(kb_try_candidate "$_src" "$_lab" "$_url" "$_hint")
        printf '%s\n' "$_line" >> "$_results"
    done

    # choose the best OK line
    _best=$(awk -F'|' '$1=="OK" && $2+0 > best { best = $2+0; line = $0 } END { print line }' "$_results" 2>/dev/null)
    if [ -z "$_best" ]; then
        _say "! no valid keybox found in any enabled source"
        return 1
    fi
    _bsrc=$(printf '%s' "$_best" | cut -d'|' -f3)
    _blab=$(printf '%s' "$_best" | cut -d'|' -f4)
    _burl=$(printf '%s' "$_best" | cut -d'|' -f5)
    _bdays=$(printf '%s' "$_best" | cut -d'|' -f6)
    _bser=$(printf '%s' "$_best" | cut -d'|' -f7)
    _bxml=$(printf '%s' "$_best" | cut -d'|' -f8)

    if [ ! -s "$_bxml" ]; then _say "! candidate file lost"; return 1; fi

    # install
    if kb_install_keybox "$_bxml" "$_bsrc" "$_blab" "$_bser" "$_bdays"; then
        _say "✓ installed keybox from $_bsrc ($_blab) — valid ${_bdays}d, serial ${_bser}"
        rm -f "$KB_TMP"/ok_*.xml 2>/dev/null
        return 0
    fi
    _say "! install failed"
    return 1
}

# -------------------------------------------------------------- install -----
kb_install_keybox() { # xmlfile source label serial days
    _xml="$1"; _src="$2"; _lab="$3"; _ser="$4"; _days="$5"
    _dest=$(kb_keybox_write_path)
    mkdir -p "${_dest%/*}" 2>/dev/null

    # keep a backup of the current keybox before overwriting it
    if [ -s "$_dest" ] && [ "$(kb_cfg_get custom_keybox 0)" != "1" ]; then
        _ts=$(date '+%Y%m%d_%H%M%S' 2>/dev/null || echo 0)
        cp -f "$_dest" "$KB_BACKUP/keybox_$_ts.xml" 2>/dev/null
        # rotate: keep the 10 most recent backups
        ls -1t "$KB_BACKUP"/keybox_*.xml 2>/dev/null | tail -n +11 | while read -r _old; do rm -f "$_old"; done
    fi

    # atomic replace
    cp -f "$_xml" "$_dest.tmp" 2>/dev/null && mv -f "$_dest.tmp" "$_dest" 2>/dev/null
    chmod 600 "$_dest" 2>/dev/null
    [ -s "$_dest" ] || return 1

    kb_state_set keybox_source "$_src"
    kb_state_set keybox_label "$_lab"
    kb_state_set keybox_serial "$_ser"
    kb_state_set keybox_installed "$(kb_now)"
    kb_state_set keybox_days "$_days"

    # Tell the attestation engine the keybox changed ------------------------
    kb_tell_engine

    # Restart DroidGuard + Play Store so the new keybox takes effect ---------
    kb_kill_pi

    kb_log "installed keybox from $_src ($_lab) serial=$_ser days=$_days"
    [ "$(kb_cfg_get notify 0)" = "1" ] && kb_notify "KeyBox updated" "New keybox from $_lab ($_days d left)"
    return 0
}

kb_tell_engine() {
    kb_detect_engine >/dev/null
    case "$KB_ENGINE" in
        # JingMatrix TEESimulator watches /data/adb/teesim for config.json
        # changes and re-reads the keybox on every push.
        teesim)
            if [ -f "$TEESIM_DIR/config.json" ]; then
                touch "$TEESIM_DIR/config.json" 2>/dev/null
            else
                touch "$TS_DIR/keybox.xml" 2>/dev/null
            fi
            ;;
        omk)
            # OMK daemons watch a restart flag; touch it so they reload keymint.
            mkdir -p "$OMK_STATE" 2>/dev/null
            touch "$OMK_STATE/restart.keymint" 2>/dev/null
            ;;
        trickystore|tsoss|teesim-rs)
            # these engines watch their directory / reload on next attestation;
            # recreate the file so inotify sees a write event
            _kbp=$(kb_keybox_path); [ -f "$_kbp" ] && touch "$_kbp" 2>/dev/null
            ;;
        bundled)
            # bundled TEESimulator-RS watches its config dir (KeyBox's private
            # dir) via FileObserver CLOSE_WRITE/MOVED_TO/DELETE and invalidates
            # its keybox cache by itself. Touch the file for engines that need
            # a write event, and make sure the daemon is alive.
            _kbp=$(kb_keybox_path)
            [ -f "$_kbp" ] && touch "$_kbp" 2>/dev/null
            kb_bundled_ensure 2>/dev/null
            ;;
        *) : ;;
    esac
    return 0
}

# Force-stop DroidGuard / Play Store so the next PI call picks up the new keybox.
kb_kill_pi() {
    for _p in com.google.android.gms.unstable com.google.android.gms com.android.vending; do
        am force-stop "$_p" >/dev/null 2>&1
        am kill "$_p" >/dev/null 2>&1
    done
    # fallback: kill lingering processes the framework call missed (Android 15+/17)
    for _n in com.google.android.gms.unstable com.google.android.gms.persistent com.android.vending; do
        for _pid in $(pidof "$_n" 2>/dev/null); do kill -9 "$_pid" 2>/dev/null; done
    done
    return 0
}

# ---------------------------------------------------------------- repair ----
# kb_repair: full check + replace when unhealthy. Used by the daemon and the
# Action button. Returns 0 when healthy at the end.
kb_repair() { # [force]
    _force="${1:-0}"
    kb_cfg_defaults
    kb_mkdirs

    _ev=$(kb_check_current 2>/dev/null)
    _v=$(printf '%s\n' "$_ev" | sed -n 's/^verdict=//p')
    _vl=$(printf '%s\n' "$_ev" | sed -n 's/^label=//p')
    _d=$(printf '%s\n' "$_ev" | sed -n 's/^days_left=//p')
    case "$_d" in ''|*[!0-9]*) _d=0;; esac
    KB_CUR_SER=$(printf '%s\n' "$_ev" | sed -n 's/^serial=//p')
    kb_state_set last_check "$(kb_now)"

    if [ "$_v" = "ok" ] && [ "$_d" -ge 1 ]; then
        kb_log "check ok: keybox healthy (${_d}d left)"
        return 0
    fi

    kb_log "check failed: verdict=$_v ($_vl); reason=$_vl"
    if [ "$(kb_cfg_get auto_update 1)" != "1" ] && [ "$_force" != "force" ]; then
        kb_log "auto_update=0 — not replacing"
        return 1
    fi
    if [ "$(kb_cfg_get custom_keybox 0)" = "1" ]; then
        kb_log "custom_keybox=1 — not replacing"
        return 1
    fi

    kb_find_best
}

# kb_repair_all [force] — full repair: keybox half + fingerprint half.
# The Action button and WebUI "Update now" call this: STRONG needs both.
kb_repair_all() {
    _force="${1:-0}"
    kb_cfg_defaults
    kb_mkdirs
    kb_conflict_scan >/dev/null 2>&1
    kb_tee_seed >/dev/null 2>&1

    _rc=0
    kb_repair "$_force" || _rc=1
    kb_pif_repair "$_force" || _rc=1
    kb_status_eval
    kb_status_write_desc
    return $_rc
}

# ----------------------------------------------------------------- notify ---
# Post a notification only when the status actually changed (no spam).
kb_notify_status_change() {
    [ "$(kb_cfg_get notify 0)" = "1" ] || return 0
    _prev=$(kb_state_get last_notified_status "")
    _cur="$ST_LEVEL"
    [ "$_cur" = "$_prev" ] && return 0
    kb_state_set last_notified_status "$_cur"
    case "$_cur" in
        STRONG) _t="KeyBox: STRONG 🟢🟢🟢" ;;
        DEVICE) _t="KeyBox: DEVICE 🟢🟢🔴" ;;
        BASIC)  _t="KeyBox: BASIC 🟢🔴🔴" ;;
        *)      _t="KeyBox: integrity failing 🔴🔴🔴" ;;
    esac
    kb_notify "$_t" "Engine ${ST_ENGINE_NAME:-none} · keybox ${ST_LABEL:-unknown}"
    return 0
}
