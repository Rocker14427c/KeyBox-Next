#!/system/bin/sh
# KeyBox — attestation engine detection + integrity status evaluation.
# Author: Rocker14427c 😋   v0.2.1
#
# v0.2.1 bundles TEESimulator-RS inside this module ("bundled" engine) and a
# byte-patched PlayIntegrityFork for the build/property spoof, so KeyBox works
# without any external module. If an external TrickyStore-class engine
# (TrickyStore / TrickyStoreOSS / TEESimulator-RS / TEESimulator-JM / Oh My
# Keymint) is installed and active, that one is used instead — two engines
# would fight over keystore2.
#
# Honest status model (what can actually be known on-device):
#
#   dot 1 — BASIC   : keybox pair usable at all? Real HARDWARE-attested keybox
#                     present, chain valid, not revoked (+ PIF as fallback
#                     when no keybox is present).
#   dot 2 — DEVICE  : keybox good + engine present (and alive where liveness
#                     is observable) + GMS targeted + PIF fingerprint valid.
#   dot 3 — STRONG  : all of the above + keybox from a Google hardware root +
#                     (android 13+) security patch within the last year +
#                     fingerprint fresh + TEE patch level == fingerprint patch.
#
# Why this is truthful: we do NOT claim to have queried Google's Play Integrity
# server (that needs the Play Integrity API secret of an app we don't own).
# Instead every dot is backed by an independently verifiable fact.

KB_GMS_PKGS="com.google.android.gms com.android.vending com.google.android.gsf"

# ------------------------------------------------------------------ helpers ---
kb_tee_cfg() { [ -n "$KB_TEE_CFG" ] && echo "$KB_TEE_CFG" || echo "$KB_DATA"; }

# Is an external module dir active (present and not disabled/removed)?
kb_mod_active() { [ -d "$1" ] && [ ! -f "$1/disable" ] && [ ! -f "$1/remove" ]; }

# ----------------------------------------------------------------- engines ---
# Is the bundled engine payload usable? (dex + daemon + at least one native ABI)
kb_bundled_present() {
    [ -f "$KB_MOD/tee_classes.dex" ] && [ -f "$KB_MOD/daemon" ] || return 1
    [ -f "$KB_MOD/libTEESimulator.so" ] || [ -f "$KB_MOD/inject" ] || return 1
    return 0
}

# kb_detect_engine → prints engine id; sets KB_ENGINE, KB_ENGINE_NAME,
# KB_ENGINE_RUN (0|1|2: 2 = cannot observe, injected into keystore2),
# KB_ENGINE_DIR, KB_ENGINE_MOD (module id).
#
# Precedence: the BUNDLED engine wins whenever its payload is present (KeyBox
# is all-in-one; the conflict shield disables any external engine so two
# keystore interceptors never fight). If config use_bundled=0, or the payload
# is missing (e.g. a stripped build), an installed external engine is used.
kb_detect_engine() {
    _eng="none"; _run=0; _dir=""; _name="none"; _mod=""
    kb_cfg_defaults 2>/dev/null

    if [ "$(kb_cfg_get use_bundled 1)" = "1" ] && kb_bundled_present; then
        _eng="bundled"; _name="TEESimulator-RS (bundled)"; _dir="$KB_MOD"; _mod=keybox
        kb_bundled_alive && _run=1
        KB_ENGINE="$_eng"; KB_ENGINE_NAME="$_name"; KB_ENGINE_RUN="$_run"
        KB_ENGINE_DIR="$_dir"; KB_ENGINE_MOD="$_mod"
        echo "$_eng"
        return 0
    fi

    # ---- external engines (fallback) --------------------------------------
    if kb_mod_active "$MODS_DIR/tricky_store"; then
        _dir="$MODS_DIR/tricky_store"; _mod=tricky_store
        if grep -qaE "TEESimulator|tee_classes" "$_dir/module.prop" 2>/dev/null || [ -f "$_dir/tee_classes.dex" ] \
           || { [ -f "$_dir/daemon" ] && grep -qa "TEESimulator" "$_dir/daemon" 2>/dev/null; }; then
            _eng="teesim-rs"; _name="TEESimulator-RS"
            pidof TEESimulator >/dev/null 2>&1 && _run=1
        elif [ -f "$_dir/libTrickyStoreOSS.so" ] || grep -qi "Tricky Store OSS" "$_dir/module.prop" 2>/dev/null; then
            _eng="tsoss"; _name="TrickyStoreOSS"
            # injected into keystore2 — no process of its own; liveness unobservable
            _run=2
        else
            _eng="trickystore"; _name="TrickyStore"; _run=2
        fi
    fi
    if [ "$_eng" = "none" ] && kb_mod_active "$MODS_DIR/teesim"; then
        _eng="teesim"; _name="TEESimulator (JingMatrix)"; _dir="$MODS_DIR/teesim"; _mod=teesim
        { pidof teesim >/dev/null 2>&1 || pgrep -f 'org.matrix.teesim.App' >/dev/null 2>&1; } && _run=1
    fi
    if [ "$_eng" = "none" ] && { kb_mod_active "$MODS_DIR/oh_my_keymint" || { [ -f "$OMK_STATE/restart.keymint" ] && [ -d "$OMK_DIR" ]; }; }; then
        _eng="omk"; _name="Oh My Keymint"; _dir="$MODS_DIR/oh_my_keymint"; _mod=oh_my_keymint
        pidof keymint >/dev/null 2>&1 && _run=1
        [ -d "$OMK_DIR" ] || _run=0
    fi

    KB_ENGINE="$_eng"; KB_ENGINE_NAME="$_name"; KB_ENGINE_RUN="$_run"
    KB_ENGINE_DIR="$_dir"; KB_ENGINE_MOD="$_mod"
    echo "$_eng"
}

# Is the bundled TEESimulator-RS daemon alive?
#   app_process --nice-name=TEESimulator wipes its argv block in memory
#   (AndroidRuntime::setArgv0 memsets it), so /proc/<pid>/cmdline reads just
#   "TEESimulator" and can NOT be used to tell our daemon from any other.
#   What does survive is the mmapped classpath dex: our process maps
#   <moddir>/tee_classes.dex, an external engine maps its own classes.dex.
kb_bundled_alive() {
    _pids=$(pidof TEESimulator 2>/dev/null)
    [ -n "$_pids" ] || return 1
    _maps_ok=1
    for _bp in $_pids; do
        # 1. cmdline (harness, and any launcher that did not wipe argv)
        case "$(tr '\0' ' ' < "/proc/$_bp/cmdline" 2>/dev/null)" in
            *"$KB_MOD/tee_classes.dex"*) return 0 ;;
        esac
        if [ -r "/proc/$_bp/maps" ]; then
            # 2. the classpath dex or its ART oat cache is mapped
            grep -qa "tee_classes" "/proc/$_bp/maps" 2>/dev/null && return 0
            #    or the native cert generator we seeded into the private dir
            [ -n "${KB_TEE_CFG:-}" ] && grep -qa "${KB_TEE_CFG}/libcertgen.so" "/proc/$_bp/maps" 2>/dev/null && return 0
        else
            _maps_ok=0
        fi
        # 3. the supervisor launches the daemon from the module dir (cwd)
        _cwd=$(readlink "/proc/$_bp/cwd" 2>/dev/null)
        [ -n "$_cwd" ] && [ "$_cwd" = "$KB_MOD" ] && return 0
    done
    # 4. hardened kernel: /proc/<pid>/maps unreadable AND cwd hidden. In bundled
    #    mode the conflict shield has disabled external engines, so a
    #    TEESimulator process can only be ours. (Only used when maps was not
    #    readable at all — never just because the check failed to match.)
    if [ "$_maps_ok" = "0" ] && [ "$(kb_cfg_get use_bundled 1)" = "1" ]; then
        for _m in tricky_store teesim oh_my_keymint; do
            kb_mod_active "$MODS_DIR/$_m" && return 1
        done
        return 0
    fi
    return 1
}

# Where does the active engine read its keybox from? echoes path
kb_keybox_path() {
    kb_detect_engine >/dev/null
    case "$KB_ENGINE" in
        teesim) echo "$TEESIM_DIR/keybox.xml" ;;
        omk) echo "$OMK_DIR/keybox.xml" ;;
        bundled) echo "$(kb_tee_cfg)/keybox.xml" ;;
        *) echo "$TS_DIR/keybox.xml" ;;
    esac
}

# Sensible default keybox path for writing (engine-aware; falls back to TS dir)
kb_keybox_write_path() { kb_keybox_path; }

# Which target.txt does the active engine read? echoes path (may be empty)
kb_target_file() {
    kb_detect_engine >/dev/null
    case "$KB_ENGINE" in
        teesim) echo "$TEESIM_DIR/target.txt" ;;
        omk) echo "" ;;
        bundled) echo "$(kb_tee_cfg)/target.txt" ;;
        *) echo "$TS_DIR/target.txt" ;;
    esac
}

# Is the engine usable? (running or unobservable-but-present)
kb_engine_up() { # echoes 0 if engine is usable
    kb_detect_engine >/dev/null
    case "$KB_ENGINE_RUN" in
        1) return 0 ;;
        2) return 0 ;;   # injected engines — cannot observe, presence only
        *) return 1 ;;
    esac
}

# ------------------------------------------------------------------ bundled ---
# Seed the bundled engine's private config directory. Safe to call repeatedly.
#   $KB_TEE_CFG (0700)   keybox.xml · target.txt · security_patch.txt · hbk
kb_tee_seed() {
    _cfg=$(kb_tee_cfg)
    mkdir -p "$_cfg" 2>/dev/null
    chmod 700 "$_cfg" 2>/dev/null
    kb_cfg_defaults

    # keybox: keep an existing one; else migrate an external engine's current
    # keybox (so a user switching from TrickyStore keeps their key); else the
    # bundled AOSP software seed (BASIC only — the daemon replaces it).
    if [ ! -s "$_cfg/keybox.xml" ]; then
        if [ -s "$TS_DIR/keybox.xml" ] && kb_is_xml "$TS_DIR/keybox.xml"; then
            cp -f "$TS_DIR/keybox.xml" "$_cfg/keybox.xml" 2>/dev/null
            kb_log "seeded bundled keybox from external engine"
        elif [ -s "$KB_MOD/tee/keybox.xml" ]; then
            cp -f "$KB_MOD/tee/keybox.xml" "$_cfg/keybox.xml" 2>/dev/null
        fi
        [ -s "$_cfg/keybox.xml" ] && chmod 600 "$_cfg/keybox.xml" 2>/dev/null
    fi

    if [ ! -s "$_cfg/target.txt" ] && [ -s "$KB_MOD/tee/target.txt" ]; then
        cp -f "$KB_MOD/tee/target.txt" "$_cfg/target.txt" 2>/dev/null
        chmod 600 "$_cfg/target.txt" 2>/dev/null
    fi

    if [ ! -s "$_cfg/security_patch.txt" ]; then
        _sp=$(kb_pif_patch 2>/dev/null)
        if [ -n "$_sp" ]; then
            kb_tee_write_patch "$_sp"
        else
            printf 'system=prop\n' > "$_cfg/security_patch.txt" 2>/dev/null
            chmod 600 "$_cfg/security_patch.txt" 2>/dev/null
        fi
    fi

    if [ ! -f "$_cfg/hbk" ]; then
        head -c 32 /dev/random > "$_cfg/hbk" 2>/dev/null || \
            head -c 32 /dev/urandom > "$_cfg/hbk" 2>/dev/null
        chmod 600 "$_cfg/hbk" 2>/dev/null
    fi

    # The bundled engine's dex is byte-patched to load its native cert generator
    # from this private dir (so nothing lives in /data/adb/modules/<id> paths it
    # does not own). Keep a copy here.
    if [ ! -f "$_cfg/libcertgen.so" ] && [ -f "$KB_MOD/libcertgen.so" ]; then
        cp -f "$KB_MOD/libcertgen.so" "$_cfg/libcertgen.so" 2>/dev/null
        chmod 755 "$_cfg/libcertgen.so" 2>/dev/null
    fi
    return 0
}

# Write security_patch.txt for the bundled engine so the TEE attestation
# carries the same patch level the fingerprint claims (system/vendor/boot).
kb_tee_write_patch() { # YYYY-MM-DD
    _cfg=$(kb_tee_cfg)
    mkdir -p "$_cfg" 2>/dev/null
    printf 'system=%s\nvendor=%s\nboot=%s\n' "$1" "$1" "$1" > "$_cfg/security_patch.txt" 2>/dev/null
    chmod 600 "$_cfg/security_patch.txt" 2>/dev/null
}

# Start the bundled engine if it is the active one and not yet alive.
kb_bundled_ensure() {
    [ -f "$KB_MOD/tee_classes.dex" ] && [ -f "$KB_MOD/daemon" ] || return 1
    kb_detect_engine >/dev/null
    [ "$KB_ENGINE" = "bundled" ] || return 1
    kb_tee_seed
    if kb_bundled_alive; then return 0; fi
    # a start was requested < 30 s ago — give the daemon time to come up before
    # spawning another one (concurrent WebUI/Action/daemon callers)
    _st=$(kb_state_get engine_start_ts 0)
    case "$_st" in ''|*[!0-9]*) _st=0;; esac
    _now=$(kb_now)
    if [ "$_st" -gt 0 ] && [ $(( _now - _st )) -lt 30 ] 2>/dev/null; then return 0; fi
    kb_state_set engine_start_ts "$_now"
    [ -f "$KB_MOD/supervisor" ] && chmod 755 "$KB_MOD/supervisor" 2>/dev/null
    [ -f "$KB_MOD/inject" ] && chmod 755 "$KB_MOD/inject" 2>/dev/null
    [ -f "$KB_MOD/daemon" ] && chmod 755 "$KB_MOD/daemon" 2>/dev/null
    [ -f "$KB_MOD/libTEESimulator.so" ] && chmod 755 "$KB_MOD/libTEESimulator.so" 2>/dev/null
    # stderr goes to a small file so a failed start is diagnosable (logcat is
    # not always reachable from a script)
    ( cd "$KB_MOD" 2>/dev/null && exec "$KB_MOD/supervisor" "$KB_MOD/daemon" "$KB_MOD" ) >/dev/null 2>"$KB_TMP/engine_start.err" &
    _spid=$!
    kb_log "bundled engine start requested (pid $_spid)"
    # quick probe: if nothing is alive 4 s later, record what the launcher said
    ( sleep 4
      kb_bundled_alive >/dev/null 2>&1 && exit 0
      _err=$(head -c 300 "$KB_TMP/engine_start.err" 2>/dev/null | tr '\n\r' '  ')
      kb_log "bundled engine not alive 4 s after start${_err:+ — $_err}"
    ) >/dev/null 2>&1 &
    return 0
}

# ------------------------------------------------------------------ PIF -----
# External PIF-family module present? (informational — the bundled Fork is
# what actually runs; external ones are disabled by the conflict shield)
kb_pif_detect() {
    for _d in "$MODS_DIR/playintegrityfix" "$MODS_DIR/playintegrityfork" "$MODS_DIR/playintegritynext"; do
        if kb_mod_active "$_d"; then echo "$_d"; return 0; fi
    done
    return 1
}

# ----------------------------------------------------------------- patch ----
kb_patch_dates() {
    KB_PATCH_SYS=$(getprop ro.build.version.security_patch 2>/dev/null)
    KB_PATCH_VEN=$(getprop ro.vendor.build.security_patch 2>/dev/null)
    : "${KB_PATCH_SYS:=unknown}"; : "${KB_PATCH_VEN:=unknown}"
}

kb_patch_to_epoch() { # YYYY-MM-DD → epoch (end of that day), 0 if bad
    awk -v s="$1" 'BEGIN{
        if (s !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) { print 0; exit }
        y=substr(s,1,4)+0; m=substr(s,6,2)+0; d=substr(s,9,2)+0
        yy=y; if (m<=2) yy--
        era=int((yy>=0?yy:yy-399)/400); yoe=yy-era*400
        doy=int((153*(m+(m>2?-3:9))+2)/5)+d-1
        days=era*146097+yoe*365+int(yoe/4)-int(yoe/100)+doy-719468
        print days*86400 + 86399
    }' 2>/dev/null
}

# 1 if the effective patch is within 400 days (Google: "last year").
# The effective patch is the one GMS/the attestation sees: the managed
# fingerprint's SECURITY_PATCH when present, else the device's own prop.
kb_patch_fresh() {
    kb_patch_dates
    _eff="$_KB_PATCH_EFF"
    if [ -z "$_eff" ] || [ "$_eff" = "unknown" ]; then
        _es=$(kb_patch_to_epoch "$KB_PATCH_SYS"); _ev=$(kb_patch_to_epoch "$KB_PATCH_VEN")
        _eff_ep="$_es"
        if [ "$_ev" -gt 0 ] 2>/dev/null && { [ "$_es" = "0" ] || [ "$_ev" -lt "$_es" ]; }; then _eff_ep="$_ev"; fi
    else
        _eff_ep=$(kb_patch_to_epoch "$_eff")
    fi
    [ "$_eff_ep" = "0" ] && return 0   # unknown → don't veto
    _age=$(( $(kb_now) - _eff_ep ))
    [ "$_age" -le $((400 * 86400)) ]
}

# ------------------------------------------------------------------ GMS -----
# `dumpsys package` takes seconds on-device, and the status snapshot is polled
# by the WebUI — so the version is cached in state (TTL 12 h, and the boot id
# resets it naturally through kb_state boot_id handling in service.sh).
kb_gms_version() {
    _gv=$(kb_state_get gms_version "")
    _gts=$(kb_state_get gms_version_ts 0)
    case "$_gts" in ''|*[!0-9]*) _gts=0;; esac
    _gn=$(kb_now)
    if [ -n "$_gv" ] && [ "$_gv" != "unknown" ] && [ $(( _gn - _gts )) -lt 43200 ] 2>/dev/null; then
        echo "$_gv"; return 0
    fi
    _v=""
    if command -v dumpsys >/dev/null 2>&1; then
        _v=$(dumpsys package com.google.android.gms 2>/dev/null | sed -n 's/.*versionName=\([^ ]*\).*/\1/p' | head -1)
        [ -z "$_v" ] && _v=$(dumpsys package com.google.android.gms 2>/dev/null | grep -m1 versionName | tr -d ' ' | sed 's/versionName=//')
    fi
    if [ -n "$_v" ]; then
        kb_state_set gms_version "$_v" 2>/dev/null
        kb_state_set gms_version_ts "$_gn" 2>/dev/null
        echo "$_v"; return 0
    fi
    echo "${_gv:-unknown}"
}

# A "targeted" package is one the attestation engine intercepts for.
kb_target_has() {
    kb_detect_engine >/dev/null
    _t=$(kb_target_file)
    if [ -n "$_t" ] && [ -s "$_t" ]; then
        grep -qE "^$(printf '%s' "$1" | sed 's/\./\\./g')[!?]?[[:space:]]*(#.*)?$" "$_t" 2>/dev/null && return 0
        return 1
    fi
    # engines without a readable target file intercept everything by default
    case "$KB_ENGINE" in
        teesim|omk) return 0 ;;
        *) return 1 ;;
    esac
}

# ===========================================================================
# kb_status_eval
#   Computes KEYBOX_VERDICT (from evaluator on live keybox), then the three
#   dots. Sets:
#     DOT1, DOT2, DOT3   ("good" | "bad")
#     ST_BASIC, ST_DEVICE, ST_STRONG  (1|0)
#     ST_ENGINE, ST_ENGINE_RUN, ST_ENGINE_NAME, ST_ENGINE_UP
#     ST_KEYBOX, ST_KEYBOX_LABEL, ST_KEYBOX_DAYS, ST_KEYBOX_PATH
#     ST_PIF, ST_PATCH_SYS, ST_PATCH_VEN, ST_PATCH_FRESH, ST_GMS
#     ST_PIF_FP, ST_PIF_DEVICE, ST_PIF_PATCH, ST_PIF_DAYS, ST_PIF_SRC,
#     ST_PIF_ZYG, ST_PATCH_EFF, ST_PATCH_TEE, ST_PATCH_MATCH
#     ST_VERDICT, ST_LABEL, ST_SERIAL, ST_NOTE, ST_DOTS, ST_LEVEL
# ===========================================================================
kb_status_eval() {
    kb_cfg_defaults
    kb_detect_engine >/dev/null
    kb_patch_dates
    kb_pif_state >/dev/null 2>&1
    ST_ENGINE="$KB_ENGINE"; ST_ENGINE_RUN="$KB_ENGINE_RUN"; ST_ENGINE_NAME="$KB_ENGINE_NAME"
    ST_ENGINE_UP=0; kb_engine_up && ST_ENGINE_UP=1
    ST_GMS="$(kb_gms_version)"

    # ---- PIF (bundled PlayIntegrityFork + managed fingerprint) ------------
    ST_PIF="${PIF_OK:-0}"
    ST_PIF_FP="${PIF_FP:-}"; ST_PIF_DEVICE="${PIF_DEVICE:-}"; ST_PIF_PATCH="${PIF_PATCH:-}"
    ST_PIF_DAYS="${PIF_DAYS:-0}"; ST_PIF_SRC="${PIF_SRC:-}"; ST_PIF_ZYG="${PIF_ZYG:-2}"

    # ---- patch levels ------------------------------------------------------
    ST_PATCH_SYS="$KB_PATCH_SYS"; ST_PATCH_VEN="$KB_PATCH_VEN"
    _KB_PATCH_EFF="$ST_PIF_PATCH"
    ST_PATCH_EFF="$ST_PIF_PATCH"; [ -n "$ST_PATCH_EFF" ] || ST_PATCH_EFF="$KB_PATCH_SYS"
    ST_PATCH_FRESH=0; kb_patch_fresh && ST_PATCH_FRESH=1
    kb_pif_tee_patch >/dev/null 2>&1
    ST_PATCH_TEE="${PIF_TEE_PATCH:-}"
    ST_PATCH_MATCH=2
    if [ -n "$ST_PIF_PATCH" ] && [ -n "$ST_PATCH_TEE" ]; then
        if [ "$ST_PIF_PATCH" = "$ST_PATCH_TEE" ]; then ST_PATCH_MATCH=1; else ST_PATCH_MATCH=0; fi
    fi

    _kbp=$(kb_keybox_path)
    ST_KEYBOX_PATH="$_kbp"
    ST_VERDICT="missing"; ST_LABEL="no keybox"; ST_SERIAL=""; ST_KEYBOX_DAYS=0; ST_NOTE=""
    ST_KEYBOX_CHAIN=0; ST_KEYBOX_SIG=0; ST_KEYBOX_KM=3; ST_KEYBOX_SW=0; ST_KEYBOX_ROOTPIN=0; ST_KEYBOX_FALLBACK=0; ST_KEYBOX_EXP=0

    if [ -s "$_kbp" ]; then
        # cached: same inputs → same verdict; a changed keybox/CRL/pins/dex
        # re-evaluates automatically (see kb_eval_cached). The repair path
        # (kb_check_current) always evaluates live.
        _ev=$(kb_eval_cached "$_kbp" 2>/dev/null)
        ST_VERDICT=$(printf '%s\n' "$_ev" | sed -n 's/^verdict=//p')
        ST_LABEL=$(printf '%s\n' "$_ev" | sed -n 's/^label=//p')
        ST_SERIAL=$(printf '%s\n' "$_ev" | sed -n 's/^serial=//p')
        ST_KEYBOX_DAYS=$(printf '%s\n' "$_ev" | sed -n 's/^days_left=//p')
        ST_KEYBOX_CHAIN=$(printf '%s\n' "$_ev" | sed -n 's/^chain=//p')
        ST_KEYBOX_SIG=$(printf '%s\n' "$_ev" | sed -n 's/^sig=//p')
        ST_KEYBOX_KM=$(printf '%s\n' "$_ev" | sed -n 's/^kmatch=//p')
        ST_KEYBOX_SW=$(printf '%s\n' "$_ev" | sed -n 's/^sw=//p')
        ST_KEYBOX_ROOTPIN=$(printf '%s\n' "$_ev" | sed -n 's/^root_pinned=//p')
        ST_KEYBOX_FALLBACK=$(printf '%s\n' "$_ev" | sed -n 's/^fallback=//p')
        ST_KEYBOX_EXP=$(printf '%s\n' "$_ev" | sed -n 's/^not_after=//p')
        case "${ST_KEYBOX_DAYS:-}" in ''|*[!0-9]*) ST_KEYBOX_DAYS=0;; esac
    fi

    _kbok=0
    [ "$ST_VERDICT" = "ok" ] && _kbok=1

    # ---- dot 1: BASIC ------------------------------------------------------
    ST_BASIC=0
    [ "$_kbok" = "1" ] && ST_BASIC=1
    if [ "$_kbok" = "0" ] && [ "$ST_VERDICT" = "missing" ] && [ "$ST_PIF" = "1" ]; then
        ST_BASIC=1; ST_NOTE="no keybox: relying on PIF (BASIC only)"
    fi

    # ---- dot 2: DEVICE -----------------------------------------------------
    ST_DEVICE=0
    if [ "$_kbok" = "1" ] && [ "$ST_ENGINE" != "none" ] && [ "$ST_ENGINE_UP" = "1" ]; then
        ST_DEVICE=1
        if [ "$ST_ENGINE_RUN" = "0" ]; then ST_DEVICE=0; ST_NOTE="engine present but not running"; fi
        if ! kb_target_has com.google.android.gms; then ST_DEVICE=0; ST_NOTE="engine not targeting com.google.android.gms"; fi
        if [ "$ST_PIF" != "1" ]; then ST_DEVICE=0; ST_NOTE="no valid Play Integrity fingerprint"
        elif [ "$ST_PIF_ZYG" = "0" ]; then ST_DEVICE=0; ST_NOTE="no Zygisk provider — the bundled fingerprint hook cannot load"; fi
    fi
    [ "$ST_VERDICT" = "aosp" ] && { ST_DEVICE=0; ST_BASIC=1; ST_NOTE="AOSP sw keybox (BASIC only)"; }

    # ---- dot 3: STRONG -----------------------------------------------------
    ST_STRONG=0
    if [ "$ST_DEVICE" = "1" ] && [ "$ST_KEYBOX_ROOTPIN" = "1" ] && [ "$ST_KEYBOX_SW" != "1" ] \
       && [ "$ST_PATCH_FRESH" = "1" ] && [ "${ST_KEYBOX_DAYS:-0}" -ge 1 ] 2>/dev/null \
       && [ "${ST_PIF_DAYS:-0}" -ge 1 ] 2>/dev/null && [ "$ST_PIF_ZYG" != "0" ] \
       && [ "$ST_PATCH_MATCH" != "0" ]; then
        ST_STRONG=1
    fi
    if [ "$ST_DEVICE" = "1" ] && [ "$ST_STRONG" = "0" ] && [ -z "$ST_NOTE" ]; then
        if [ "$ST_PATCH_FRESH" != "1" ]; then ST_NOTE="security patch older than 1 year"
        elif [ "${ST_KEYBOX_DAYS:-0}" -lt 1 ] 2>/dev/null; then ST_NOTE="keybox expiring today"
        elif [ "${ST_PIF_DAYS:-0}" -lt 1 ] 2>/dev/null; then ST_NOTE="fingerprint expired — waiting for refresh"
        elif [ "$ST_PATCH_MATCH" = "0" ]; then ST_NOTE="TEE patch level (${ST_PATCH_TEE}) differs from fingerprint patch (${ST_PIF_PATCH})"
        fi
    fi

    DOT1="bad"; DOT2="bad"; DOT3="bad"
    [ "$ST_BASIC" = "1" ] && DOT1="good"
    [ "$ST_DEVICE" = "1" ] && DOT2="good"
    [ "$ST_STRONG" = "1" ] && DOT3="good"

    [ "$DOT1" = "good" ] && _d1="🟢" || _d1="🔴"
    [ "$DOT2" = "good" ] && _d2="🟢" || _d2="🔴"
    [ "$DOT3" = "good" ] && _d3="🟢" || _d3="🔴"
    ST_DOTS="${_d1}${_d2}${_d3}"
    if [ "$ST_STRONG" = "1" ]; then ST_LEVEL="STRONG"
    elif [ "$ST_DEVICE" = "1" ]; then ST_LEVEL="DEVICE"
    elif [ "$ST_BASIC" = "1" ]; then ST_LEVEL="BASIC"
    else ST_LEVEL="FAIL"; fi
    return 0
}

# Write the indicator into module.prop:
#   "Status:- 🟢🟢🟢 🥳" when all three pass, else "Status:- 🟢🔴🔴"
#   1st = BASIC · 2nd = DEVICE · 3rd = STRONG   (🟢 pass / 🔴 fail)
kb_status_write_desc() {
    if [ "${ST_LEVEL:-FAIL}" = "STRONG" ]; then
        kb_write_desc "Status:- ${ST_DOTS} 🥳"
    else
        kb_write_desc "Status:- ${ST_DOTS}"
    fi
    # keep a JSON snapshot for the WebUI fast path (see ui.sh status)
    kb_status_json > "$KB_CACHE/status.json.tmp" 2>/dev/null && \
        { mv -f "$KB_CACHE/status.json.tmp" "$KB_CACHE/status.json" 2>/dev/null; chmod 600 "$KB_CACHE/status.json" 2>/dev/null; }
    return 0
}

# JSON snapshot for the WebUI (single-quote-safe, no jq needed)
kb_status_json() {
    _j() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\n\r')"; }
    printf '{"basic":%s,"device":%s,"strong":%s,"dots":%s,"level":%s,"verdict":%s,"label":%s,"serial":%s,"days_left":%s,' \
        "$ST_BASIC" "$ST_DEVICE" "$ST_STRONG" "$(_j "$ST_DOTS")" "$(_j "$ST_LEVEL")" "$(_j "$ST_VERDICT")" "$(_j "$ST_LABEL")" "$(_j "$ST_SERIAL")" "${ST_KEYBOX_DAYS:-0}"
    printf '"engine":%s,"engine_run":%s,"engine_name":%s,"keybox_path":%s,"keybox_chain":%s,"keybox_sig":%s,"keybox_kmatch":%s,"keybox_sw":%s,"keybox_rootpin":%s,"keybox_fallback":%s,"pif":%s,"patch_sys":%s,"patch_ven":%s,"patch_fresh":%s,"gms":%s,"note":%s,' \
        "$(_j "$ST_ENGINE")" "${ST_ENGINE_RUN:-0}" "$(_j "$ST_ENGINE_NAME")" "$(_j "$ST_KEYBOX_PATH")" "${ST_KEYBOX_CHAIN:-0}" "${ST_KEYBOX_SIG:-0}" "${ST_KEYBOX_KM:-3}" "${ST_KEYBOX_SW:-0}" "${ST_KEYBOX_ROOTPIN:-0}" "${ST_KEYBOX_FALLBACK:-0}" "${ST_PIF:-0}" "$(_j "$ST_PATCH_SYS")" "$(_j "$ST_PATCH_VEN")" "${ST_PATCH_FRESH:-0}" "$(_j "$ST_GMS")" "$(_j "$ST_NOTE")"
    printf '"pif_fp":%s,"pif_device":%s,"pif_patch":%s,"pif_days":%s,"pif_source":%s,"pif_zygisk":%s,"patch_eff":%s,"patch_tee":%s,"patch_match":%s,"bundled":%s}\n' \
        "$(_j "${ST_PIF_FP:-}")" "$(_j "${ST_PIF_DEVICE:-}")" "$(_j "${ST_PIF_PATCH:-}")" "${ST_PIF_DAYS:-0}" "$(_j "${ST_PIF_SRC:-}")" "${ST_PIF_ZYG:-2}" "$(_j "${ST_PATCH_EFF:-}")" "$(_j "${ST_PATCH_TEE:-}")" "${ST_PATCH_MATCH:-2}" "$([ "${ST_ENGINE:-}" = "bundled" ] && echo 1 || echo 0)"
}
