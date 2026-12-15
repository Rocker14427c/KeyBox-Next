#!/system/bin/sh
# KeyBox — Play Integrity fingerprint (PIF) subsystem.
# Author: Rocker14427c 😋   v0.2.0
#
# The bundled PlayIntegrityFork (zygisk) hooks GMS DroidGuard + Play Store and
# spoofs Build fields + system properties from custom.pif.prop in this module
# dir. Which fingerprint is *currently passing* changes over time (Google bans
# public prints and rotates the Android Canary); so KeyBox treats the PIF
# config exactly like the keybox: verify, and when stale/expired/unproven,
# fetch a fresh passing candidate from live sources, score it, install it,
# restart GMS, and roll back if it does not take.
#
# Model:
#   PIF file      : $KB_MOD/custom.pif.prop   (highest precedence in PIFork v19)
#   Sources       : canary-miner devices/*.pif.prop  (Google Canary builds)
#                   Integrity-Box meow.prop          (Pixel 11 / cubs beta)
#   Selection     : never beta-print unless nothing else; prefer known-passing
#                   families (bluejay = Pixel 6a; cubs/felix/tangorpro are the
#                   other prints that still pass STRONG at the time of writing);
#                   within a family prefer the freshest release.
#   Health        : fp parse ok + SECURITY_PATCH parse + estimated expiry
#                   (from the prop's own "# Estimated Expiry:" comment, else
#                   release+42 days) is in the future + fields non-empty +
#                   GMS/Wallet-esque canonical `google/<product>/<device>:...`
#                   fingerprint shape.
#   TEE sync      : security_patch.txt in the engine config dir is set to the
#                   fingerprint's SECURITY_PATCH so the attestation patch
#                   level matches the Build patch level (mismatch → DEVICE).
#   Rollback      : previous custom.pif.prop is kept in $KB_BACKUP; if the
#                   new one fails validation it is restored.

KB_PIF_CANARY_BASE="https://raw.githubusercontent.com/Vagelis1608/get_the_canary_miner/main/devices"
KB_PIF_CANARY_MIRROR="https://cdn.jsdelivr.net/gh/Vagelis1608/get_the_canary_miner@main/devices"
KB_PIF_CANARY_LIST="https://data.jsdelivr.com/v1/packages/gh/Vagelis1608/get_the_canary_miner@main?structure=flat"
KB_PIF_MEOW_URL="https://github.com/MeowDump/Integrity-Box/releases/download/archive/meow.prop"

# Known device families + rough drop order (probe preference). bluejay is the
# one PIFork's own notes keep calling out as passing STRONG with a keybox;
# cubs is Pixel 11 (what Integrity-Box ships); felix/tangorpro are the other
# Canary prints PIFork v19 calls out. Ordering only breaks ties — the prop's
# own expiry decides first.
KB_PIF_FAMILIES="bluejay cubs felix tangorpro husky shiba akita tokay caiman komodo comet tegu frankel blazer mustang rango panther cheetah lynx oriole raven stallion grizzly kodiak yogi"

kb_pif_file() { echo "$KB_MOD/custom.pif.prop"; }

# SECURITY_PATCH of the active fingerprint (YYYY-MM-DD), "" when none.
kb_pif_patch() {
    _pf=$(kb_pif_file)
    if [ -s "$_pf" ]; then
        _pp=$(kb_pif_get "$_pf" SECURITY_PATCH)
        [ -n "$_pp" ] && { echo "$_pp"; return 0; }
    fi
    _ps=$(kb_state_get pif_patch "" 2>/dev/null)
    [ -n "$_ps" ] && echo "$_ps"
    return 0
}

# ------------------------------------------------------------------ parse ----
# kb_pif_get FILE KEY → value (first match, comments/space stripped)
kb_pif_get() {
    [ -s "$1" ] || return 1
    _pv=$(grep -m1 "^$2=" "$1" 2>/dev/null | sed "s/^$2=//" | sed 's/[[:space:]]*#.*$//' | tr -d '\r' | sed 's/[[:space:]]*$//')
    [ -n "$_pv" ] && printf '%s' "$_pv"
}

# Validate a candidate prop file: shape + required fields + not expired.
# Echoes "ok|days|device|patch|src_note" or "bad|<reason>".
kb_pif_validate() { # file
    _f="$1"
    [ -s "$_f" ] || { echo "bad|empty file"; return 1; }
    _fp=$(kb_pif_get "$_f" FINGERPRINT)
    _sp=$(kb_pif_get "$_f" SECURITY_PATCH)
    _dev=$(kb_pif_get "$_f" DEVICE)
    _model=$(kb_pif_get "$_f" MODEL)
    [ -n "$_fp" ] || { echo "bad|no FINGERPRINT"; return 1; }
    case "$_fp" in
        *:*/*/*:user/*) : ;;
        *) echo "bad|malformed FINGERPRINT"; return 1 ;;
    esac
    case "$_sp" in
        [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) : ;;
        *) echo "bad|bad SECURITY_PATCH"; return 1 ;;
    esac
    [ -n "$_dev" ] || { echo "bad|no DEVICE"; return 1; }
    [ -n "$_model" ] || { echo "bad|no MODEL"; return 1; }

    # ---- expiry: prefer the prop's own estimate; else release+42d; else the
    #      build date parsed out of the build ID (e.g. ZP11.261016.008 →
    #      2026-10-16) + 71 days — the lifetime a Canary print actually has
    #      (bluejay: built 10-16, est. expiry 12-26). Anything derived from the
    #      build ID is marked "derived" so scoring discounts the uncertainty.
    _exp=$(sed -n 's/^# *Estimated Expiry: *\([0-9-]\{10\}\).*/\1/p' "$_f" 2>/dev/null | head -1)
    _rel=$(sed -n 's/^# *Released: *\([0-9-]\{10\}\).*/\1/p' "$_f" 2>/dev/null | head -1)
    _id=$(kb_pif_get "$_f" ID)
    _exp_ep=$(kb_patch_to_epoch "$_exp"); [ -z "$_exp_ep" ] && _exp_ep=0
    _derived=0
    if [ "$_exp_ep" = "0" ] && [ -n "$_rel" ]; then
        _rel_ep=$(kb_patch_to_epoch "$_rel")
        if [ "$_rel_ep" != "0" ]; then _exp_ep=$(( _rel_ep + 42 * 86400 )); _derived=1; fi
    fi
    if [ "$_exp_ep" = "0" ] && [ -n "$_id" ]; then
        # build ID second dot-field is YYMMDD (e.g. 261016 → 2026-10-16)
        _yymmdd=$(printf '%s' "$_id" | awk -F. '{
            for (i=2; i<=NF; i++) if ($i ~ /^[0-9][0-9][0-9][0-9][0-9][0-9]$/) { print $i; exit }
        }')
        case "$_yymmdd" in
            [0-9][0-9][0-9][0-9][0-9][0-9])
                _bd="20$(printf '%s' "$_yymmdd" | cut -c1-2)-$(printf '%s' "$_yymmdd" | cut -c3-4)-$(printf '%s' "$_yymmdd" | cut -c5-6)"
                _bd_ep=$(kb_patch_to_epoch "$_bd")
                if [ "$_bd_ep" != "0" ]; then _exp_ep=$(( _bd_ep + 71 * 86400 )); _derived=1; fi
                ;;
        esac
    fi
    if [ "$_exp_ep" = "0" ]; then
        _sp_ep=$(kb_patch_to_epoch "$_sp")
        if [ "$_sp_ep" != "0" ]; then _exp_ep=$(( _sp_ep + 71 * 86400 )); _derived=1; fi
    fi
    _days=0
    [ "$_exp_ep" != "0" ] && _days=$(( (_exp_ep - $(kb_now)) / 86400 ))
    [ "$_days" -lt 0 ] && { echo "bad|expired (${_days}d)"; return 1; }
    echo "ok|$_days|$_dev|$_sp|${_fp%%:*}|derived=$_derived"
    return 0
}

# ------------------------------------------------------------------ zygisk ---
# Is a Zygisk runtime available? Prints "<name>|<module dir>" and returns 0.
# Provider directory names (per upstream ids): zygisksu = Zygisk Next /
# NeoZygisk / NyaZygisk / KriZygisk · rezygisk = ReZygisk / BreZygisk /
# MeowZygisk · yukizygisk · onyxzygisk · zygisk_shamiko is NOT a host (it is a
# denylist companion). Magisk's built-in Zygisk lives in the Magisk app.
kb_zygisk_provider() {
    for _z in zygisksu rezygisk yukizygisk onyxzygisk; do
        if kb_mod_active "$MODS_DIR/$_z"; then
            echo "$_z|$MODS_DIR/$_z"; return 0
        fi
    done
    if command -v magisk >/dev/null 2>&1; then
        if magisk --sqlite "select value from settings where key='zygisk'" 2>/dev/null | grep -q 'value=1'; then
            echo "magisk-builtin|"; return 0
        fi
    fi
    return 1
}

# ------------------------------------------------------------------ state ----
# Parse the active managed PIF and set PIF_* globals for kb_status_eval.
kb_pif_state() {
    PIF_OK=0; PIF_FP=""; PIF_DEVICE=""; PIF_PATCH=""; PIF_DAYS=0; PIF_SRC=""; PIF_ZYG=2

    # zygisk: 1 if a Zygisk host is present (needed for the bundled Fork hook).
    # Only the provider's presence is checked — a disabled module dir does not
    # count, and KeyBox never touches the host itself.
    PIF_ZYG=0
    if kb_zygisk_provider >/dev/null 2>&1; then PIF_ZYG=1; fi

    _pf=$(kb_pif_file)
    if [ -s "$_pf" ]; then
        _v=$(kb_pif_validate "$_pf" 2>/dev/null)
        case "$_v" in
            "ok|"*)
                PIF_OK=1
                PIF_DAYS=$(printf '%s' "$_v" | cut -d'|' -f2)
                PIF_DEVICE=$(printf '%s' "$_v" | cut -d'|' -f3)
                PIF_PATCH=$(printf '%s' "$_v" | cut -d'|' -f4)
                PIF_FP=$(kb_pif_get "$_pf" FINGERPRINT)
                PIF_SRC=$(kb_state_get pif_source "manual" 2>/dev/null)
                ;;
            *)
                PIF_OK=0
                PIF_NOTE=$(printf '%s' "$_v" | cut -d'|' -f2)
                ;;
        esac
    fi
    # bundled Fork present?
    [ -f "$KB_MOD/zygisk/arm64-v8a.so" ] || [ -f "$KB_MOD/zygisk/armeabi-v7a.so" ] || { PIF_OK=0; PIF_NOTE="bundled PIF missing"; }
    [ -f "$KB_MOD/classes.dex" ] || { PIF_OK=0; PIF_NOTE="bundled PIF dex missing"; }
    return 0
}

# TEE-side patch: what the engine will actually attest. Echoes YYYY-MM-DD or "".
kb_pif_tee_patch() {
    PIF_TEE_PATCH=""
    kb_detect_engine >/dev/null
    case "$KB_ENGINE" in
        bundled|teesim-rs|tsoss|trickystore)
            _cfg="$TS_DIR"
            [ "$KB_ENGINE" = "bundled" ] && _cfg=$(kb_tee_cfg)
            _f="$_cfg/security_patch.txt"
            [ -s "$_f" ] || return 0
            # global context only: first key=value before any [section]
            _val=$(awk '
                /^[[:space:]]*\[/ { exit }
                /^[[:space:]]*#/ { next }
                /=/ { print; exit }
            ' "$_f" 2>/dev/null)
            _v=$(printf '%s' "$_val" | sed 's/^[^=]*=//' | tr -d ' \r')
            case "$_v" in
                ''|prop|device_default|no|today) return 0 ;;
                [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) PIF_TEE_PATCH="$_v" ;;
                [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) PIF_TEE_PATCH="${_v%????}-${_v#??????}" ; PIF_TEE_PATCH="$(printf '%s' "$_v" | cut -c1-4)-$(printf '%s' "$_v" | cut -c5-6)-$(printf '%s' "$_v" | cut -c7-8)" ;;
            esac
            ;;
        *) return 0 ;;
    esac
    return 0
}

# ----------------------------------------------------------------- sources ---
# List candidate devices from the canary miner (jsDelivr flat listing → names).
kb_pif_canary_devices() {
    _lst="$KB_TMP/pif_devs.$$"
    : > "$_lst"
    if kb_dl "$KB_PIF_CANARY_LIST" "$_lst" 20 && grep -q '/devices/' "$_lst" 2>/dev/null; then
        grep -o '/devices/[A-Za-z0-9_-]*\.pif\.prop' "$_lst" 2>/dev/null | sed 's|/devices/||; s|\.pif\.prop$||' | sort -u > "$_lst.n"
    else
        # fallback: static known-good list if the listing API is unreachable
        printf '%s\n' $KB_PIF_FAMILIES > "$_lst.n"
    fi
    cat "$_lst.n" 2>/dev/null
    rm -f "$_lst" "$_lst.n"
}

# kb_pif_rank DEVICE → lower is better (probe order for capped downloads)
kb_pif_rank() {
    _i=1
    for _d in $KB_PIF_FAMILIES; do
        [ "$_d" = "$1" ] && { echo "$_i"; return 0; }
        _i=$((_i + 1))
    done
    echo 999
}

# kb_pif_candidates → "source|label|url" lines, in probing order.
# Cap to the top families (cheap on data + battery); every download is a small
# ~1 KB text file and the whole scan stops as soon as a solid candidate is
# found with comfortable life left.
kb_pif_candidates() {
    kb_mkdirs
    _on() { [ "$(kb_cfg_get "$1" 1)" = "1" ]; }
    if _on src_pif_canary; then
        # order: known families first, then whatever else the listing has
        _devs=$(kb_pif_canary_devices)
        if [ -n "$_devs" ]; then
            _ordered=""
            for _d in $KB_PIF_FAMILIES; do
                printf '%s\n' "$_devs" | grep -qx "$_d" 2>/dev/null && _ordered="$_ordered $_d"
            done
            printf '%s\n' "$_ordered" | tr ' ' '\n' | grep -v '^$' | head -6 | while IFS= read -r _d; do
                [ -n "$_d" ] || continue
                echo "canary|$_d|$KB_PIF_CANARY_BASE/$_d.pif.prop"
            done
        fi
    fi
    if _on src_pif_meow; then
        echo "meow|cubs-beta|$KB_PIF_MEOW_URL"
    fi
}

# ------------------------------------------------------------ fetch + score ---
# Download one candidate, validate, score it. Echoes one line:
#   "OK|score|source|label|days|device|patch|tmpfile"  or  "NO|reason|source|label"
kb_pif_try() { # source label url
    _src="$1"; _lab="$2"; _url="$3"
    _raw="$KB_TMP/pifc.$$.prop"
    rm -f "$_raw"
    if ! kb_dl "$_url" "$_raw" 20; then
        echo "NO|download failed|$_src|$_lab"; return 1
    fi
    # a prop, not an HTML error page
    if head -c 200 "$_raw" 2>/dev/null | grep -qi '<!doctype\|<html'; then
        rm -f "$_raw"; echo "NO|HTML page|$_src|$_lab"; return 1
    fi
    grep -q '^FINGERPRINT=' "$_raw" 2>/dev/null || { rm -f "$_raw"; echo "NO|no FINGERPRINT|$_src|$_lab"; return 1; }
    _v=$(kb_pif_validate "$_raw" 2>/dev/null)
    case "$_v" in
        "ok|"*) : ;;
        *) rm -f "$_raw"; echo "NO|$(printf '%s' "$_v" | cut -d'|' -f2)|$_src|$_lab"; return 1 ;;
    esac
    _days=$(printf '%s' "$_v" | cut -d'|' -f2)
    _dev=$(printf '%s' "$_v" | cut -d'|' -f3)
    _patch=$(printf '%s' "$_v" | cut -d'|' -f4)
    _tier=$(printf '%s' "$_v" | cut -d'|' -f6)
    _sdk=$(kb_pif_get "$_raw" DEVICE_INITIAL_SDK_INT 2>/dev/null)
    case "$_sdk" in ''|*[!0-9]*) _sdk=0;; esac
    # score: lifetime dominates (days×6, cap 60) + family bonus
    _sc=$(( _days * 6 )); [ "$_sc" -gt 60 ] && _sc=60
    case "$_dev" in
        bluejay)   _sc=$((_sc + 40)) ;;   # Pixel 6a — the STRONG print PIFork keeps calling out
        cubs)      _sc=$((_sc + 34)) ;;   # Pixel 11 (user-reported passing with an RKP keybox)
        felix|tangorpro) _sc=$((_sc + 26)) ;;
        husky|shiba|akita|tokay) _sc=$((_sc + 14)) ;;
        *)         _sc=$((_sc + 8)) ;;
    esac
    # Prints from a first-API level > 35 (Pixel 10/11 class) only pass with an
    # RKP-attested keybox. Most keyboxes are not RKP, so discount those prints
    # instead of picking them blindly — they stay as fallback behind bluejay.
    if [ "$_sdk" -gt 35 ] 2>/dev/null; then _sc=$((_sc - 15)); fi
    # expiry derived from the build ID instead of an explicit estimate = less
    # certain → small discount so an explicit-lifetime print wins ties.
    case "$_tier" in *derived=1*) _sc=$((_sc - 8)) ;; esac
    [ "$_src" = "meow" ] && _sc=$((_sc + 6))
    # keep the file for the installer (unique per device)
    _keep="$KB_TMP/pif_ok_${_dev}.prop"
    cp -f "$_raw" "$_keep" 2>/dev/null || { rm -f "$_raw"; echo "NO|tmp write failed|$_src|$_lab"; return 1; }
    rm -f "$_raw"
    echo "OK|$_sc|$_src|$_lab|$_days|$_dev|$_patch|$_keep"
    return 0
}

# --------------------------------------------------------------- install -----
# kb_pif_install FILE SOURCE LABEL → set up custom.pif.prop, sync patch, restart
kb_pif_install() { # file source label
    _f="$1"; _src="$2"; _lab="$3"
    _dest=$(kb_pif_file)
    mkdir -p "${_dest%/*}" 2>/dev/null

    # keep the current pif as a backup first (rollback safety)
    if [ -s "$_dest" ]; then
        _ts=$(date '+%Y%m%d_%H%M%S' 2>/dev/null || echo 0)
        cp -f "$_dest" "$KB_BACKUP/pif_$_ts.prop" 2>/dev/null
        chmod 600 "$KB_BACKUP/pif_$_ts.prop" 2>/dev/null
        ls -1t "$KB_BACKUP"/pif_*.prop 2>/dev/null | tail -n +6 | while read -r _o; do rm -f "$_o"; done
    fi

    # normalise: strip CRLF, make sure the STRONG spoof flags are right
    # (spoofBuild=1 spoofProps=1 spoofProvider=0 spoofSignature=0 spoofVendingFinger=0 spoofVendingSdk=0)
    awk '
        { gsub(/\r$/, "") }
        /^(spoofBuild|spoofProps|spoofProvider|spoofSignature|spoofVendingFinger|spoofVendingSdk|verboseLogs)=/ { next }
        { print }
    ' "$_f" > "$_dest.tmp" 2>/dev/null
    {
        printf '\n# Advanced Settings (KeyBox STRONG profile)\n'
        printf 'spoofBuild=1\nspoofProps=1\nspoofProvider=0\nspoofSignature=0\nspoofVendingFinger=0\nspoofVendingSdk=0\nverboseLogs=0\n'
    } >> "$_dest.tmp"

    mv -f "$_dest.tmp" "$_dest" 2>/dev/null
    chmod 600 "$_dest" 2>/dev/null
    rm -f "$KB_MOD/custom.pif.json" "$KB_MOD/pif.prop" "$KB_MOD/pif.json" 2>/dev/null

    # sanity: the file we just wrote must validate; if not, roll back
    _chk=$(kb_pif_validate "$_dest" 2>/dev/null)
    case "$_chk" in
        "ok|"*) : ;;
        *)
            kb_log "PIF install failed validation (${_chk#*|}); rolling back"
            _prev=$(ls -1t "$KB_BACKUP"/pif_*.prop 2>/dev/null | head -1)
            if [ -n "$_prev" ]; then cp -f "$_prev" "$_dest" 2>/dev/null; chmod 600 "$_dest" 2>/dev/null; fi
            return 1 ;;
    esac

    _days=$(printf '%s' "$_chk" | cut -d'|' -f2)
    _dev=$(printf '%s' "$_chk" | cut -d'|' -f3)
    _patch=$(printf '%s' "$_chk" | cut -d'|' -f4)
    _fp=$(kb_pif_get "$_dest" FINGERPRINT)

    # sync TEE patch level to the fingerprint's patch (band-aid for STRONG)
    kb_tee_sync_patch "$_patch"

    kb_state_set pif_source "$_src"
    kb_state_set pif_label "$_lab"
    kb_state_set pif_device "$_dev"
    kb_state_set pif_patch "$_patch"
    kb_state_set pif_days "$_days"
    kb_state_set pif_installed "$(kb_now)"
    kb_state_set pif_fp "$_fp"

    kb_kill_pi
    kb_log "installed PIF from $_src ($_lab) device=$_dev days=$_days patch=$_patch"
    [ "$(kb_cfg_get notify 0)" = "1" ] && kb_notify "KeyBox fingerprint" "New fingerprint: $_dev ($_days d left)"
    return 0
}

# Write the fingerprint's security patch into the active engine's config so the
# TEE attestation carries the same date as the spoofed Build props.
kb_tee_sync_patch() { # YYYY-MM-DD
    _p="$1"
    [ -n "$_p" ] || return 1
    kb_detect_engine >/dev/null
    case "$KB_ENGINE" in
        bundled) kb_tee_write_patch "$_p" ;;
        teesim-rs|tsoss|trickystore)
            mkdir -p "$TS_DIR" 2>/dev/null
            printf 'system=%s\nvendor=%s\nboot=%s\n' "$_p" "$_p" "$_p" > "$TS_DIR/security_patch.txt" 2>/dev/null
            chmod 600 "$TS_DIR/security_patch.txt" 2>/dev/null
            ;;
        teesim) : ;;  # JingMatrix TEESimulator config differs; left to user
        *) : ;;
    esac
    return 0
}

# ------------------------------------------------------------------ repair ---
# kb_pif_healthy → 0 when the managed PIF is present, valid and has >=2 days
kb_pif_healthy() {
    kb_pif_state >/dev/null 2>&1
    [ "$PIF_OK" = "1" ] && [ "${PIF_DAYS:-0}" -ge 2 ] 2>/dev/null && return 0
    return 1
}

# kb_pif_repair [force] — make sure a valid, fresh fingerprint is installed.
kb_pif_repair() {
    _force="${1:-0}"
    kb_cfg_defaults
    kb_mkdirs

    if [ "$(kb_cfg_get custom_pif 0)" = "1" ]; then
        kb_log "PIF: custom_pif=1 — leaving user fingerprint alone"
        return 0
    fi
    if kb_pif_healthy && [ "$_force" != "force" ]; then
        kb_log "PIF check ok: $PIF_DEVICE ${PIF_DAYS}d left"
        return 0
    fi
    if [ "$(kb_cfg_get auto_update_pif 1)" != "1" ] && [ "$_force" != "force" ]; then
        kb_log "PIF: auto_update_pif=0 — not refreshing"
        return 1
    fi
    kb_log "PIF: current fingerprint unhealthy (${PIF_NOTE:-missing}); refreshing"

    _cands=$(kb_pif_candidates)
    if [ -z "$_cands" ]; then kb_log "PIF: no sources enabled"; return 1; fi

    _res="$KB_DATA/last_pif_candidates"; : > "$_res"
    printf '%s\n' "$_cands" | while IFS='|' read -r _src _lab _url; do
        [ -n "$_url" ] || continue
        kb_pif_try "$_src" "$_lab" "$_url" >> "$_res" 2>/dev/null
    done

    _best=$(awk -F'|' '$1=="OK" && $2+0 > best { best = $2+0; line = $0 } END { print line }' "$_res" 2>/dev/null)
    if [ -z "$_best" ]; then
        kb_log "PIF: no valid fingerprint found in any enabled source"
        return 1
    fi
    _bsrc=$(printf '%s' "$_best" | cut -d'|' -f3)
    _blab=$(printf '%s' "$_best" | cut -d'|' -f4)
    _bdays=$(printf '%s' "$_best" | cut -d'|' -f5)
    _bdev=$(printf '%s' "$_best" | cut -d'|' -f6)
    _bpatch=$(printf '%s' "$_best" | cut -d'|' -f7)
    _bfile=$(printf '%s' "$_best" | cut -d'|' -f8)
    if [ ! -s "$_bfile" ]; then kb_log "PIF: candidate lost"; return 1; fi

    if kb_pif_install "$_bfile" "$_bsrc" "$_blab"; then
        rm -f "$KB_TMP"/pif_ok_*.prop 2>/dev/null
        kb_log "PIF repaired: ${_bsrc}/${_blab} device=${_bdev} days=${_bdays} patch=${_bpatch}"
        return 0
    fi
    kb_log "PIF: install failed"
    return 1
}

# Restore the most recent PIF backup (WebUI / manual).
kb_pif_restore() {
    _b=$(ls -1t "$KB_BACKUP"/pif_*.prop 2>/dev/null | head -1)
    [ -n "$_b" ] && [ -s "$_b" ] || return 1
    _dest=$(kb_pif_file)
    cp -f "$_b" "$_dest.tmp" 2>/dev/null && mv -f "$_dest.tmp" "$_dest" 2>/dev/null
    chmod 600 "$_dest" 2>/dev/null
    _patch=$(kb_pif_get "$_dest" SECURITY_PATCH)
    [ -n "$_patch" ] && kb_tee_sync_patch "$_patch"
    kb_kill_pi
    kb_log "restored PIF backup ${_b##*/}"
    return 0
}
