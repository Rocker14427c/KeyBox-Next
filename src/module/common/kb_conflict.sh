#!/system/bin/sh
# KeyBox — conflict shield.
# Author: Rocker14427c 😋   v0.2.1
#
# KeyBox is all-in-one: it bundles TEESimulator-RS (keystore attestation) and a
# PlayIntegrityFork build (build/property spoof). Any *other* module that hooks
# keystore2 / injects a TEE interceptor / installs its own PIF would double-hook
# and break attestation. This scan disables such modules — reversibly (a
# `disable` marker, never a delete) — and remembers what it disabled so
# uninstall.sh can re-enable them.
#
# Toggle: config key conflicts=1 (default on). Set 0 to opt out.
# Zygisk hosts (Zygisk Next / ReZygisk / NeoZygisk / BreZygisk / built-in) are
# NEVER touched — the bundled fingerprint hook needs them.

# Attestation engines / TEE interceptors / keybox managers that fight ours.
KB_CONFLICT_ENGINES="tricky_store TrickyStore tricky_store_v2 teesim TEESimulator TEESimulator-RS teesim_rs oh_my_keymint OMK Yurikey specter safetynet-fix Universal_SafetyNet_Fix MagiskHidePropsConf TA_utl tricky_addon TA_enhanced tsupport-advance integrity-box integrity_keybox_guard trickystore_autofetch"

# Build-spoof / PIF-family modules (double-hook GMS together with our Fork).
KB_CONFLICT_PIF="playintegrityfix playintegrityfork playintegritynext PlayIntegrityFix play_integrity_fix pif_strong pif_force playcurl playcurlNEXT"

kb_conflict_self() { basename "${KB_MOD:-/data/adb/modules/keybox}" 2>/dev/null; }

# kb_conflict_scan [quiet] → echoes the count of modules disabled (0 if none).
# External ATT engines are only disabled while the bundled engine actually
# runs (use_bundled=1 + payload present); otherwise the external engine is the
# one doing the work and must be left alone. PIF-family modules are always
# disabled — the bundled Fork owns the GMS hooks.
kb_conflict_scan() {
    [ "$(kb_cfg_get conflicts 1)" = "1" ] || { echo 0; return 0; }
    _self=$(kb_conflict_self)
    _n=0
    _list="$KB_CONFLICT_PIF"
    if [ "$(kb_cfg_get use_bundled 1)" = "1" ] && command -v kb_bundled_present >/dev/null 2>&1 && kb_bundled_present; then
        _list="$KB_CONFLICT_ENGINES $_list"
    fi
    for _c in $_list; do
        [ "$_c" = "$_self" ] && continue
        _d="$MODS_DIR/$_c"
        [ -d "$_d" ] || continue
        if [ ! -f "$_d/disable" ]; then
            touch "$_d/disable" 2>/dev/null && _n=$((_n + 1))
            kb_log "conflict shield: disabled module '$_c'"
            kb_state_add_disabled "$_c"
        fi
        # a pending update copy would land enabled next boot — mark it too
        if [ -d "$MODS_DIR/../modules_update/$_c" ] || [ -d "$(dirname "$MODS_DIR")/modules_update/$_c" ]; then
            _u="$(dirname "$MODS_DIR")/modules_update/$_c"
            [ -d "$_u" ] && touch "$_u/disable" 2>/dev/null
        fi
    done
    echo "$_n"
}

# Remember (space-separated, de-duplicated) which modules we disabled.
kb_state_add_disabled() {
    _cur=$(kb_state_get disabled_modules "")
    case " $_cur " in *" $1 "*) return 0 ;; esac
    kb_state_set disabled_modules "$(printf '%s %s' "$_cur" "$1" | sed 's/^ //')"
}

# Re-enable everything we disabled (used by uninstall.sh).
kb_conflict_restore() {
    _cur=$(kb_state_get disabled_modules "")
    [ -n "$_cur" ] || return 0
    for _c in $_cur; do
        [ -d "$MODS_DIR/$_c" ] && rm -f "$MODS_DIR/$_c/disable" 2>/dev/null
    done
    kb_state_set disabled_modules ""
    kb_log "conflict shield: re-enabled previously disabled modules"
    return 0
}
