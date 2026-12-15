#!/system/bin/sh
# KeyBox — common library (POSIX sh / mksh / toybox / busybox)
# Author: Rocker14427c 😋   v0.2.1
#
# Dependency-free: toybox/busybox applets + awk only. No curl/python/openssl
# is required (curl is used when present, busybox wget otherwise).

KB_VERSION="v0.2.1"
KB_VERCODE="201"

# --- paths (KB_ROOT override exists for the test harness) -------------------
KB_ROOT="${KB_ROOT:-/data/adb}"
KB_MOD="${KB_MOD:-$KB_ROOT/modules/keybox}"
KB_DATA="${KB_DATA:-$KB_ROOT/keybox}"
KB_CFG="$KB_DATA/config"
KB_STATE="$KB_DATA/state"
KB_CACHE="$KB_DATA/cache"
KB_BACKUP="$KB_DATA/backups"
KB_LOGS="$KB_DATA/logs"
KB_TMP="$KB_DATA/tmp"
KB_BIN="$KB_MOD/bin"

# Bundled TEESimulator-RS configuration directory. The bundled engine's dex is
# byte-patched at build time to read its config from /data/adb/keybox — the
# same private (0700) directory KeyBox itself uses, so keybox.xml, the
# generated keys and everything else never sit in a world-readable place.
KB_TEE_CFG="${KB_TEE_CFG:-$KB_DATA}"

# attestation-engine locations
TS_DIR="${TS_DIR:-$KB_ROOT/tricky_store}"       # TrickyStore / TrickyStoreOSS / TEESimulator-RS
TEESIM_DIR="${TEESIM_DIR:-$KB_ROOT/teesim}"     # JingMatrix TEESimulator
OMK_DIR="${OMK_DIR:-/data/misc/keystore/omk}"  # Oh My Keymint (outside /data/adb)
OMK_STATE="${OMK_STATE:-$KB_ROOT/omk}"            # OMK restart flags live here
MODS_DIR="${MODS_DIR:-$KB_ROOT/modules}"

KB_UA="KeyBox/$KB_VERSION (Android; root module)"

# Official Google endpoints — ground truth for revocation and root pins.
KB_CRL_URL="https://android.googleapis.com/attestation/status?encrypted=0"
KB_ROOTS_URL="https://android.googleapis.com/attestation/root"

# sha256 of the certificates Google publishes at /attestation/root
# (refreshed automatically by kb_crl_refresh when online)
KB_ROOT_PIN_DEFAULT="cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc 6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0"

# ---------------------------------------------------------------- basics ----
kb_mkdirs() {
    mkdir -p "$KB_CACHE" "$KB_BACKUP" "$KB_LOGS" "$KB_TMP" 2>/dev/null
    chmod 700 "$KB_DATA" 2>/dev/null
}

kb_log() {
    kb_mkdirs
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "$*" >> "$KB_LOGS/keybox.log" 2>/dev/null
    _l=$(wc -l < "$KB_LOGS/keybox.log" 2>/dev/null | tr -d ' ')
    if [ "${_l:-0}" -gt 500 ] 2>/dev/null; then
        tail -n 250 "$KB_LOGS/keybox.log" > "$KB_LOGS/keybox.log.tmp" 2>/dev/null && \
            mv -f "$KB_LOGS/keybox.log.tmp" "$KB_LOGS/keybox.log" 2>/dev/null
    fi
    return 0
}

kb_now() { date +%s 2>/dev/null || echo 0; }

kb_find_busybox() {
    [ -n "$KB_BB" ] && { echo "$KB_BB"; return 0; }
    for _b in "$KB_ROOT/ksu/bin/busybox" "$KB_ROOT/ap/bin/busybox" "$KB_ROOT/magisk/busybox" \
              "$MODS_DIR"/busybox-ndk/system/*/busybox "$MODS_DIR"/busybox-ndk/system/bin/busybox; do
        if [ -x "$_b" ] && "$_b" true 2>/dev/null; then KB_BB="$_b"; echo "$_b"; return 0; fi
    done
    if command -v busybox >/dev/null 2>&1 && busybox true 2>/dev/null; then
        KB_BB="busybox"; echo "$KB_BB"; return 0
    fi
    return 1
}

# --------------------------------------------------------------- store ------
# NOTE: POSIX sh has no locals. All internals use _kv* names so callers can
# safely hold _v/_d/_f/... across these calls.
_kv_get() { # file key default
    _kvf="$1"; _kvk="$2"; _kvd="$3"
    if [ -f "$_kvf" ]; then
        _kvv=$(grep -m1 "^$_kvk=" "$_kvf" 2>/dev/null | sed "s/^$_kvk=//")
        [ -n "$_kvv" ] && { printf '%s' "$_kvv"; return 0; }
    fi
    printf '%s' "$_kvd"
}

_kv_set() { # file key value
    _kvf="$1"; _kvk="$2"; _kvv="$3"
    kb_mkdirs
    [ -f "$_kvf" ] || : > "$_kvf"
    awk -v k="$_kvk" -v v="$_kvv" '
        BEGIN { done=0 }
        $0 ~ "^" k "=" { if (!done) { print k "=" v; done=1 } ; next }
        { print }
        END { if (!done) print k "=" v }
    ' "$_kvf" > "$_kvf.tmp" 2>/dev/null && mv -f "$_kvf.tmp" "$_kvf" 2>/dev/null
    chmod 600 "$_kvf" 2>/dev/null
    return 0
}

kb_cfg_get()   { _kv_get "$KB_CFG" "$1" "$2"; }
kb_cfg_set()   { _kv_set "$KB_CFG" "$1" "$2"; }
kb_state_get() { _kv_get "$KB_STATE" "$1" "$2"; }
kb_state_set() { _kv_set "$KB_STATE" "$1" "$2"; }

kb_cfg_defaults() {
    kb_mkdirs
    [ -f "$KB_CFG" ] || : > "$KB_CFG"
    # fast path: a config that already carries the marker keys is complete —
    # skip the per-key grep loop (kb_cfg_get falls back to defaults anyway)
    _dn=$(grep -cE '^(interval|auto_update|use_bundled|auto_update_pif|src_pif_canary)=' "$KB_CFG" 2>/dev/null)
    if [ "${_dn:-0}" = "5" ]; then return 0; fi
    for _dkv in \
        interval=10800 auto_update=1 custom_keybox=0 notify=0 \
        src_specter=1 src_takr=1 src_alwaysstrong=1 src_yurikey=1 src_integritybox=1 src_ddex=1 \
        crl_ttl=21600 catalog_ttl=1800 \
        auto_update_pif=1 custom_pif=0 src_pif_canary=1 src_pif_meow=1 pif_ttl=21600 \
        conflicts=1 use_bundled=1
    do
        _dk=${_dkv%%=*}; _dv=${_dkv#*=}
        grep -q "^$_dk=" "$KB_CFG" 2>/dev/null || printf '%s=%s\n' "$_dk" "$_dv" >> "$KB_CFG"
    done
    chmod 600 "$KB_CFG" 2>/dev/null
}

# 900 s (15 min) .. 86400 s (24 h), default 3 h
kb_interval() {
    _i=$(kb_cfg_get interval 10800)
    case "$_i" in ''|*[!0-9]*) _i=10800;; esac
    [ "$_i" -lt 900 ] && _i=900
    [ "$_i" -gt 86400 ] && _i=86400
    echo "$_i"
}

kb_cfg_on() { [ "$(kb_cfg_get "$1" 0)" = "1" ]; }

# --------------------------------------------------------------- download ---
# kb_dl URL OUTFILE [max_seconds] → 0 on success
kb_dl() {
    _u="$1"; _o="$2"; _t="${3:-25}"
    rm -f "$_o"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 8 --max-time "$_t" -A "$KB_UA" -o "$_o" "$_u" 2>/dev/null && [ -s "$_o" ] && return 0
    fi
    _bb=$(kb_find_busybox 2>/dev/null)
    if [ -n "$_bb" ]; then
        "$_bb" wget -q -T "$_t" -U "$KB_UA" -O "$_o" "$_u" 2>/dev/null && [ -s "$_o" ] && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -q -T "$_t" -U "$KB_UA" -O "$_o" "$_u" 2>/dev/null && [ -s "$_o" ] && return 0
    fi
    rm -f "$_o"
    return 1
}

# ----------------------------------------------------------------- codecs ---
kb_b64d() {
    if command -v base64 >/dev/null 2>&1; then
        base64 -d 2>/dev/null && return 0
    fi
    _bb=$(kb_find_busybox 2>/dev/null)
    [ -n "$_bb" ] && "$_bb" base64 -d 2>/dev/null && return 0
    return 1
}

kb_b64pad() { # file → prints padded file path (writes FILE.pad)
    _f="$1"; _n=$(wc -c < "$_f" | tr -d ' '); _r=$((_n % 4))
    cp -f "$_f" "$_f.pad"
    if [ "$_r" -eq 2 ]; then printf '==' >> "$_f.pad"
    elif [ "$_r" -eq 3 ]; then printf '=' >> "$_f.pad"
    fi
    printf '%s' "$_f.pad"
}

KB_SHUFFLED="1dgWnocayqxU3r6vA5lCIPYfHmkV08b4tz+KMsp2NQ9LRXihODwSj7BEFJ/ZuGTe"
KB_STD="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

kb_is_xml() {
    [ -s "$1" ] || return 1
    # NOTE: grep -E — Android's toybox grep treats \| as a literal pipe (no GNU BRE
    # alternation), so BRE alternations silently match nothing on-device.
    head -c 4096 "$1" 2>/dev/null | grep -qE "AndroidAttestation|<Keybox|<Key " && return 0
    return 1
}

# kb_decode IN OUT → converts any known keybox payload form into XML
#   plain xml · base64 · shuffled-alphabet base64 (Specter/rawbin, YuriKey) ·
#   nested base64 / hex · ROT13 (Integrity-Box "Megatron": 9×b64 → hex → ROT13)
kb_is_print() { # 0 if file is printable text (candidate for another layer)
    [ -s "$1" ] || return 1
    # octal ranges: tab, LF, CR, space..~ ([:print:] is not portable to busybox tr)
    _np=$(tr -d '\11\12\15\40-\176' < "$1" 2>/dev/null | wc -c | tr -d ' ')
    [ "${_np:-1}" = "0" ]
}

kb_decode() {
    _in="$1"; _out="$2"
    [ -s "$_in" ] || return 1
    kb_mkdirs
    _d="$KB_TMP/dec.$$"
    rm -rf "$_d"; mkdir -p "$_d" 2>/dev/null
    cp -f "$_in" "$_d/cur" 2>/dev/null || { rm -rf "$_d"; return 1; }

    if kb_is_xml "$_d/cur"; then cp -f "$_d/cur" "$_out"; rm -rf "$_d"; return 0; fi

    _i=0
    while [ "$_i" -lt 16 ]; do
        _i=$((_i + 1))
        tr -d ' \t\r\n' < "$_d/cur" > "$_d/comp" 2>/dev/null
        [ -s "$_d/comp" ] || break

        # ---- hex layer ----
        if grep -qE '^[0-9a-fA-F]+$' "$_d/comp" 2>/dev/null && [ $(( $(wc -c < "$_d/comp") % 2 )) -eq 0 ]; then
            awk '{
                h=$0; out=""
                for (i=1; i+1<=length(h); i+=2) {
                    v=(index("0123456789abcdef",tolower(substr(h,i,1)))-1)*16 + (index("0123456789abcdef",tolower(substr(h,i+1,1)))-1)
                    out = out sprintf("%c", v)
                }
                printf "%s", out
            }' < "$_d/comp" > "$_d/nxt" 2>/dev/null
            if [ -s "$_d/nxt" ]; then
                if kb_is_xml "$_d/nxt"; then cp -f "$_d/nxt" "$_out"; rm -rf "$_d"; return 0; fi
                tr 'A-Za-z' 'N-ZA-Mn-za-m' < "$_d/nxt" > "$_d/r13" 2>/dev/null
                if kb_is_xml "$_d/r13"; then cp -f "$_d/r13" "$_out"; rm -rf "$_d"; return 0; fi
                cp -f "$_d/nxt" "$_d/cur"; continue
            fi
        fi

        # ---- try BOTH base64 alphabets without committing ----
        _p=$(kb_b64pad "$_d/comp");  kb_b64d < "$_p" > "$_d/std" 2>/dev/null;  rm -f "$_p"
        tr "$KB_SHUFFLED" "$KB_STD" < "$_d/comp" > "$_d/shuf"
        _p=$(kb_b64pad "$_d/shuf"); kb_b64d < "$_p" > "$_d/shf" 2>/dev/null;  rm -f "$_p" "$_d/shuf"

        _got=0
        for _cand in "$_d/std" "$_d/shf"; do
            [ -s "$_cand" ] || continue
            if kb_is_xml "$_cand"; then cp -f "$_cand" "$_out"; rm -rf "$_d"; return 0; fi
            tr 'A-Za-z' 'N-ZA-Mn-za-m' < "$_cand" > "$_d/r13" 2>/dev/null
            if kb_is_xml "$_d/r13"; then cp -f "$_d/r13" "$_out"; rm -rf "$_d"; return 0; fi
        done

        # neither produced XML: continue with whichever layer looks like text
        if kb_is_print "$_d/std"; then
            cp -f "$_d/std" "$_d/cur"; continue
        elif kb_is_print "$_d/shf"; then
            cp -f "$_d/shf" "$_d/cur"; continue
        fi
        break
    done
    rm -rf "$_d"
    return 1
}

kb_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" 2>/dev/null | awk '{print tolower($1)}'; return 0; fi
    _bb=$(kb_find_busybox 2>/dev/null)
    [ -n "$_bb" ] && "$_bb" sha256sum < "$1" 2>/dev/null | awk '{print tolower($1)}'
}

# --------------------------------------------------------- module.prop ------
# Writes the description verbatim, e.g. "Status:- 🟢🟢🟢 🥳".
kb_write_desc() { # full description text
    _txt="$1"
    _prop="$KB_MOD/module.prop"
    [ -f "$_prop" ] || return 0
    _want="description=${_txt}"
    _have=$(grep -m1 '^description=' "$_prop" 2>/dev/null)
    [ "$_have" = "$_want" ] && return 0
    awk -v new="$_want" '
        !done && /^description=/ { print new; done=1; next }
        { print }
    ' "$_prop" > "$_prop.tmp" 2>/dev/null && mv -f "$_prop.tmp" "$_prop" 2>/dev/null
    chmod 644 "$_prop" 2>/dev/null
    return 0
}

# ------------------------------------------------------------- notify -------
kb_notify() { # title text
    [ "$(kb_cfg_get notify 0)" = "1" ] || return 0
    command -v cmd >/dev/null 2>&1 || return 0
    _t=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
    _x=$(printf '%s' "$2" | sed "s/'/'\\\\''/g")
    # root cannot post for com.android.shell; drop to the shell uid first
    if command -v su >/dev/null 2>&1; then
        su 2000 -c "cmd notification post -S bigtext -t '$_t' keybox_status '$_x'" >/dev/null 2>&1 && return 0
    fi
    cmd notification post -S bigtext -t "$1" keybox_status "$2" >/dev/null 2>&1
    return 0
}

# ------------------------------------------------------------- locking ------
kb_lock() { # name → 0 if acquired
    _ld="$KB_TMP/lock.$1"
    mkdir -p "$KB_TMP" 2>/dev/null
    if mkdir "$_ld" 2>/dev/null; then
        echo $$ > "$_ld/pid" 2>/dev/null
        return 0
    fi
    # stale lock: owner gone or older than 10 minutes
    _p=$(cat "$_ld/pid" 2>/dev/null)
    if [ -n "$_p" ] && ! kill -0 "$_p" 2>/dev/null; then rm -rf "$_ld"; mkdir "$_ld" 2>/dev/null && { echo $$ > "$_ld/pid"; return 0; }; fi
    _age=0
    [ -d "$_ld" ] && _age=$(( $(kb_now) - $(stat -c %Y "$_ld" 2>/dev/null || echo 0) ))
    if [ "$_age" -gt 600 ] 2>/dev/null; then rm -rf "$_ld"; mkdir "$_ld" 2>/dev/null && { echo $$ > "$_ld/pid"; return 0; }; fi
    return 1
}
kb_unlock() { rm -rf "$KB_TMP/lock.$1" 2>/dev/null; return 0; }
