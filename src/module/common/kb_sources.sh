#!/system/bin/sh
# KeyBox — sources & ground-truth refreshers.
#
# Sources (all real, currently-working endpoints):
#   takr          keybox.kowx712.cc live API (ids + expiry) + rawbin mirror
#   specter       rawbin.dpejoh.com catalog (multi-provider: TAKR/Yuri/mhmrdd/…)
#   yurikey       raw.githubusercontent.com/Yurii0307/yurikey/main/key
#   integritybox  Integrity-Box "Megatron" release asset (9×b64 → hex → ROT13)
#   alwaysstrong  evoker.qzz.io/key (AlwaysStrong mirror)
#   ddex          dare-devil-ex/keyboxxBot keybox.xml (raw XML)
#
# Ground truth:
#   crl     https://android.googleapis.com/attestation/status?encrypted=0
#   roots   https://android.googleapis.com/attestation/root

KB_CAT_URLS="https://rawbin.dpejoh.com/catalog https://rawbin.dpejoh.workers.dev/catalog"
KB_KEY_BASE="https://rawbin.dpejoh.com/key https://rawbin.dpejoh.workers.dev/key"
KB_TAKR_API="https://keybox.kowx712.cc/api/keyboxes"
KB_TAKR_DL="https://keybox.kowx712.cc/api/keyboxes"
KB_URL_YURIKEY="https://raw.githubusercontent.com/Yurii0307/yurikey/main/key"
KB_URL_IBOX="https://github.com/MeowDump/Integrity-Box/releases/download/archive/Megatron"
KB_URL_ALWAYSSTRONG="https://evoker.qzz.io/key"
KB_URL_DDEX="https://raw.githubusercontent.com/dare-devil-ex/keyboxxBot/main/keybox.xml"

# ---------------------------------------------------------------- helpers ---
kb_file_age() { # path → seconds since mtime (999999999 if missing)
    [ -f "$1" ] || { echo 999999999; return; }
    _m=$(stat -c %Y "$1" 2>/dev/null)
    case "$_m" in ''|*[!0-9]*) echo 999999999; return;; esac
    _a=$(( $(kb_now) - _m ))
    [ "$_a" -lt 0 ] && _a=0
    echo "$_a"
}

# ISO-8601 "YYYY-MM-DDTHH:MM:SS(.sss)Z" → epoch (0 on parse failure)
kb_iso2epoch() {
    awk -v s="$1" 'BEGIN{
        if (s !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/) { print 0; exit }
        y=substr(s,1,4)+0; m=substr(s,6,2)+0; d=substr(s,9,2)+0
        hh=substr(s,12,2)+0; mm=substr(s,15,2)+0; ss=substr(s,18,2)+0
        yy=y; if (m<=2) yy--
        era=int((yy>=0?yy:yy-399)/400); yoe=yy-era*400
        doy=int((153*(m+(m>2?-3:9))+2)/5)+d-1
        doe=yoe*365+int(yoe/4)-int(yoe/100)+doy
        days=era*146097+doe-719468
        print days*86400 + hh*3600 + mm*60 + ss
    }' 2>/dev/null
}

# ------------------------------------------------------------ CRL refresh ---
# Google's official revocation list. TTL: cfg crl_ttl (default 21600 s = 6 h).
kb_crl_refresh() { # [force]
    _force="${1:-0}"
    _crl="$KB_CACHE/crl.json"
    _ttl=$(kb_cfg_get crl_ttl 21600)
    case "$_ttl" in ''|*[!0-9]*) _ttl=21600;; esac
    _age=$(kb_file_age "$_crl")
    if [ "$_force" != "1" ] && [ "$_age" -lt "$_ttl" ] && [ -s "$_crl" ]; then
        kb_state_set crl_time "$(kb_now)"
        # keep the entry count available even when the state file was reset
        if [ -z "$(kb_state_get crl_n '')" ]; then
            _n=$(grep -o '"[0-9a-fA-F]\{16,\}"' "$_crl" 2>/dev/null | wc -l | tr -d ' ')
            kb_state_set crl_n "$_n"
        fi
        return 0
    fi
    _tmp="$KB_TMP/crl.$$"
    if kb_dl "$KB_CRL_URL" "$_tmp" 30 && grep -q '"entries"' "$_tmp" 2>/dev/null; then
        mv -f "$_tmp" "$_crl" 2>/dev/null
        chmod 600 "$_crl" 2>/dev/null
        _n=$(grep -o '"[0-9a-fA-F]\{16,\}"' "$_crl" 2>/dev/null | wc -l | tr -d ' ')
        kb_state_set crl_n "$_n"
        kb_state_set crl_time "$(kb_now)"
        kb_log "crl refreshed ($_n entries)"
        return 0
    fi
    rm -f "$_tmp"
    kb_log "crl refresh failed; keeping cached copy"
    [ -s "$_crl" ]
}

# ---------------------------------------------------------- roots refresh ---
# sha256 pins of Google's published attestation roots; refreshed weekly.
kb_roots_refresh() { # [force]
    _force="${1:-0}"
    _pins="$KB_CACHE/root_pins"
    if [ "$_force" != "1" ] && [ -s "$_pins" ] && [ "$(kb_file_age "$_pins")" -lt 604800 ]; then return 0; fi
    _tmp="$KB_TMP/roots.$$"
    if kb_dl "$KB_ROOTS_URL" "$_tmp" 25 && grep -q "BEGIN CERTIFICATE" "$_tmp" 2>/dev/null; then
        _out="$KB_TMP/roots.pins.$$"
        : > "$_out"
        # The endpoint returns a JSON array of PEM strings with literal "\n"
        # escapes — turn those into real newlines, then hash each PEM body.
        awk '
            { gsub(/\\n/, "\n"); gsub(/\\r/, ""); print }
        ' "$_tmp" 2>/dev/null | awk '
            /-----BEGIN CERTIFICATE-----/ { inside=1; next }
            /-----END CERTIFICATE-----/   { printf "\n"; inside=0; next }
            inside { gsub(/[[:space:]]/, ""); printf "%s", $0 }
        ' 2>/dev/null | while IFS= read -r _b64; do
            [ -n "$_b64" ] || continue
            printf '%s' "$_b64" | kb_b64d 2>/dev/null | sha256sum 2>/dev/null | awk '{print tolower($1)}'
        done > "$_out"
        if [ -s "$_out" ]; then
            mv -f "$_out" "$_pins"
            chmod 600 "$_pins" 2>/dev/null
            kb_log "root pins refreshed ($(wc -l < "$_pins" | tr -d ' ') roots)"
        else
            rm -f "$_out"
        fi
    fi
    rm -f "$_tmp"
    if [ ! -s "$_pins" ]; then
        printf '%s\n' $KB_ROOT_PIN_DEFAULT > "$_pins"
        chmod 600 "$_pins" 2>/dev/null
    fi
    return 0
}

# --------------------------------------------------------- catalog refresh --
# Specter/rawbin catalog: per-keybox serial, revoked / softbanned flags, expiry.
kb_catalog_refresh() { # [force]
    _force="${1:-0}"
    _cat="$KB_CACHE/catalog.json"
    _ttl=$(kb_cfg_get catalog_ttl 1800)
    case "$_ttl" in ''|*[!0-9]*) _ttl=1800;; esac
    _age=$(kb_file_age "$_cat")
    if [ "$_force" != "1" ] && [ "$_age" -lt "$_ttl" ] && [ -s "$_cat" ]; then return 0; fi
    for _u in $KB_CAT_URLS; do
        _tmp="$KB_TMP/cat.$$"
        if kb_dl "$_u" "$_tmp" 20 && grep -q '"entries"' "$_tmp" 2>/dev/null; then
            mv -f "$_tmp" "$_cat" 2>/dev/null
            chmod 600 "$_cat" 2>/dev/null
            kb_log "catalog refreshed from $_u"
            return 0
        fi
        rm -f "$_tmp"
    done
    kb_log "catalog refresh failed; using cached copy if any"
    return 1
}

# Look up a serial in the catalog.
# prints: "flags" where known=1/0 revoked=0/1 softbanned=0/1 source=.. version=.. expires=..
kb_catalog_lookup() { # serial_hex(normalised)
    _cat="$KB_CACHE/catalog.json"
    [ -s "$_cat" ] || { echo "known=0"; return 0; }
    _want=$(printf '%s' "$1" | tr 'A-F' 'a-f' | sed 's/^0*//')
    [ -z "$_want" ] && { echo "known=0"; return 0; }
    tr -d '\r\n ' < "$_cat" | sed 's/},{/}\n{/g' | awk -v want="$_want" '
        {
            if (match($0, /"serial":"[^"]*"/)) {
                s = substr($0, RSTART + 10, RLENGTH - 11)
                sub(/^0+/, "", s); s = tolower(s)
                if (s == want) {
                    rev = ($0 ~ /"revoked":true/) ? 1 : 0
                    soft = ($0 ~ /"softbanned":true/) ? 1 : 0
                    src = ""; ver = ""; kexp = ""
                    if (match($0, /"source":"[^"]*"/)) src = substr($0, RSTART + 10, RLENGTH - 11)
                    if (match($0, /"version":"[^"]*"/)) ver = substr($0, RSTART + 11, RLENGTH - 12)
                    if (match($0, /"expires_at":"[^"]*"/)) kexp = substr($0, RSTART + 14, RLENGTH - 15)
                    print "known=1 revoked=" rev " softbanned=" soft " source=" src " version=" ver " expires=" kexp
                    found = 1
                    exit
                }
            }
        }
        END { if (!found) print "known=0" }
    ' 2>/dev/null
}

# ------------------------------------------------ kowx712 (TAKR) live API ---
# Prints "label|url|hint" for TAKR keyboxes the live API reports as valid,
# newest expiry first. Bytes come from the rawbin mirror (same ids; the site's
# own /download endpoint is behind a browser challenge so it is not scriptable).
kb_src_takr_candidates() {
    : "${KB_KEY_BASE_SPLIT:=https://rawbin.dpejoh.com/key}"
    _api="$KB_TMP/takr_api.$$"
    if ! kb_dl "$KB_TAKR_API" "$_api" 15 || ! grep -q '"keyboxes"' "$_api" 2>/dev/null; then
        rm -f "$_api"
        return 1
    fi
    _now=$(kb_now)
    _ids="$KB_TMP/takr_ids.$$"
    tr -d '\r\n ' < "$_api" | sed 's/},{"id"/}\n{"id"/g' > "$KB_TMP/takr_lines.$$" 2>/dev/null
    awk -v now="$_now" '
        function iso2ep(s,   y,m,d,hh,mm,ss,yy,era,yoe,doy,days) {
            if (s !~ /^[0-9][0-9][0-9][0-9]-/) return 0
            y=substr(s,1,4)+0; m=substr(s,6,2)+0; d=substr(s,9,2)+0
            hh=substr(s,12,2)+0; mm=substr(s,15,2)+0; ss=substr(s,18,2)+0
            yy=y; if (m<=2) yy--
            era=int((yy>=0?yy:yy-399)/400); yoe=yy-era*400
            doy=int((153*(m+(m>2?-3:9))+2)/5)+d-1
            days=era*146097+yoe*365+int(yoe/4)-int(yoe/100)+doy-719468
            return days*86400+hh*3600+mm*60+ss
        }
        {
            if (!match($0, /"id":[0-9]+/)) next
            id = substr($0, RSTART + 5, RLENGTH - 5)
            st = ($0 ~ /"status":"valid"/) ? "valid" : "other"
            kexp = ""
            if (match($0, /"nearest_expiry":"[^"]*"/)) kexp = substr($0, RSTART + 18, RLENGTH - 19)
            ep = iso2ep(kexp)
            if (st == "valid" && (ep == 0 || ep > now)) printf "%d\t%s\n", ep, id
        }
    ' "$KB_TMP/takr_lines.$$" 2>/dev/null | sort -rn 2>/dev/null | head -8 > "$_ids"
    rm -f "$KB_TMP/takr_lines.$$" "$_api"

    # Only propose ids the rawbin mirror actually carries: probe the mirror with
    # a HEAD-free trick — the catalog tells us which TAKR versions exist there.
    _have="$KB_TMP/takr_have.$$"
    : > "$_have"
    if [ -s "$KB_CACHE/catalog.json" ]; then
        tr -d '\r\n ' < "$KB_CACHE/catalog.json" | sed 's/},{/}\n{/g' | awk '
            /"source":"TAKR"/ {
                if (match($0, /"version":"[^"]*"/)) print substr($0, RSTART + 11, RLENGTH - 12)
            }
        ' 2>/dev/null | sort -u > "$_have"
    fi

    while IFS="$(printf '\t')" read -r _ep _id; do
        [ -n "$_id" ] || continue
        # prefer ids the mirror is known to carry; if the catalog has no TAKR
        # list at all (offline catalog), try the top ones anyway.
        if [ -s "$_have" ] && ! grep -qx "$_id" "$_have" 2>/dev/null; then
            continue
        fi
        echo "TAKR/$_id|$KB_KEY_BASE_SPLIT/TAKR/$_id|"
    done < "$_ids"
    rm -f "$_ids" "$_have"
    return 0
}

# ------------------------------------------------- Specter catalog listing --
# Prints "label|url|hint" for every non-revoked / non-softbanned keybox in the
# rawbin catalog (providers other than TAKR, which has its own live source).
# Entries listed in the catalog's "workingEntries" come first.
kb_src_specter_candidates() {
    : "${KB_KEY_BASE_SPLIT:=https://rawbin.dpejoh.com/key}"
    _cat="$KB_CACHE/catalog.json"
    [ -s "$_cat" ] || return 1
    _now=$(kb_now)

    # priority table from "workingEntries" (currently-working keyboxes)
    _pri="$KB_TMP/cat_pri.$$"; : > "$_pri"
    tr -d '\r\n ' < "$_cat" | awk '
        {
            i = index($0, "\"workingEntries\":[")
            if (i == 0) exit
            s = substr($0, i + 17)
            e = index(s, "],\"autoOverride\"")
            if (e > 0) s = substr(s, 1, e - 1)
            print s
        }
    ' 2>/dev/null | sed 's/},{/}\n{/g' | awk '
        {
            src=""; ver=""
            if (match($0, /"source":"[^"]*"/)) src = substr($0, RSTART + 10, RLENGTH - 11)
            if (match($0, /"version":"[^"]*"/)) ver = substr($0, RSTART + 11, RLENGTH - 12)
            if (src != "" && ver != "") printf "%s/%s\n", src, ver
        }
    ' > "$_pri"

    _list="$KB_TMP/cat_list.$$"
    tr -d '\r\n ' < "$_cat" | sed 's/},{/}\n{/g' | awk -v now="$_now" -v prif="$_pri" '
        BEGIN {
            n = 0
            while ((getline line < prif) > 0) { n++; pri[line] = n }
            close(prif)
        }
        function iso2ep(s,   y,m,d,hh,mm,ss,yy,era,yoe,doy,days) {
            if (s !~ /^[0-9][0-9][0-9][0-9]-/) return 0
            y=substr(s,1,4)+0; m=substr(s,6,2)+0; d=substr(s,9,2)+0
            hh=substr(s,12,2)+0; mm=substr(s,15,2)+0; ss=substr(s,18,2)+0
            yy=y; if (m<=2) yy--
            era=int((yy>=0?yy:yy-399)/400); yoe=yy-era*400
            doy=int((153*(m+(m>2?-3:9))+2)/5)+d-1
            days=era*146097+yoe*365+int(yoe/4)-int(yoe/100)+doy-719468
            return days*86400+hh*3600+mm*60+ss
        }
        {
            if ($0 !~ /"source":/) next
            if ($0 ~ /"revoked":true/) next
            if ($0 ~ /"softbanned":true/) next
            src=""; ver=""; ser=""; kexp=""; rkp=0
            if (match($0, /"source":"[^"]*"/)) src = substr($0, RSTART + 10, RLENGTH - 11)
            if (match($0, /"version":"[^"]*"/)) ver = substr($0, RSTART + 11, RLENGTH - 12)
            if (match($0, /"serial":"[^"]*"/)) ser = substr($0, RSTART + 10, RLENGTH - 11)
            if (match($0, /"expires_at":"[^"]*"/)) kexp = substr($0, RSTART + 14, RLENGTH - 15)
            if ($0 ~ /"rkp":true/) rkp = 1
            if (src == "" || ver == "") next
            if (src == "AOSP") next
            if (src == "TAKR") next
            ep = iso2ep(kexp)
            if (rkp && ep > 0 && ep <= now) next
            if (ser != "") { if (seen[ser]++) next }
            p = pri[src "/" ver]
            if (p == 0) p = 500
            printf "%d|%s/%s|src %s\n", p, src, ver, src
        }
    ' 2>/dev/null | sort -t'|' -k1,1n 2>/dev/null | awk -F'|' '!seen[$2]++ && ++n <= 10 { print $2 "|" $3 }' > "$_list"

    while IFS='|' read -r _pair _hint; do
        [ -n "$_pair" ] || continue
        echo "$_pair|$KB_KEY_BASE_SPLIT/$_pair|$_hint"
    done < "$_list"
    rm -f "$_pri" "$_list"
    return 0
}

# -------------------------------------------------------------- candidate ---
# kb_build_candidates → emits "source|label|url|hint" for all enabled sources.
kb_build_candidates() {
    kb_mkdirs
    _out="$KB_TMP/cands.$$"
    : > "$_out"
    _is_on() { [ "$(kb_cfg_get "$1" 1)" = "1" ]; }

    KB_KEY_BASE_SPLIT="https://rawbin.dpejoh.com/key"
    if _is_on src_takr; then
        kb_src_takr_candidates 2>/dev/null | while IFS='|' read -r _l _u _h; do
            [ -n "$_u" ] || continue
            echo "takr|$_l|$_u|$_h" >> "$_out"
        done
    fi
    if _is_on src_specter; then
        kb_src_specter_candidates 2>/dev/null | while IFS='|' read -r _l _u _h; do
            [ -n "$_u" ] || continue
            echo "specter|$_l|$_u|$_h" >> "$_out"
        done
    fi
    _is_on src_yurikey && echo "yurikey|YuriKey|$KB_URL_YURIKEY|" >> "$_out"
    _is_on src_alwaysstrong && echo "alwaysstrong|AlwaysStrong|$KB_URL_ALWAYSSTRONG|" >> "$_out"
    _is_on src_integritybox && echo "integritybox|IntegrityBox|$KB_URL_IBOX|" >> "$_out"
    _is_on src_ddex && echo "ddex|ddex|$KB_URL_DDEX|" >> "$_out"

    cat "$_out" 2>/dev/null
    rm -f "$_out"
}

# source display names (for the WebUI)
kb_src_name() {
    case "$1" in
        takr) echo "TAKR (kowx712.cc)" ;;
        specter) echo "Specter catalog" ;;
        yurikey) echo "YuriKey" ;;
        alwaysstrong) echo "AlwaysStrong" ;;
        integritybox) echo "Integrity Box" ;;
        ddex) echo "ddex" ;;
        manual) echo "Manual" ;;
        *) echo "$1" ;;
    esac
}
