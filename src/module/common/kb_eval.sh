#!/system/bin/sh
# KeyBox — keybox evaluator.
#
# Real checks (no faking):
#   1. XML structure + at least one <Key> with a chain
#   2. CRYPTOGRAPHIC chain verification: each cert's signature must verify with
#      the next cert's public key (Java verifier via app_process; a pure-awk
#      fallback checks issuer==subject DN linkage)
#   3. leaf validity window (notBefore/notAfter from the certificate itself)
#   4. private key must match the leaf certificate's public key (sign+verify test)
#   5. root pinning: top cert must be one of Google's published attestation
#      roots; AOSP software chains are flagged
#   6. leaf serial looked up in Google's live revocation list (CRL) — the hex
#      serial, its zero-stripped form and its decimal form
#   7. optional catalog-side signals (revoked / softbanned) passed via hint
#
# kb_eval_xml FILE [hint...]   hint: "softbanned=1" | "revoked=1" | "expires=.."
#   prints key=value lines; returns 0 only for a usable strong keybox.
#
# Result keys:
#   verdict=ok|revoked|softbanned|expired|aosp|tampered|invalid
#   label=<one-line reason>
#   serial=<hex, no leading zeros> serial_dec=<decimal> serial_raw=<DER bytes hex>
#   not_before=<epoch> not_after=<epoch> days_left=<n>
#   chain=<cert count> sig=<0|1> anchor=<0|1> kmatch=<0|1|3> sw=<0|1>
#   root=<sha256> root_pinned=<0|1> fallback=<0|1> alg=<ecdsa|rsa>

kb_eval_xml() {
    _f="$1"; _hint="${2:-}"
    [ -s "$_f" ] || { echo "verdict=invalid"; echo "label=missing file"; return 1; }

    kb_mkdirs
    _work="$KB_TMP/eval.$$.xml"
    # strip HTML comments (YuriKey embeds them inside PEM blocks)
    sed 's/<!--[^>]*-->//g' "$_f" > "$_work" 2>/dev/null || cp -f "$_f" "$_work"
    # grep -E: toybox grep has no GNU BRE "\|" alternation (would match nothing)
    if ! grep -qE "AndroidAttestation|<Keybox" "$_work" 2>/dev/null; then
        rm -f "$_work"; echo "verdict=invalid"; echo "label=not a keybox"; return 1
    fi

    _now=$(kb_now)
    _crl="$KB_CACHE/crl.json"
    _pins="$KB_CACHE/root_pins"

    # ---------- run the cryptographic verifier (Java/ART, no app needed) ---
    _jout=""
    _jdex="$KB_MOD/bin/verify.dex"; [ -f "$_jdex" ] || _jdex="$KB_BIN/verify.dex"
    : "${KB_APP_PROCESS:=/system/bin/app_process}"
    if [ -f "$_jdex" ] && [ -x "$KB_APP_PROCESS" ]; then
        # Canonical Android launch:  app_process [vm-opts] / class [args]
        # (the "/" is the boot-classpath/current-dir separator app_process wants)
        _jout=$("$KB_APP_PROCESS" -Djava.class.path="$_jdex" / KeyboxVerify "$_work" 2>/dev/null | head -40)
        # Some ROMs ignore -D on app_process: retry via the CLASSPATH env form.
        if ! printf '%s' "$_jout" | grep -q '^K '; then
            _jout=$(CLASSPATH="$_jdex" "$KB_APP_PROCESS" / KeyboxVerify "$_work" 2>/dev/null | head -40)
        fi
    fi

    _k_sig="0"; _k_anchor="0"; _k_kmatch="3"; _k_sw="0"; _k_nbf="0"; _k_naf="0"
    _k_serial=""; _k_serialdec=""; _k_root=""; _k_alg=""; _k_err=""; _k_certcount="0"
    _k_fallback="0"

    if printf '%s' "$_jout" | grep -q '^K '; then
        _kline=$(printf '%s\n' "$_jout" | grep '^K ' | head -1)
        # turn "K a=1 b=2 ..." into newline "a=1\nb=2..." → assignment loop
        _kv=$(printf '%s' "$_kline" | sed 's/^K //' | tr ' ' '\n')
        for _x in $_kv; do
            case "$_x" in
                *=*) _n=${_x%%=*}; _v=${_x#*=}
                     case "$_n" in
                        sig) _k_sig="$_v" ;; anchor) _k_anchor="$_v" ;;
                        kmatch) _k_kmatch="$_v" ;; sw) _k_sw="$_v" ;;
                        nbf) _k_nbf="$_v" ;; minnaf) _k_naf="$_v" ;;
                        serial) _k_serial="$_v" ;; serialdec) _k_serialdec="$_v" ;;
                        root) _k_root="$_v" ;; alg) _k_alg="$_v" ;;
                        certs) _k_certcount="$_v" ;; err) _k_err="$_v" ;;
                     esac ;;
            esac
        done
    else
        # ---------- pure awk fallback (weaker, but never blind) ----------
        _fb=$(kb_eval_awk "$_work")
        for _x in $_fb; do
            case "$_x" in
                *=*) _n=${_x%%=*}; _v=${_x#*=}
                     case "$_n" in
                        k_sig) _k_sig="$_v" ;; k_anchor) _k_anchor="$_v" ;;
                        k_kmatch) _k_kmatch="$_v" ;; k_sw) _k_sw="$_v" ;;
                        k_nbf) _k_nbf="$_v" ;; k_naf) _k_naf="$_v" ;;
                        k_serial) _k_serial="$_v" ;; k_serialdec) _k_serialdec="$_v" ;;
                        k_root) _k_root="$_v" ;; k_alg) _k_alg="$_v" ;;
                        k_certcount) _k_certcount="$_v" ;; k_err) _k_err="$_v" ;;
                        k_fallback) _k_fallback="$_v" ;;
                     esac ;;
            esac
        done
    fi
    rm -f "$_work"

    _verdict="ok"; _label="ok"

    # ---------- 1. chain integrity ----------
    if [ "$_k_fallback" = "0" ]; then
        if [ "$_k_sig" != "1" ]; then _verdict="tampered"; _label="chain signature invalid"; fi
        if [ "$_k_anchor" != "1" ]; then _verdict="tampered"; _label="chain does not reach a root"; fi
        if [ "$_k_kmatch" = "0" ]; then _verdict="tampered"; _label="private key does not match leaf"; fi
    else
        if [ "$_k_sig" != "1" ]; then _verdict="tampered"; _label="chain link broken (issuer!=subject)"; fi
    fi
    if [ "$_k_err" != "" ] && [ "$_k_err" != "0" ]; then _verdict="tampered"; _label="cert parse error: $_k_err"; fi
    case "$_k_certcount" in ''|*[!0-9]*) _k_certcount=0;; esac
    if [ "$_k_certcount" -lt 2 ] 2>/dev/null && [ "$_verdict" = "ok" ]; then
        _verdict="tampered"; _label="certificate chain too short"
    fi

    # ---------- 2. AOSP software attestation keybox ----------
    if [ "$_verdict" = "ok" ] && [ "$_k_sw" = "1" ]; then
        _verdict="aosp"; _label="AOSP software keybox (never strong)"
    fi

    # ---------- 3. validity window ----------
    case "$_k_naf" in ''|*[!0-9]*) _k_naf=0;; esac
    case "$_k_nbf" in ''|*[!0-9]*) _k_nbf=0;; esac
    _days=0
    if [ "$_k_naf" -gt 0 ] 2>/dev/null; then
        _days=$(( (_k_naf - _now) / 86400 ))
        if [ "$_k_naf" -le "$_now" ] 2>/dev/null && [ "$_verdict" = "ok" ]; then
            _verdict="expired"
            _label="expired $(date -d "@$_k_naf" '+%Y-%m-%d' 2>/dev/null || echo "@$_k_naf")"
        fi
    fi

    # ---------- 4. Google revocation list ----------
    _ser=$(printf '%s' "$_k_serial" | tr 'A-F' 'a-f' | sed 's/^0*//')
    [ -z "$_ser" ] && _ser="0"
    _serdec="$_k_serialdec"
    _rev=0
    if [ -s "$_crl" ] && [ "$_k_serial" != "" ]; then
        if grep -q "\"$_ser\"[[:space:]]*:" "$_crl" 2>/dev/null; then _rev=1; fi
        if [ "$_rev" = "0" ] && grep -q "\"$_k_serial\"[[:space:]]*:" "$_crl" 2>/dev/null; then _rev=1; fi
        if [ "$_rev" = "0" ] && [ -n "$_serdec" ] && grep -q "\"$_serdec\"[[:space:]]*:" "$_crl" 2>/dev/null; then _rev=1; fi
    fi
    if [ "$_rev" = "1" ]; then _verdict="revoked"; _label="REVOKED by Google"; fi

    # ---------- 5. catalog-side shadow-ban hints ----------
    if [ "$_verdict" = "ok" ]; then
        case "$_hint" in
            *softbanned=1*) _verdict="softbanned"; _label="softbanned (shadow-revoked)" ;;
            *revoked=1*)    _verdict="revoked";    _label="revoked (catalog)" ;;
        esac
    fi

    # ---------- 6. root pinning ----------
    _rootpin=0
    if [ -s "$_pins" ] && [ "$_k_root" != "" ] && grep -q "^${_k_root}$" "$_pins" 2>/dev/null; then _rootpin=1; fi
    if [ "$_verdict" = "ok" ] && [ "$_rootpin" = "0" ] && [ -s "$_pins" ] && [ "$_k_root" != "" ]; then
        _verdict="tampered"; _label="root is not a Google attestation root"
    fi

    echo "verdict=$_verdict"
    echo "label=$_label"
    echo "serial=$_ser"
    echo "serial_dec=$_serdec"
    echo "serial_raw=$_k_serial"
    echo "not_before=$_k_nbf"
    echo "not_after=$_k_naf"
    echo "days_left=$_days"
    echo "chain=$_k_certcount"
    echo "sig=$_k_sig"
    echo "anchor=$_k_anchor"
    echo "kmatch=$_k_kmatch"
    echo "sw=$_k_sw"
    echo "root=$_k_root"
    echo "root_pinned=$_rootpin"
    echo "fallback=$_k_fallback"
    echo "alg=$_k_alg"
    [ "$_verdict" = "ok" ]
}

# Cached variant of kb_eval_xml for status snapshots. Same inputs (keybox bytes,
# revocation list, root pins) → same result, so the WebUI / status path does not
# spawn app_process on every hit. The repair path keeps using kb_eval_xml live.
kb_eval_cached() {
    _cf="$1"
    [ -s "$_cf" ] || { kb_eval_xml "$_cf"; return $?; }
    # cache key = everything kb_eval_xml depends on: the keybox bytes (size +
    # mtime), the revocation list and root pins, the verifier dex and the
    # evaluator script itself. Any change → live re-evaluation.
    _cm=$(stat -c %Y "$_cf" 2>/dev/null)
    case "$_cm" in ''|*[!0-9]*) kb_eval_xml "$_cf"; return $? ;; esac
    _sig="$(wc -c < "$_cf" 2>/dev/null | tr -d ' '):$_cm:$(stat -c %Y "$KB_CACHE/crl.json" 2>/dev/null):$(stat -c %Y "$KB_CACHE/root_pins" 2>/dev/null):$(stat -c %Y "$KB_MOD/bin/verify.dex" 2>/dev/null):$(stat -c %Y "$KB_MOD/common/kb_eval.sh" 2>/dev/null):${KB_APP_PROCESS:-/system/bin/app_process}"
    _sf="$KB_CACHE/eval.sig"; _of="$KB_CACHE/eval.out"
    if [ -s "$_sf" ] && [ -s "$_of" ] && [ "$(cat "$_sf" 2>/dev/null)" = "$_sig" ]; then
        cat "$_of" 2>/dev/null
        case "$(sed -n 's/^verdict=//p' "$_of" 2>/dev/null | head -1)" in ok) return 0 ;; esac
        return 1
    fi
    _cev=$(kb_eval_xml "$_cf" 2>/dev/null)
    printf '%s\n' "$_cev" > "$_of.tmp" 2>/dev/null && mv -f "$_of.tmp" "$_of" 2>/dev/null
    printf '%s' "$_sig" > "$_sf" 2>/dev/null
    chmod 600 "$_sf" "$_of" 2>/dev/null
    printf '%s\n' "$_cev"
    case "$_cev" in *"verdict=ok"*) return 0 ;; esac
    return 1
}

# ---------------------------------------------------------------------------
# kb_eval_awk FILE — pure shell/awk fallback evaluator (no Java).
# Splits the XML per <Key> block, parses each cert with kb_der.awk, checks
# validity dates, serial revocation and issuer/subject chain linkage.
# (No signature math; the Java verifier is always preferred.)
# ---------------------------------------------------------------------------
kb_eval_awk() {
    _f="$1"
    _d="$KB_TMP/awk.$$"
    rm -rf "$_d"; mkdir -p "$_d"
    _derawk="$KB_MOD/common/kb_der.awk"; [ -f "$_derawk" ] || _derawk="$KB_DATA/common/kb_der.awk"

    # split into per-key sub-files: k1.xml, k2.xml ...
    awk -v D="$_d" '
        /<Key[ >]/ { k++ }
        { if (k > 0) print >> (D "/k" k ".xml") }
    ' "$_f" 2>/dev/null

    _best_verdict="invalid"; _best_serial=""; _best_dec=""; _best_naf=0; _best_nbf=0
    _best_cnt=0; _best_sig=0; _best_sw=0; _kb=1

    while [ -f "$_d/k$_kb.xml" ]; do
        _kd="$_d/k$_kb.d"
        mkdir -p "$_kd"
        awk -v D="$_kd" '
            /-----BEGIN CERTIFICATE-----/ { n++; inside=1; next }
            /-----END CERTIFICATE-----/   { inside=0; next }
            inside { gsub(/[^A-Za-z0-9+\/=]/, ""); print >> (D "/c" n ".b64") }
        ' "$_d/k$_kb.xml" 2>/dev/null

        _i=1; _serial=""; _nbf=0; _minnaf=0; _chainok=1; _prev_iss=""; _topiss=""; _leafsub=""
        while [ -f "$_kd/c$_i.b64" ]; do
            _b="$_kd/c$_i.b64"
            _n=$(wc -c < "$_b" | tr -d ' '); _r=$((_n % 4))
            cp -f "$_b" "$_b.p"
            [ "$_r" -eq 2 ] && printf '==' >> "$_b.p"
            [ "$_r" -eq 3 ] && printf '=' >> "$_b.p"
            _hex=$(kb_b64d < "$_b.p" 2>/dev/null | od -An -v -tx1 2>/dev/null | tr -d ' \n')
            rm -f "$_b.p"
            if [ -z "$_hex" ]; then _chainok=0; _i=$((_i + 1)); continue; fi

            _info=$(printf '%s\n' "$_hex" | awk -f "$_derawk" 2>/dev/null)
            case "$_info" in *ERR=*) _chainok=0; _i=$((_i + 1)); continue ;; esac
            _s=$(printf '%s\n' "$_info" | sed -n 's/^SERIAL=//p')
            _nb=$(printf '%s\n' "$_info" | sed -n 's/^NBF=//p')
            _na=$(printf '%s\n' "$_info" | sed -n 's/^NAF=//p')
            _iss=$(printf '%s\n' "$_info" | sed -n 's/^ISS=//p')
            _sub=$(printf '%s\n' "$_info" | sed -n 's/^SUB=//p')

            if [ "$_i" = "1" ]; then _serial="$_s"; _nbf=${_nb:-0}; _leafsub="$_sub"; fi
            case "$_na" in ''|*[!0-9]*) _chainok=0; _i=$((_i + 1)); continue ;; esac
            if [ "$_minnaf" = "0" ] || [ "$_na" -lt "$_minnaf" ]; then _minnaf="$_na"; fi
            if [ -n "$_prev_iss" ] && [ "$_prev_iss" != "$_sub" ]; then _chainok=0; fi
            _prev_iss="$_iss"; _topiss="$_iss"
            _i=$((_i + 1))
        done
        _cnt=$((_i - 1))

        # AOSP software attestation keybox? The top root's DN or the leaf's
        # subject contains "Software" (hex 536f667477617265) — matches the Java
        # verifier's check. (The AOSP seed's second chain has a leaf
        # "Android Software Attestation Key" under a CN-less root.)
        _sw=0
        printf '%s' "$_topiss" | grep -qi "536f667477617265" && _sw=1
        [ "$_sw" = "0" ] && printf '%s' "$_leafsub" | grep -qi "536f667477617265" && _sw=1

        # keep the chain that expires LAST as the "best" candidate
        if [ "$_cnt" -ge 2 ] && [ "$_chainok" = "1" ] && { [ "$_best_cnt" = "0" ] || [ "$_minnaf" -gt "$_best_naf" ]; }; then
            _best_cnt="$_cnt"; _best_sig="$_chainok"; _best_sw="$_sw"
            _best_serial="$_serial"; _best_naf="$_minnaf"; _best_nbf="$_nbf"
        fi
        rm -rf "$_kd"
        _kb=$((_kb + 1))
    done

    _dec=""
    if [ -n "$_best_serial" ]; then
        _ser_low=$(printf '%s' "$_best_serial" | tr 'A-F' 'a-f')
        _dec=$(awk -v h="$_ser_low" 'BEGIN{
            out="0"
            for(i=1;i<=length(h);i++){ d=index("0123456789abcdef",substr(h,i,1))-1; if(d<0){print "";exit}
                carry=d; res=""
                for(j=length(out);j>=1;j--){ x=(substr(out,j,1)+0)*16+carry; res=(x%10) res; carry=int(x/10) }
                while(carry>0){ res=(carry%10) res; carry=int(carry/10) }
                out=res }
            print out }')
    fi

    rm -rf "$_d"
    echo "k_certcount=$_best_cnt k_sig=$_best_sig k_anchor=1 k_kmatch=3 k_sw=$_best_sw k_nbf=${_best_nbf:-0} k_naf=${_best_naf:-0} k_serial=$_best_serial k_serialdec=$_dec k_root= k_alg= k_err= k_fallback=1"
}
