# KeyBox — DER certificate reader (pure awk, works with toybox/busybox/mawk awk)
#
# Input : hex string of one DER X.509 certificate (whitespace ignored)
# Output: SERIAL=<hex> NBF=<epoch> NAF=<epoch> ISS=<raw name hex> SUB=<raw name hex>
#         CN=<hex of leaf CN string>  ERR=<why> on malformed input
#
# No strtonum() / gawk extensions are used.

function hb(s) {
    return (index("0123456789abcdef", substr(s, 1, 1)) - 1) * 16 + (index("0123456789abcdef", substr(s, 2, 1)) - 1)
}
function rd(off,   b, n, i, l) {
    if (off * 2 + 4 > H + 2) return 0
    TAG = substr(h, off * 2 + 1, 2)
    b = hb(substr(h, off * 2 + 3, 2))
    if (b < 0) return 0
    if (b < 128) { LEN = b; CS = off + 2; NEXT = CS + LEN; return 1 }
    n = b - 128
    if (n < 1 || n > 4) return 0
    LEN = 0
    for (i = 0; i < n; i++) LEN = LEN * 256 + hb(substr(h, (off + 2 + i) * 2 + 1, 2))
    CS = off + 2 + n
    NEXT = CS + LEN
    return (NEXT * 2 <= H + 2)
}
function civil_days(y, m, d,   era, yoe, doy, doe) {
    if (m <= 2) y--
    era = (y >= 0 ? y : y - 399); era = int(era / 400)
    yoe = y - era * 400
    doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1
    doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
    return era * 146097 + doe - 719468
}
function tval(tg, st, ln,   i, c, str) {
    str = ""
    for (i = 0; i < ln; i++) str = str sprintf("%c", hb(substr(h, (st + i) * 2 + 1, 2)))
    if (tg == "17" && ln >= 12) {        # UTCTime YYMMDDHHMMSSZ
        y = substr(str, 1, 2) + 0
        y = (y >= 50 ? 1900 + y : 2000 + y)
        return civil_days(y, substr(str, 3, 2) + 0, substr(str, 5, 2) + 0) * 86400 \
             + substr(str, 7, 2) * 3600 + substr(str, 9, 2) * 60 + substr(str, 11, 2)
    }
    if (tg == "18" && ln >= 14) {        # GeneralizedTime YYYYMMDDHHMMSSZ
        return civil_days(substr(str, 1, 4) + 0, substr(str, 5, 2) + 0, substr(str, 7, 2) + 0) * 86400 \
             + substr(str, 9, 2) * 3600 + substr(str, 11, 2) * 60 + substr(str, 13, 2)
    }
    return -1
}
{ gsub(/[^0-9a-fA-F]/, ""); h = h tolower($0) }
END {
    H = length(h)
    if (H < 80) { print "ERR=too_short"; exit 0 }
    if (!rd(0) || TAG != "30") { print "ERR=not_sequence"; exit 0 }
    if (!rd(CS) || TAG != "30") { print "ERR=no_tbs"; exit 0 }
    q = CS
    if (!rd(q)) { print "ERR=ver"; exit 0 }
    if (TAG == "a0") { q = NEXT; if (!rd(q)) { print "ERR=ver2"; exit 0 } }
    if (TAG != "02") { print "ERR=serial_tag"; exit 0 }
    serial = substr(h, CS * 2 + 1, LEN * 2)
    q = NEXT
    if (!rd(q) || TAG != "30") { print "ERR=sigalg"; exit 0 }
    q = NEXT
    if (!rd(q) || TAG != "30") { print "ERR=issuer"; exit 0 }
    issuer = substr(h, q * 2 + 1, (NEXT - q) * 2)
    q = NEXT
    if (!rd(q) || TAG != "30") { print "ERR=validity"; exit 0 }
    v0 = CS; v1 = NEXT
    if (!rd(v0)) { print "ERR=nb"; exit 0 }
    nb = tval(TAG, CS, LEN)
    v0 = NEXT
    if (!rd(v0)) { print "ERR=na"; exit 0 }
    na = tval(TAG, CS, LEN)
    q = v1
    if (!rd(q) || TAG != "30") { print "ERR=subject"; exit 0 }
    subject = substr(h, q * 2 + 1, (NEXT - q) * 2)
    # leaf CN: look for commonName (06 03 55 04 03) then take following string
    cn = ""
    pos = index(h, "0603550403")
    if (pos > 0) {
        # after the OID inside a SET/SEQ: 0c/13/16 <len> <bytes>
        rest = substr(h, pos + 10)
        t = substr(rest, 1, 2)
        if (t == "0c" || t == "13" || t == "16" || t == "14") {
            l = hb(substr(rest, 3, 2))
            if (l > 0 && l < 80) {
                for (i = 0; i < l; i++) cn = cn substr(rest, 5 + i * 2, 2)
            }
        }
    }
    print "SERIAL=" serial
    print "NBF=" nb
    print "NAF=" na
    print "ISS=" issuer
    print "SUB=" subject
    print "CN=" cn
}
