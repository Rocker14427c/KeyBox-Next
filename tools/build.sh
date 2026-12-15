#!/usr/bin/env bash
# KeyBox-Next — build script.
#
# Assembles the all-in-one KeyBox module from src/module plus the vendored
# upstream engines (TEESimulator-RS v6.0.1-307 + PlayIntegrityFork v19),
# byte-patches their hard-coded module/config paths to KeyBox's private dirs,
# verifies the patches with hard guards, and packages the flashable zip.
#
#   ./tools/build.sh            # use cached upstream zips in build/upstream
#   ./tools/build.sh --refresh  # re-download the upstream zips (checksum-verified)
#
# Output: dist/KeyBox-v<version>.zip
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SNAP="$ROOT/tools/upstream.lock"
SRC="$ROOT/src/module"
BUILD="$ROOT/build"
UP="$BUILD/upstream"
STAGE="$BUILD/stage"
DIST="$ROOT/dist"
REFRESH=0
[ "${1:-}" = "--refresh" ] && REFRESH=1

die() { echo "BUILD FAILED: $*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }

command -v python3 >/dev/null 2>&1 || die "python3 is required (binary patch + dex fixups)"
command -v unzip   >/dev/null 2>&1 || die "unzip is required"
command -v zip     >/dev/null 2>&1 || die "zip is required"
SHA_TOOL="sha256sum"; command -v sha256sum >/dev/null 2>&1 || SHA_TOOL="shasum -a 256"

mkdir -p "$UP" "$DIST"

# ---------------------------------------------------------------- upstream ---
TEE_URL=$(sed -n 's/^TEE_URL=//p' "$SNAP")
TEE_SHA=$(sed -n 's/^TEE_SHA256=//p' "$SNAP")
PIF_URL=$(sed -n 's/^PIF_URL=//p' "$SNAP")
PIF_SHA=$(sed -n 's/^PIF_SHA256=//p' "$SNAP")
[ -n "$TEE_URL" ] && [ -n "$PIF_URL" ] || die "tools/upstream.lock is incomplete"

fetch() { # url sha outfile
    local url="$1" sha="$2" out="$3" got
    if [ -s "$out" ] && [ "$($SHA_TOOL "$out" | awk '{print $1}')" = "$sha" ]; then
        say "  cached   $(basename "$out")"
        return 0
    fi
    say "  fetching $(basename "$out")"
    curl -fsSL --retry 3 -m 300 -o "$out.tmp" "$url" || die "download failed: $url"
    got=$($SHA_TOOL "$out.tmp" | awk '{print $1}')
    [ "$got" = "$sha" ] || { rm -f "$out.tmp"; die "checksum mismatch for $(basename "$out"): got $got want $sha"; }
    mv -f "$out.tmp" "$out"
}

say "==> upstream payloads"
fetch "$TEE_URL" "$TEE_SHA" "$UP/teesimulator-rs.zip"
fetch "$PIF_URL" "$PIF_SHA" "$UP/playintegrityfork.zip"

# ---------------------------------------------------------------- stage ------
say "==> staging module sources"
rm -rf "$STAGE"
mkdir -p "$STAGE/lib" "$STAGE/zygisk" "$STAGE/tee"
cp -a "$SRC/." "$STAGE/"
rm -f "$STAGE/README.md" 2>/dev/null || true
# the verify-src Java is repo-only, never shipped
rm -rf "$STAGE/verify-src" 2>/dev/null || true

TMPEX="$BUILD/extract"
rm -rf "$TMPEX"; mkdir -p "$TMPEX/tee" "$TMPEX/pif"
unzip -qq -o "$UP/teesimulator-rs.zip" -d "$TMPEX/tee"
unzip -qq -o "$UP/playintegrityfork.zip"  -d "$TMPEX/pif"

# --- TEESimulator-RS payload ---
[ -f "$TMPEX/tee/classes.dex" ] || die "TEESimulator-RS zip: classes.dex missing"
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
    [ -d "$TMPEX/tee/lib/$abi" ] || continue
    mkdir -p "$STAGE/lib/$abi"
    cp -f "$TMPEX/tee/lib/$abi"/*.so "$STAGE/lib/$abi/"
done
[ -f "$STAGE/lib/arm64-v8a/libTEESimulator.so" ] || die "TEESimulator-RS: arm64 libTEESimulator.so missing"
[ -f "$STAGE/lib/arm64-v8a/libinject.so" ]       || die "TEESimulator-RS: arm64 libinject.so missing"
[ -f "$STAGE/lib/arm64-v8a/libsupervisor.so" ]   || die "TEESimulator-RS: arm64 libsupervisor.so missing"
cp -f "$TMPEX/tee/classes.dex" "$STAGE/tee_classes.dex"
cp -f "$TMPEX/tee/keybox.xml"  "$STAGE/tee/keybox.xml"
cp -f "$TMPEX/tee/target.txt"  "$STAGE/tee/target.txt"
[ -f "$TMPEX/tee/sepolicy.rule" ] && cp -f "$TMPEX/tee/sepolicy.rule" "$STAGE/sepolicy.rule"

# --- PlayIntegrityFork payload ---
[ -f "$TMPEX/pif/classes.dex" ] || die "PIF zip: classes.dex missing"
cp -f "$TMPEX/pif/classes.dex" "$STAGE/classes.dex"
cp -f "$TMPEX/pif/zygisk/arm64-v8a.so"   "$STAGE/zygisk/arm64-v8a.so"
cp -f "$TMPEX/pif/zygisk/armeabi-v7a.so" "$STAGE/zygisk/armeabi-v7a.so"
[ -f "$TMPEX/pif/example.pif.prop" ] && cp -f "$TMPEX/pif/example.pif.prop" "$STAGE/example.pif.prop"

# ------------------------------------------------------------- byte-patch ----
say "==> byte-patching hard-coded paths"
python3 - "$STAGE" <<'PYEOF'
import sys, os, re, zlib, hashlib, struct

stage = sys.argv[1]
fail = []

# ---------------------------------------------------------------------------
# 1) PIF zygisk libs: "/data/adb/modules/playintegrityfix/" (35 B)
#                    -> "/data/adb/modules/keybox/" + 10 slashes (35 B)
#    POSIX collapses //, so the path still resolves to the same file.
# ---------------------------------------------------------------------------
OLD = b'/data/adb/modules/playintegrityfix/'
NEW = b'/data/adb/modules/keybox/' + b'/' * (len(OLD) - len(b'/data/adb/modules/keybox/'))
assert len(OLD) == len(NEW)

for abi in ('arm64-v8a', 'armeabi-v7a'):
    p = os.path.join(stage, 'zygisk', abi + '.so')
    d = open(p, 'rb').read()
    before = d.count(OLD)
    d = d.replace(OLD, NEW)
    open(p, 'wb').write(d)
    after = d.count(b'/data/adb/modules/keybox/')
    print(f"  {abi}.so: {before} refs patched, {after} keybox refs now")
    if before < 5:
        fail.append(f"{abi}.so: expected >=5 hard-coded refs, found {before} — upstream changed?")
    for m in re.finditer(rb'/data/adb/modules/([A-Za-z0-9_.-]+)', d):
        if m.group(1) != b'keybox':
            fail.append(f"{abi}.so: stray module ref {m.group(0)[:60]!r}")
    if b'playintegrityfix/' in d:
        fail.append(f"{abi}.so: unpatched playintegrityfix path remains")

# ---------------------------------------------------------------------------
# 2) TEESimulator-RS dex — the engine's config dir becomes KeyBox's PRIVATE
#    data dir (/data/adb/keybox, 0700 root) instead of the shared, world-
#    readable /data/adb/tricky_store. Three string_ids are affected:
#      #826 "/data/adb/modules/tricky_store/libcertgen.so"  (44 B)
#      #827 "/data/adb/tricky_store"                        (22 B)
#      #828 "/data/adb/tricky_store/logs"                   (27 B)
#    DEX requires string_ids to be sorted by UTF-16 code unit order (ART's
#    DexFileVerifier rejects unsorted tables), and indices are referenced from
#    the whole file — so we may NOT re-sort. The replacements are chosen to
#    keep the SAME LENGTH and the SAME SORT POSITION:
#      826 "/data/adb/keybox/./././././././libcertgen.so"  (< .../keybox//////)
#      827 "/data/adb/keybox//////"        (POSIX collapses //, resolves to the dir)
#      828 "/data/adb/keybox///////logs"   (ditto, → .../keybox/logs)
#    "keybox" < "modules" and "keybox" < "tricky_store" for the neighbours, and
#    '.' (0x2E) < '/' (0x2F) keeps 826 before 827. A hard guard below re-checks
#    both sort order and length before anything is written.
# ---------------------------------------------------------------------------
dex_path = os.path.join(stage, 'tee_classes.dex')
raw = open(dex_path, 'rb').read()
if raw[:4] != b'dex\n':
    raise SystemExit('tee_classes.dex: bad magic')

d = bytearray(raw)
u32 = lambda buf, off: struct.unpack_from('<I', buf, off)[0]
sids_size = u32(d, 56)
sids_off = u32(d, 60)

def read_uleb(buf, off):
    result = 0; shift = 0
    while True:
        b = buf[off]; off += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, off

def get_string(off_so):
    ln, p = read_uleb(d, off_so)
    return bytes(d[p:p + ln])

def set_string(off_so, newval):
    ln, p = read_uleb(d, off_so)
    assert len(newval) == ln, (len(newval), ln, newval)
    d[p:p + ln] = newval

S_LIB = '/data/adb/modules/tricky_store/libcertgen.so'
S_CFG = '/data/adb/tricky_store'
S_LOG = '/data/adb/tricky_store/logs'

N_LIB = '/data/adb/keybox/./././././././libcertgen.so'
assert len(N_LIB) == len(S_LIB), (len(N_LIB), len(S_LIB))
N_CFG = '/data/adb/keybox' + '/' * (len(S_CFG) - len('/data/adb/keybox'))
N_LOG = N_CFG + '/logs'
assert len(N_CFG) == len(S_CFG) and len(N_LOG) == len(S_LOG)

all_old = [(i, get_string(u32(d, sids_off + 4 * i))) for i in range(sids_size)]
before = [v for _, v in all_old]
if any(before[i] > before[i + 1] for i in range(len(before) - 1)):
    raise SystemExit('tee_classes.dex: upstream string_ids not sorted — unexpected')

mapping = {S_LIB.encode(): N_LIB.encode(), S_CFG.encode(): N_CFG.encode(), S_LOG.encode(): N_LOG.encode()}
patched = 0
for i, v in all_old:
    # exact match only (MUTF-8 bytes; these three are pure ASCII)
    if v in mapping:
        set_string(u32(d, sids_off + 4 * i), mapping[v])
        patched += 1

after = [get_string(u32(d, sids_off + 4 * i)) for i in range(sids_size)]
if any(after[i] > after[i + 1] for i in range(len(after) - 1)):
    bad = [i for i in range(len(after) - 1) if after[i] > after[i + 1]]
    raise SystemExit(f'tee_classes.dex: patched string_ids no longer sorted at {bad[:5]}')

# recompute the DEX header: SHA-1 signature (bytes 12..31) over bytes 32..end,
# Adler-32 checksum (bytes 8..11) over bytes 12..end — ART verifies both.
sig = hashlib.sha1(bytes(d[32:])).digest()
d[12:32] = sig
struct.pack_into('<I', d, 8, zlib.adler32(bytes(d[12:])) & 0xffffffff)

open(dex_path, 'wb').write(bytes(d))
leftover = bytes(d).count(b'tricky_store')
kb_refs = bytes(d).count(b'/data/adb/keybox')
print(f"  tee_classes.dex: {patched} string id(s) patched, {kb_refs} keybox refs, leftover tricky_store={leftover}")
if patched != 3:
    fail.append(f"tee_classes.dex: expected 3 strings patched, did {patched}")
if leftover != 0:
    fail.append(f"tee_classes.dex: {leftover} tricky_store refs remain")
if N_CFG.encode() not in bytes(d) or N_LOG.encode() not in bytes(d) or N_LIB.encode() not in bytes(d):
    fail.append("tee_classes.dex: expected padded path forms not found")

if fail:
    for x in fail: print("PATCH FAIL:", x, file=sys.stderr)
    sys.exit(1)
print("  byte-patch OK")
PYEOF

# --------------------------------------------------------------- guards ------
say "==> guards"
python3 - "$STAGE" <<'PYEOF'
import sys, os, re
stage = sys.argv[1]
errs = []

# binary artifacts must not reference ANY other module id
for root, _, files in os.walk(stage):
    for fn in files:
        p = os.path.join(root, fn)
        rel = os.path.relpath(p, stage)
        if fn.endswith(('.so', '.dex')):
            d = open(p, 'rb').read()
            for m in re.finditer(rb'/data/adb/modules/([A-Za-z0-9_.-]+)', d):
                if m.group(1) not in (b'keybox',):
                    errs.append(f"{rel}: stray module reference {m.group(0)[:70]!r}")

# scripts / props must not hard-code another module id (even in comments they must not point at a real path)
for root, _, files in os.walk(stage):
    for fn in files:
        if fn.endswith(('.sh', '.prop', '.rule', '.txt')) or fn == 'daemon':
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, stage)
            t = open(p, 'r', errors='ignore').read()
            for bad in ('modules/playintegrityfix', 'modules/playintegrityfork', 'modules/playintegritynext'):
                if bad in t:
                    errs.append(f"{rel}: hard-coded {bad}")

# required payload present
need = ['daemon', 'tee_classes.dex', 'classes.dex', 'zygisk/arm64-v8a.so', 'zygisk/armeabi-v7a.so',
        'lib/arm64-v8a/libTEESimulator.so', 'lib/arm64-v8a/libinject.so', 'lib/arm64-v8a/libsupervisor.so',
        'tee/keybox.xml', 'tee/target.txt', 'common/kb_pif.sh', 'common/kb_engine.sh', 'ui.sh', 'webroot/index.html']
for n in need:
    if not os.path.exists(os.path.join(stage, n)):
        errs.append(f"missing required payload: {n}")

if errs:
    for e in errs: print("GUARD FAIL:", e, file=sys.stderr)
    sys.exit(1)
print("  guards OK")
PYEOF

# ------------------------------------------------------- perms + package -----
say "==> permissions + package"
find "$STAGE" -name '*.sh' -exec chmod 755 {} +
chmod 755 "$STAGE/daemon" 2>/dev/null || true
chmod 644 "$STAGE"/*.dex "$STAGE"/zygisk/*.so "$STAGE"/example.pif.prop "$STAGE"/module.prop "$STAGE"/sepolicy.rule 2>/dev/null || true
find "$STAGE/lib" -name '*.so' -exec chmod 644 {} + 2>/dev/null || true
chmod 644 "$STAGE"/tee/keybox.xml "$STAGE"/tee/target.txt 2>/dev/null || true
chmod 755 "$STAGE"/META-INF/com/google/android/update-binary 2>/dev/null || true

# CRLF normalise all text files
python3 - "$STAGE" <<'PYEOF'
import sys, os
stage = sys.argv[1]
for root, _, files in os.walk(stage):
    for fn in files:
        if fn.endswith(('.sh', '.prop', '.txt', '.rule', '.md')) or fn == 'daemon':
            p = os.path.join(root, fn)
            b = open(p, 'rb').read()
            if b'\r\n' in b:
                open(p, 'wb').write(b.replace(b'\r\n', b'\n'))
PYEOF

VER=$(sed -n 's/^version=v//p' "$STAGE/module.prop")
[ -n "$VER" ] || die "no version in module.prop"
OUT="$DIST/KeyBox-v$VER.zip"
rm -f "$OUT"
( cd "$STAGE" && zip -qr9 "$OUT" . )
say "==> built $OUT ($(wc -c < "$OUT" | tr -d ' ') bytes)"
# quick listing of the top level
unzip -l "$OUT" | awk '{print $4}' | grep -E '^[^/]+$' | sed 's/^/    /'
