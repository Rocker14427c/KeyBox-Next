#!/system/bin/sh
# KeyBox — installer (Magisk / KernelSU / APatch compatible).
# Author: Rocker14427c 😋   v0.2.1
#
# All-in-one install: KeyBox bundles TEESimulator-RS (keystore attestation
# engine) and a PlayIntegrityFork build (fingerprint hook). No external module
# is needed. An existing external engine's keybox is migrated so switching is
# seamless.

SKIPUNZIP=0
[ -z "$MODPATH" ] && MODPATH="${MODPATH:-/data/adb/modules_update/keybox}"

ui_print " "
ui_print "  ██╗  ██╗███████╗██╗   ██╗██████╗  ██████╗ ██╗  ██╗"
ui_print "  ██║ ██╔╝██╔════╝╚██╗ ██╔╝██╔══██╗██╔═══██╗╚██╗██╔╝"
ui_print "  █████╔╝ █████╗   ╚████╔╝ ██████╔╝██║   ██║ ╚███╔╝ "
ui_print "  ██╔═██╗ ██╔══╝    ╚██╔╝  ██╔══██╗██║   ██║ ██╔██╗ "
ui_print "  ██║  ██╗███████╗   ██║   ██████╔╝╚██████╔╝██╔╝ ██╗"
ui_print "  ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚═════╝  ╚═════╝ ╚═╝  ╚═╝"
ui_print "        KeyBox-Next v0.2.1  by Rocker14427c 😋"
ui_print "        all-in-one: TEE attestation + fingerprint"
ui_print " "

# --- check Android version (10+) -------------------------------------------
_api="$(getprop ro.build.version.sdk 2>/dev/null)"
case "$_api" in ''|*[!0-9]*) _api=0;; esac
if [ "$_api" -lt 29 ] 2>/dev/null; then
    ui_print "! Android 10+ required (SDK $_api detected)"
    ui_print "! continuing anyway — the bundled engine may not work"
fi

# --- architecture ------------------------------------------------------------
case "$ARCH" in
    arm64) ABI_DIR="arm64-v8a" ;;
    arm)   ABI_DIR="armeabi-v7a" ;;
    x64)   ABI_DIR="x86_64" ;;
    x86)   ABI_DIR="x86" ;;
    *)     ABI_DIR="arm64-v8a" ;;
esac
ui_print "- Device platform: ${ARCH:-unknown} (using $ABI_DIR)"

# --- drop ABI payloads not needed by this device -----------------------------
# The zip carries all four ABIs for the bundled TEESimulator-RS; prune the rest
# so the module dir only holds what the device can load (and takes less space).
for _a in arm64-v8a armeabi-v7a x86 x86_64; do
    [ "$_a" = "$ABI_DIR" ] && continue
    rm -rf "$MODPATH/lib/$_a" 2>/dev/null
done
if [ "$ABI_DIR" != "arm64-v8a" ] && [ "$ABI_DIR" != "armeabi-v7a" ]; then
    ui_print "! no fingerprint hook for $ABI_DIR (bundled Fork is ARM-only)"
    ui_print "! BASIC/DEVICE will work; the fingerprint half will not load"
fi

# --- install the engine payload for this ABI ---------------------------------
if [ -f "$MODPATH/lib/$ABI_DIR/libTEESimulator.so" ]; then
    cp -f "$MODPATH/lib/$ABI_DIR/libTEESimulator.so" "$MODPATH/libTEESimulator.so" 2>/dev/null
fi
if [ -f "$MODPATH/lib/$ABI_DIR/libinject.so" ]; then
    cp -f "$MODPATH/lib/$ABI_DIR/libinject.so" "$MODPATH/inject" 2>/dev/null
fi
if [ -f "$MODPATH/lib/$ABI_DIR/libsupervisor.so" ]; then
    cp -f "$MODPATH/lib/$ABI_DIR/libsupervisor.so" "$MODPATH/supervisor" 2>/dev/null
fi
if [ -f "$MODPATH/lib/$ABI_DIR/libcertgen.so" ]; then
    cp -f "$MODPATH/lib/$ABI_DIR/libcertgen.so" "$MODPATH/libcertgen.so" 2>/dev/null
    ui_print "✔ native certificate generator: $ABI_DIR"
fi
rm -rf "$MODPATH/lib" 2>/dev/null

if [ ! -f "$MODPATH/libTEESimulator.so" ]; then
    ui_print "! bundled TEESimulator-RS payload missing for $ABI_DIR"
    ui_print "! the module will fall back to an external engine if one is installed"
fi

# --- permissions -------------------------------------------------------------
set_perm_recursive "$MODPATH" 0 0 0755 0644
for _f in service.sh action.sh post-fs-data.sh uninstall.sh ui.sh daemon inject supervisor; do
    [ -f "$MODPATH/$_f" ] && set_perm "$MODPATH/$_f" 0 0 0755
done
for _d in common bin webroot tee; do
    [ -d "$MODPATH/$_d" ] && set_perm "$MODPATH/$_d" 0 0 0755
done
[ -f "$MODPATH/libTEESimulator.so" ] && set_perm "$MODPATH/libTEESimulator.so" 0 0 0755
[ -f "$MODPATH/libcertgen.so" ] && set_perm "$MODPATH/libcertgen.so" 0 0 0755
[ -f "$MODPATH/bin/verify.dex" ] && set_perm "$MODPATH/bin/verify.dex" 0 0 0644
[ -f "$MODPATH/zygisk/arm64-v8a.so" ] && set_perm "$MODPATH/zygisk/arm64-v8a.so" 0 0 0644
[ -f "$MODPATH/zygisk/armeabi-v7a.so" ] && set_perm "$MODPATH/zygisk/armeabi-v7a.so" 0 0 0644

# --- seed the private config dir (0700) ---------------------------------------
# Everything KeyBox owns — the keybox, target list, patch level, hbk seed and
# the managed fingerprint — lives in /data/adb/keybox (0700 root:root).
# Nothing here is world-readable.
mkdir -p /data/adb/keybox/cache /data/adb/keybox/logs /data/adb/keybox/tmp /data/adb/keybox/backups 2>/dev/null
chmod 700 /data/adb/keybox 2>/dev/null
for _d in cache logs tmp backups; do chmod 700 "/data/adb/keybox/$_d" 2>/dev/null; done
# the bundled engine's dex is byte-patched to load its native cert generator
# from this private dir (executable inside a 0700 root-only directory)
if [ -f "$MODPATH/libcertgen.so" ]; then
    cp -f "$MODPATH/libcertgen.so" /data/adb/keybox/libcertgen.so 2>/dev/null
    chmod 755 /data/adb/keybox/libcertgen.so 2>/dev/null
fi

# --- engine discovery report ---------------------------------------------------
if [ -d /data/adb/modules/tricky_store ] && [ ! -f /data/adb/modules/tricky_store/disable ]; then
    if grep -qa "TEESimulator" /data/adb/modules/tricky_store/module.prop 2>/dev/null; then
        ui_print "✔ external TEESimulator-RS found — it will be used instead of the bundled one"
    else
        ui_print "✔ external TrickyStore-class engine found — it will be used instead of the bundled one"
    fi
elif [ -d /data/adb/modules/teesim ] && [ ! -f /data/adb/modules/teesim/disable ]; then
    ui_print "✔ external TEESimulator (JingMatrix) found — it will be used instead of the bundled one"
elif [ -d /data/adb/modules/oh_my_keymint ] && [ ! -f /data/adb/modules/oh_my_keymint/disable ]; then
    ui_print "✔ external Oh My Keymint found — it will be used instead of the bundled one"
else
    ui_print "✔ no external engine — using the bundled TEESimulator-RS"
fi

# --- PIF/zygisk report ----------------------------------------------------------
_pif=0
for _d in playintegrityfix playintegrityfork playintegritynext; do
    if [ -d "/data/adb/modules/$_d" ] && [ ! -f "/data/adb/modules/$_d/disable" ]; then _pif=1; fi
done
if [ "$_pif" = "1" ]; then
    ui_print "! another PlayIntegrityFix module found — KeyBox's own Fork replaces it"
fi
_zyg=0
for _z in zygisksu rezygisk yukizygisk onyxzygisk; do
    [ -d "/data/adb/modules/$_z" ] && _zyg=1
done
if [ "$_zyg" = "0" ]; then
    ui_print "! no Zygisk provider found (Zygisk Next / ReZygisk / NeoZygisk / built-in)"
    ui_print "! install one, or the fingerprint hook will not load"
else
    ui_print "✔ Zygisk provider present"
fi

# --- initial indicator: waiting for reboot --------------------------------------
# Nothing is evaluated at install time: the engine only starts after a reboot,
# so any "result" now would be fiction. The description says so until the
# first boot check replaces it with the real dots.
_prop="$MODPATH/module.prop"
if [ -f "$_prop" ]; then
    awk '!done && /^description=/ { print "description=Status:- ⏳ waiting for reboot"; done=1; next } { print }' \
        "$_prop" > "$_prop.tmp" 2>/dev/null && mv -f "$_prop.tmp" "$_prop" 2>/dev/null
    chmod 644 "$_prop" 2>/dev/null
fi

ui_print " "
ui_print "  After reboot:"
ui_print "   • tap Action once to fetch the best keybox + fingerprint now,"
ui_print "   • or open the WebUI to tune intervals, sources and toggles."
ui_print "  The module works fully automatically after the first boot."
ui_print " "
ui_print "  The description shows three dots — 🟢 pass · 🔴 fail (basic · device · strong)."
ui_print " "
exit 0
