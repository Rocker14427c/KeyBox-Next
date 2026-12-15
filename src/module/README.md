# KeyBox-Next 🍭 v0.2.1

**Author:** Rocker14427c 😋
**Description:** `Status:- 🟢🟢🟢 🥳` — three dots: `basic` · `device` · `strong` (green = pass, red = fail; 🥳 shown only when all three pass). Right after install it reads `Status:- ⏳ waiting for reboot` until the first boot check.

A KernelSU / APatch / Magisk module that keeps your Play Integrity passing —
**all-in-one**: it bundles the attestation engine *and* the fingerprint hook, verifies
both halves for real, and auto-repairs either one when it goes stale.

## What's new in v0.2.1

- **Fixed: on-device keybox evaluation.** Android's toybox `grep` has no GNU `\|`
  alternation, so the BRE gates (`"AndroidAttestation\|<Keybox"`) silently matched
  nothing on-device → every keybox reported *"not a keybox"* and every downloaded
  source *"decode failed"*. All such gates now use `grep -E`.
- **Fixed: bundled engine shown as "not running".** `app_process --nice-name`
  wipes the process cmdline (ART re-writes the argv block), so the old
  cmdline-based liveness check could never succeed. Liveness now reads
  `/proc/<pid>/maps` for `tee_classes.dex` / the private `libcertgen.so`, falls
  back to cwd, and the start path has a 30 s cooldown (no more duplicate launches
  every watchdog tick).
- **Instant WebUI.** `status` is answered from a cached snapshot in the same
  script with nothing sourced (one `stat` + `cat`), evaluation results are cached
  by input signature, `dumpsys` (GMS version) is cached for 12 h, and the heavy
  libraries are only sourced by the commands that need them. Update polling uses a
  cheap `upd` flag instead of re-evaluating the full status every 2.5 s.
- **Module renamed to "KeyBox-Next 🍭"**, description now `Status:- ⏳ waiting for
  reboot` on install and `Status:- 🟢🟢🟢` / `Status:- 🟢🟢🟢 🥳` afterwards.
- **updateJson** — the root manager now shows updates straight from the repo
  (`/update.json` → `dist/KeyBox-v0.2.1.zip`): install the new zip from there.

## v0.2.0 — all-in-one

- **Bundled attestation engine.** TEESimulator-RS (v6.0.1-307) ships inside the module,
  byte-patched to read its config from KeyBox's own private directory
  (`/data/adb/keybox`, 0700) instead of a shared well-known path. No separate
  TrickyStore/TEESimulator module needed.
- **Bundled fingerprint hook.** PlayIntegrityFork v19 (`classes.dex` + `zygisk/`),
  patched to keep its configs in the same module directory
  (`/data/adb/modules/keybox/custom.pif.prop`).
- **Fingerprint auto-repair.** KeyBox treats the PIF config like the keybox:
  validates it, estimates its expiry, fetches fresh passing prints from live sources
  (Canary Miner `devices/*.pif.prop`, Integrity-Box `meow.prop`), scores them, installs
  the best one atomically, restarts Play services, and rolls back a candidate that
  fails validation.
- **TEE patch sync.** The fingerprint's `SECURITY_PATCH` is written into the engine's
  `security_patch.txt` so the attestation patch level always matches the Build patch
  level (a mismatch drops DEVICE).
- **Smarter status.** The three dots now reflect the fingerprint and Zygisk state too:
  a valid keybox with no Zygisk provider honestly reports BASIC with a note.
- **Conflict shield.** Other PlayIntegrityFix-family modules (and, when the bundled
  engine is in use, external attestation engines) are disabled so they cannot fight
  the bundled pair; restored on uninstall.
- **Magisk denylist clean-up.** On Magisk installs, `com.google.android.gms` and
  `com.android.vending` are removed from the denylist (the PIFork-compatible setup).
- **External engines still honoured.** If you prefer your own TrickyStore /
  TEESimulator / Oh My Keymint, set `use_bundled=0` — KeyBox keeps using it and
  migrates a keybox you already have.

## What it actually does

Every check is backed by verifiable evidence — no fake status:

1. **Real X.509 verification** of the keybox in use (Java crypto via `app_process` +
   a compiled DEX; pure-awk DER parser as a fallback). It checks the certificate
   chain signature, that the chain reaches a root, that the private key matches the
   leaf, and reads the leaf serial + expiry.
2. **Google ground truth**: the official revocation list
   (`android.googleapis.com/attestation/status`) and the attestation root pins
   (`android.googleapis.com/attestation/root`).
3. **Fingerprint facts**: parses the active PIF prop, verifies the
   `google/<product>/<device>:…` fingerprint shape, reads its `SECURITY_PATCH` and
   derives an expiry, and checks that the engine's patch level matches the Build's.
4. **Environment facts**: which attestation engine is active and alive
   (bundled TEESimulator-RS, external TEESimulator-RS, TrickyStore, TrickyStoreOSS,
   TEESimulator, Oh My Keymint), whether GMS is a target, whether a Zygisk provider
   is present, and the security patch dates.

### The three dots

| dot | tier   | green when… |
|-----|--------|-------------|
| 1   | basic  | keybox present, chain valid, not revoked/expired/tampered (or PIF covers basic with no keybox) |
| 2   | device | dot 1 + engine present & running + GMS targeted + valid fingerprint + a Zygisk provider |
| 3   | strong | dot 2 + keybox chains to a pinned Google hardware root + not AOSP + patch fresh (≤400 d) + keybox and fingerprint not expiring within a day + TEE/Build patch levels match |

> Honest caveat: no root module can query Google's Play Integrity verdict without an
> app secret, so "strong" here means *every precondition Google requires is verified
> on-device*. Confirm with a Play Integrity checker app.

## Auto-repair

If the keybox is missing, revoked, expired, tampered, or expires within a day, KeyBox
searches the enabled sources, downloads + decodes + verifies each candidate, ranks the
valid ones by remaining lifetime and source reliability, backs up the old keybox
(`/data/adb/keybox/backups/`), installs the best one atomically (chmod 600), tells the
attestation engine to reload, and restarts Play services so the next check uses it.
The same loop runs for the fingerprint: it is re-validated every cycle and replaced
when invalid, stale or about to expire. Both auto-repairs are independently optional
(`custom_keybox`, `custom_pif`).

## Sources (all toggleable in the WebUI)

| id | source |
|----|--------|
| takr | keybox.kowx712.cc live API + rawbin mirror |
| specter | rawbin.dpejoh.com catalog (multi-provider, non-TAKR) |
| alwaysstrong | evoker.qzz.io/key |
| yurikey | github.com/Yurii0307/yurikey |
| integritybox | MeowDump/Integrity-Box "Megatron" feed (10-layer encoded) |
| ddex | dare-devil-ex/keyboxxBot keybox.xml |

Fingerprint sources:

| id | source |
|----|--------|
| pif_canary | Vagelis1608/get_the_canary_miner `devices/*.pif.prop` (Google Canary builds) |
| pif_meow | MeowDump/Integrity-Box `meow.prop` (Pixel 11 / cubs beta) |

## Battery-friendly scheduling

- ONE lightweight loop (60 s wake-up slices so a WebUI interval change applies within
  a minute); work happens only when a check is due (default every 3 h, configurable
  15 min – 24 h).
- CRL fetched at most once per 6 h, catalog at most once per 30 min, fingerprint
  source listing at most once per 6 h (all cached on disk).
- Healthy keybox + healthy fingerprint → the scheduled check is a local file read; no
  network. The same wake-up checks the bundled daemon is alive and restarts it if not.
- Expiring keybox (≤ 1 day) or fingerprint (≤ 2 days) → re-checked hourly.

## WebUI

Open the module's WebUI (KernelSU / APatch / MMRL):
- status hero with the three check icons + full evidence list (keybox, fingerprint,
  patch levels, engine, zygisk)
- auto update / notification / custom keybox / custom fingerprint toggles
- check interval picker (presets + custom minutes)
- update now · re-check now · restore last backup
- sources page with per-source switches
- activity log page

## Action button

Runs `action.sh`: prints the current verdict with real evaluation, finds + installs the
best keybox and fingerprint if needed, and shows the resulting 🟢/🔴 estimate.

## Requirements

- Android 10+ (arm64 recommended; the bundled fingerprint hook is ARM-only).
- A Zygisk provider (Zygisk Next, ReZygisk, etc.) for the fingerprint hook.

## Files

```
action.sh              manual update (Action button)
service.sh             boot + background loop (keybox + fingerprint + daemon liveness)
post-fs-data.sh        early boot housekeeping + Magisk denylist clean-up
uninstall.sh           restore description, stop daemon
ui.sh                  WebUI bridge (status/config/set/check/update/log/sources/backup)
customize.sh           installer
module.prop            module identity + dots description
common/kb_lib.sh       config/state store, downloader, decoder, notify, lock
common/kb_eval.sh      keybox evaluator (Java path + awk fallback, CRL, pins)
common/kb_der.awk      pure-awk DER reader
common/kb_sources.sh   CRL/roots/catalog refresh + candidate builders
common/kb_engine.sh    engine detection, bundled-engine management, integrity status logic
common/kb_pif.sh       fingerprint subsystem (sources, scoring, install, rollback, sync)
common/kb_conflict.sh  conflict shield for rival modules
common/kb_core.sh      check → search → install → reload
bin/verify.dex         compiled crypto verifier (runs via app_process)
webroot/index.html     WebUI (self-contained)
tee_classes.dex        bundled TEESimulator-RS classes (patched config dirs)
daemon                 bundled TEESimulator-RS launcher
libTEESimulator.so     bundled engine (per-ABI copies under lib/<abi>/ + root)
inject, supervisor     bundled engine helpers
libcertgen.so          bundled native certificate generator (arm64-v8a)
zygisk/*.so            bundled PlayIntegrityFork hook (arm64-v8a, armeabi-v7a)
classes.dex            bundled PlayIntegrityFork zygisk classes
example.pif.prop       PIFork profile reference
sepolicy.rule          SELinux policy for the bundled engine
tee/keybox.xml         AOSP software seed keybox (BASIC only, replaced on first repair)
tee/target.txt         engine default target list
```

Runtime data: `/data/adb/keybox/` (config, state, cache, backups, logs, tmp).
The bundled engine's config (keybox.xml, target.txt, security_patch.txt) also lives
there, private to KeyBox (0700). The fingerprint config is
`/data/adb/modules/keybox/custom.pif.prop`.

## Building

```
./tools/build.sh            # use cached upstream zips in build/upstream
./tools/build.sh --refresh  # re-download upstream zips (sha256-verified)
```

Output: `dist/KeyBox-v0.2.1.zip`. The build vendors two GPLv3 upstreams pinned in
`tools/upstream.lock`:

- Enginex0/TEESimulator-RS v6.0.1-307 (GPLv3)
- osm0sis/PlayIntegrityFork v19 (GPLv3)

Their DEX/SO payloads are byte-patched at build time (sort-preserving DEX string
edits + same-length SO path patches) with hard guards so a mismatch fails the build.
Licences: `LICENSE` (project), `src/licenses/GPL-3.0.txt` (upstream).

## Credits

- Enginex0 — TEESimulator-RS
- osm0sis — PlayIntegrityFork
- kowx712 — TAKR keybox API
- dpejoh — rawbin catalog
- Evokerr — AlwaysStrong keybox feed
- MeowDump — Integrity-Box feed
- Vagelis1608 — get_the_canary_miner
