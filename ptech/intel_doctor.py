#!/usr/bin/env python3
"""PTech Intel-only doctor for hao (fork pamplemouche/hao).

Purpose: tell an Intel-only user, BEFORE any multi-GB download, exactly
which hao store rows can be satisfied from their cache / public downloads /
made-on-mac producers, and which rows are release-asset-only today.

Honesty rules (audit 2026-12-21): a status is a promise only when proven.
- "present" requires a sha256 match when a pin is known; an existing but
  unverified store path is "present-unverified", never proof.
- "recompilable-x86_64" requires an x86_64 target in targets.json (arch
  "none"/"source" rows are archives/caches/seeds: "producer-in-checkout",
  with their `needs`, not recompilable). Even then it is unproven here:
  several targets need the macOS 26 SDK / codesign, which this doctor
  does not check.
- "producer-linux-proven" (audit 2026-12-21, Linux x86_64, python3.12,
  umask 022): the producer code was executed here on simulated inputs /
  the checkout's own tests (see LINUX_PROVEN). It proves the producer,
  NOT the row: real inputs must still be supplied (their own rows carry
  that), and no pinned sha256 was reproduced. Every other made-on-mac /
  producer-in-checkout row is Mac-only as-is, with the exact tool named
  in MAC_ONLY (hdiutil, /usr/bin/aea, codesign, ditto, cp -c, ld64...).
- Scope is every row of release-classes.json, not the mbp92 profile's
  required closure: "not-in-release" rows may be irrelevant, and
  buildable=False whenever anything is blocked OR merely unproven.

No network, no disk writes (except --place, opt-in, copy-only into store/).
Stdlib only. Exit 0 = proven buildable, 2 = blocked or unproven.
"""
import argparse, hashlib, json, os, shutil, sys, tempfile

# Cache filenames a PTech user may already hold -> hao download row.
# A filename alone never satisfies a row: sha256 decides (--verify/--place).
CACHE_PIECES = {
    "Kernel_Debug_Kit_26.7.3_build_25G342.dmg": "kdk",
    "OpenCore-1.0.5-RELEASE.zip": "opencore_release",
    "OpenCore-1.0.8-RELEASE.zip": None,  # PTech pin, NOT hao pin: warn
    "UniversalMac_27.2.1_26B131_Restore.ipsw": "ipsw_27_0",
    "InstallAssistant.pkg": "installer",
    "Universal-Binaries.dmg": "psp_2.0.5",
    "InstallAssistant-25G342.pkg": "installer",
    "PatcherSupportPkg-2.0.5-Universal-Binaries.dmg": "psp_2.0.5",
    "hao-runtime-26B131-497f12609b76-public.tar.gz": "hao_runtime_beta1",
    "hao-runtime-26B131-497f12609b76-fold-witness-public.tar.gz": "hao_runtime_fold_witness_beta1",
}

# Explicit beta profile (ptech/profiles/mbp92-26B131-runtime-beta1.json).
# Verified 2026-12-21 by download + sha256sum -c against the published
# SHA256SUMS of lythka/hao-runtime v0.0.1-beta.1 (unsigned preview).
# Stock payload x86_cache_uuid 262FA161 = family A, same as the c5d0510
# hao_runtime row comment; fold-witness uuid 31DA2287 matches neither
# family B 31C0215A (hao_runtime_fold) nor E3E1E2C9 (fold_catalog), so it
# satisfies NEITHER fold row. Payload row_sha256 computed with
# release/lock.py row_sha256(without aot+definitions).
BETA1_RUNTIME = {
    "tag": "v0.0.1-beta.1", "commit": "497f12609b76", "signed": False,
    "stock": {"file": "hao-runtime-26B131-497f12609b76-public.tar.gz",
              "sha256": "d5b3f8dddb30cb289810624240411ae6d6a28448ed3597404fb92edfaacfbdc2",
              "size": 4296658,
              "payload_row_sha256": "2b0e8e4dc3475c3aa19f39351adc79db765c0be55709dd3c62cd26f05d5e0a5d",
              "manifest_sha256": "c43760e3bbe18f0ac52cd7d2bb3a25284be52dc7487c09dd88408519eff0ba51",
              "x86_cache_uuid": "262FA161F25B34F2B18BC7ED4369D620",
              "store_path": "store/artifacts/hao-runtime-26B131-20261120-497f126-stock/payload"},
    "fold_witness": {"file": "hao-runtime-26B131-497f12609b76-fold-witness-public.tar.gz",
              "sha256": "bbf6d6674ec20895a9fa7253973e9fd327b558d39ff16320f3b9a7f0fdd69070",
              "size": 4295645,
              "payload_row_sha256": "f1042efd24d37e9bd317ce04f0970823f7484b6c0186e2c2fd5ad15f8b96fad3",
              "manifest_sha256": "f353abb764993047e36cd26b1429fc3f5b801866a7514e4c81cea3cac76902ad",
              "x86_cache_uuid": "31DA228748EF3350A12E097B4380DC8F",
              "satisfies": []},
}

# Rows whose producer was EXECUTED on Linux 2026-12-21 (simulated inputs
# or the checkout's tests; real inputs still to supply, pin not reproduced).
LINUX_PROVEN = {
    "python_site": "tests test_python_site 3 ok/1 skip (store réel absent), wheels simulées",
    "qemu_reference_efi": "tests test_qemu_reference 7 ok/1 skip (store réel absent)",
    "darwin27_kernel": "package_kernel simulé sur Mach-O x86_64 factice; extraction IPSW en amont non prouvée",
    "live_text_inputs": "stage_inputs simulé (System+oclp_hardware factices): copie/plist/hash",
    "efi_record": "tests test_efi_record 5/7 sous umask 022; ready() (consommateur, pas make) casse sur /sbin/mount absent",
    "oclp_source": "oclp_source simulé: git archive d'un repo factice; réel = checkout OCLP+patch, git seul",
    "netboot_booter_source": "members/write simulés sur repo iPXE factice, symlink gardé; réel = clone git",
    "shared_cache_builder": "package() simulé (helpers factices au sha, catalogue factice): tar.gz produit",
    "swift_metadata_catalog": "package() simulé + tests swift_catalog_binary/swift_filter/witness 29 ok/2 skip",
    "kernel_repair_efi": "tests intel/kernel/fixes 9 ok/1 skip (KDK réel); needs commpage+kernel+BootKC",
    "kernel_repair_binding": "repair_binding.py: parsing Mach-O pur, aucun outil Mac; needs artifact+BootKC+abi",
}
LINUX_PORTABLE_MADE = {n for n in LINUX_PROVEN}
# Remaining made-on-mac / producer-in-checkout rows: Mac-only AS-IS, exact
# blocker named. A shim may exist (ditto->cp -a, cp -c->reflink, arbre déjà
# extrait) but exact pinned bytes through it are unproven: not promised.
MAC_ONLY = {
    "golden_gate_basesystem": "/usr/bin/aea (ipsw-stream); clé via ipsw pinné macOS",
    "golden_gate_installer_art": "hdiutil attach du DMG (members/write purs si arbre déjà extrait: simulé ok)",
    "golden_gate_userspace": "cp -c clone APFS (GNU cp: exit 1) + ipsw_tool pinné macOS universal",
    "hello_metallib_golden_gate": "worker shader_repair x86_64 Mach-O de la hao app + metallibs IPSW",
    "metallib_repairs_golden_gate": "worker shader_repair x86_64 Mach-O de la hao app + metallibs IPSW",
    "metal_quad_runtime_golden_gate": "worker quad_runtime charge libLLVM.dylib 3802 Mach-O d'OCLP",
    "oclp_hardware": "ditto absent sous Linux (test en erreur); copie seule, shim exact non prouvé",
    "tahoe_basesystem": "donor-inputs: hdiutil/xar/aa/chflags",
    "tahoe_kmutil": "donor-inputs: hdiutil/xar/aa/chflags",
    "tahoe_boot_donors": "tahoe-donors depuis arbre donor; manifest xattrs/st_flags hôte, install guest chflags",
    "tahoe_recovery_donors": "tahoe-donors depuis arbre donor; manifest xattrs/st_flags hôte, install guest chflags",
    "tahoe_driverkit_donors": "tahoe-donors depuis arbre donor; manifest xattrs/st_flags hôte, install guest chflags",
    "tahoe_extensions_donors": "tahoe-donors depuis arbre donor; manifest xattrs/st_flags hôte, install guest chflags",
    "tahoe_native_donors": "codesign ad-hoc de l'image cache CoreWiFi + arbre donor (tests tahoe-donors: 7 erreurs Linux, chflags)",
    "tahoe_kc_builder": "codesign ad-hoc + check cache-dylib (otool/dyld_info)",
    "tahoe_os_cache_x86_64h": "unpack-installer: hdiutil/aa/xar/lsbom/sw_vers/chflags",
    "shared_cache_witness_template": "ld64 -segaddr (lld ne l'implémente pas): linker Xcode; needs runtime-toolchain",
}

BLOCKING = {"release-asset-only", "cache-sha-mismatch", "blocked",
            "download-no-pin"}
UNPROVEN = {"made-on-mac", "recompilable-x86_64", "producer-in-checkout",
            "present-unverified", "cache-unverified", "downloadable-beta",
            "cache-verified-beta"}
# Rows proven non-required for a stock mbp92 build (evidence in checkout):
# - harvested caches/app-metadata are patches with "optional": caches /
#   app-metadata; omitting them loses pre-warming, not boot. Declarative
#   replacements exist in release/cache-requests/*.json.
# - hao_runtime_fold: reason says "dev fold sets only".
# - hao_runtime_fold_catalog: patch variant "cache-catalog" that
#   "replaces": "hao-runtime"; stock profile uses hao_runtime instead.
OPTIONAL_ROWS = {
    "font_registry_golden_gate": "optional patch caches; declarative replacement release/cache-requests/seeds.json",
    "icon_caches_golden_gate": "optional patch caches; declarative replacement release/cache-requests/icons.json",
    "shader_caches_golden_gate": "optional patch caches; declarative replacement release/cache-requests/shaders.json",
    "user_template_golden_gate": "optional patch caches; declarative replacement release/cache-requests/seeds.json",
    "swift_guest_region_26B131": "optional patch app-metadata; capturable after first boot, runtime builds metadata",
}
VARIANT_ONLY_ROWS = {
    "hao_runtime_fold": "dev fold sets only (release-classes reason)",
    "hao_runtime_fold_catalog": "variant cache-catalog replacing hao-runtime; stock profile does not require it",
}
# Checkout files whose sha256 equals the row pin (verified, not assumed).
CHECKOUT_SOURCES = {
    "efi_record_license": ("release/host-tools/oclp-hardware/LICENSE.txt",
                           "88a5f6b6b3fa4ee9578cbc352c64b4e1a74b834a3070fcb176da514a0100eab1"),
}

def load_classes(root):
    with open(os.path.join(root, "release/release-classes.json")) as f:
        return json.load(f)["rows"]

def load_download_pins(root):
    pins = {}
    base = os.path.join(root, "release/inputs")
    for name in sorted(os.listdir(base)):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(base, name)) as f:
                d = json.load(f)
        except Exception:
            continue
        if d.get("class") == "download" and d.get("pins"):
            # golden/26B131 first, then the donor build, then common
            # (17 of 23 download rows are common-only; ignoring them left
            # those rows pinless: unverifiable cache, unplaceable).
            pin = (d["pins"].get("golden/26B131") or d["pins"].get("25G342")
                   or d["pins"].get("common"))
            if pin:
                pins[d["name"]] = pin
    return pins

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# codeid_carrier was "blocked" while intel/shims/codeid/codeid imported the
# deleted Python linker (patches/golden-gate-userspace/src/codeid_carrier.py).
# Fixed 2026-12-21: the linker is Go (producers/runtime/identity/carrier.go,
# identity.Carrier), build() imports cleanly and is simulated-tested
# (intel/shims/codeid/tests). It is recompilable-x86_64 like the other x86_64
# targets, i.e. UNPROVEN here: it needs a clean hao-runtime checkout
# (targets.json needs) and a Mac (clang -arch x86_64, Security SDK, libtool),
# and byte-equality with the pinned row is not proven.

def scan_cache(cache, pins=None):
    # Every downloadable row is recognisable by the basename of its pinned
    # store_path (wheels, python, ipsw_tool, VirtualSMC, HfsPlus...), not
    # only the handful in CACHE_PIECES. Filename never proves: sha decides.
    pieces = dict(CACHE_PIECES)
    for row, pin in (pins or {}).items():
        pieces.setdefault(os.path.basename(pin.get("path", "")), row)
    found, warnings = {}, []
    if not cache or not os.path.isdir(cache):
        return found, warnings
    for dirpath, dirs, files in os.walk(cache):
        dirs.sort()
        for fn in sorted(files):
            if fn in pieces:
                row = pieces[fn]
                path = os.path.join(dirpath, fn)
                if row is None:
                    warnings.append(
                        f"{fn}: pin PTech, hao exige OpenCore 1.0.5 "
                        "(opencore_release), ce fichier ne satisfait pas la row")
                elif row in found:
                    warnings.append(
                        f"{fn}: doublon pour {row}, gardé {found[row]}, "
                        f"ignoré {path} (le sha256 tranchera)")
                else:
                    found[row] = path
    return found, warnings

def load_targets(root):
    try:
        with open(os.path.join(root, "release/build/targets.json")) as f:
            return json.load(f)["targets"]
    except Exception:
        return {}

def target_for_row(root, classes):
    """row -> (target name, target dict), via targets.json `rows` and via
    a producer of the form `release/build/build NAME` (rec_*, ssdinstall
    and friends have an x86_64 target but no `rows` mapping; without this
    they were false release-asset-only blockers)."""
    targets = load_targets(root)
    out = {}
    for name, t in targets.items():
        for row in t.get("rows", []):
            out[row] = (name, t)
    for row, meta in classes.items():
        parts = (meta.get("producer") or "").split()
        if len(parts) >= 2 and parts[0] == "release/build/build" \
                and parts[1] in targets and row not in out:
            out[row] = (parts[1], targets[parts[1]])
    return out

def recompilable_rows(root, classes=None):
    """Rows with a genuinely x86_64-compiled target. Arch "none (...)"/"source"
    is NOT recompilable: those rows are archives, caches, seeds or Apple
    files selected/cut, often needing private harvest inputs."""
    classes = classes if classes is not None else load_classes(root)
    out = {}
    for row, (name, t) in target_for_row(root, classes).items():
        arch = str(t.get("arch", ""))
        if "x86_64" in arch and "Apple binary" not in arch:
            out[row] = name
    return out

# Producer strings in release/inputs/*.json still name the pre-restructure
# layout (src/…, work/…); the code moved, it was not deleted (verified
# 2026-12-26). Resolve those aliases to the real locations instead of
# reporting a false "producer absent". A missing alias target still warns.
PRODUCER_ALIASES = (
    ("work/metallib", "producers/metal/repair/shaderrepair.go"),
    ("work/quad", "producers/metal/quad/quad.go"),
    ("src/kernel/foundation", "producers/kernel/producer.go"),
    ("src/metal/live-text", "metal/live-text/live-text"),
    ("src/cache/metallib/profiles/hello-golden-gate.txt",
     "metal/shaders/metallib/profiles/hello-golden-gate.txt"),
    ("src/cache/metallib/profiles/metallib-repairs-golden-gate.txt",
     "metal/shaders/metallib/profiles/metallib-repairs-golden-gate.txt"),
)

def producer_exists(root, producer):
    producer = producer or ""
    first = producer.split()[0] if producer else ""
    if first and os.path.exists(os.path.join(root, first)):
        return True
    return any(old in producer
               and os.path.exists(os.path.join(root, new))
               for old, new in PRODUCER_ALIASES)

def diagnose(root, cache=None, verify=False, runtime="pin"):
    classes = load_classes(root)
    targets = target_for_row(root, classes)
    recompilable = recompilable_rows(root, classes)
    pins = load_download_pins(root)
    cached, warnings = scan_cache(cache, pins)
    rows = {}
    for name, meta in sorted(classes.items()):
        cls = meta.get("class", "?")
        entry = {"class": cls, "producer": meta.get("producer", ""),
                 "status": "blocked", "detail": ""}
        store_path = None
        for sub in ("golden/26B131", "25G342", "common", ""):
            p = os.path.join(root, "release/inputs", sub, name)
            if os.path.isfile(p):
                with open(p, errors="replace") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) == 2 and parts[1].startswith("store/"):
                            store_path = parts[1]
                break
        if name in pins:
            store_path = pins[name]["path"]
        entry["store_path"] = store_path
        full = os.path.join(root, store_path) if store_path else None
        if full and os.path.exists(full):
            if name in pins and os.path.isfile(full) \
                    and sha256(full) == pins[name]["sha256"]:
                entry["status"] = "present"
                entry["detail"] = "sha256 vérifié: " + store_path
            elif name in pins and os.path.isfile(full):
                entry["status"] = "cache-sha-mismatch"
                entry["detail"] = "store présent mais sha256 != pin: " + store_path
            else:
                entry["status"] = "present-unverified"
                entry["detail"] = "existe, sha256 non vérifiable ici: " + store_path
        elif cls == "download":
            if name not in pins:
                entry["status"] = "download-no-pin"
                entry["detail"] = "aucun pin sha256 dans release/inputs"
            elif name in cached:
                if verify:
                    ok = sha256(cached[name]) == pins[name]["sha256"]
                    entry["status"] = "cache-verified" if ok else "cache-sha-mismatch"
                else:
                    entry["status"] = "cache-unverified"
                entry["detail"] = cached[name]
            else:
                entry["status"] = "downloadable"
                entry["detail"] = "pin sha256 " + pins[name]["sha256"][:12]
        elif cls == "made-on-mac":
            entry["status"] = "made-on-mac"
            detail = entry["producer"] or "producer non nommé"
            if name in LINUX_PROVEN:
                detail += " [producer prouvé Linux simulé, inputs à fournir: " + LINUX_PROVEN[name] + "]"
            if entry["producer"] and not producer_exists(root, entry["producer"]):
                detail += " [producer introuvable tel quel dans le checkout]"
                warnings.append(f"{name}: producer nommé absent du checkout: "
                                + entry["producer"][:80])
            entry["detail"] = detail
        elif cls == "in-checkout":
            # reason names the tracked file; prove it, don't assume it
            rel = (meta.get("reason") or "").split(",")[0].strip()
            if rel and os.path.exists(os.path.join(root, rel)):
                entry["status"] = "present"
                entry["detail"] = rel
            else:
                entry["status"] = "present-unverified"
                entry["detail"] = "in-checkout déclaré, fichier non prouvé: " + rel
        elif name in OPTIONAL_ROWS:
            entry["status"] = "optional-harvested"
            entry["detail"] = OPTIONAL_ROWS[name] + " [absent = pas de pré-chauffage, pas un mur de boot]"
        elif name in VARIANT_ONLY_ROWS:
            entry["status"] = "variant-only"
            entry["detail"] = VARIANT_ONLY_ROWS[name]
        elif name in CHECKOUT_SOURCES:
            rel, pin = CHECKOUT_SOURCES[name]
            path = os.path.join(root, rel)
            if os.path.isfile(path) and sha256(path) == pin:
                entry["status"] = "present"
                entry["detail"] = "présent dans le checkout, sha256 = pin: " + rel
            else:
                entry["status"] = "release-asset-only"
                entry["detail"] = "source checkout absente ou sha != pin: " + rel
        elif cls == "harvested":
            entry["status"] = "release-asset-only"
            entry["detail"] = (entry["producer"] or "harvest sans producer public") \
                + " [harvested: inputs privés/machine de récolte]"
        elif cls == "ours" and name in recompilable:
            entry["status"] = "recompilable-x86_64"
            needs = (targets.get(name, (None, {}))[1].get("needs") or {})
            entry["detail"] = ("release/build/build " + recompilable[name]
                               + (" needs=" + ", ".join(sorted(needs)) if needs else "")
                               + " (SDK macOS/codesign non vérifiés ici)")
        elif cls == "ours" and name in targets:
            tname, t = targets[name]
            entry["status"] = "producer-in-checkout"
            needs = t.get("needs") or {}
            entry["detail"] = ("target " + tname + " arch=" + str(t.get("arch", "?"))
                               + (" needs=" + ", ".join(sorted(needs)) if needs else ""))
        elif cls == "ours" and producer_exists(root, entry["producer"]):
            entry["status"] = "producer-in-checkout"
            entry["detail"] = entry["producer"]
        elif cls == "ours":
            entry["status"] = "release-asset-only"
            entry["detail"] = entry["producer"] or "aucun producer public nommé"
        elif cls in ("private-input", "dev-local", "pending"):
            entry["status"] = "not-in-release"
            entry["detail"] = cls + " (hors release; requis ou non selon le profil)"
        rows[name] = entry
    if runtime == "beta1":
        # Explicit re-pin, never a forced sha: hao_runtime becomes the
        # public beta.1 stock archive (family A uuid matches). It stays
        # UNPROVEN (recipes/boot with 497f126 not tested by PTech), so
        # buildable remains False. Fold rows stay blockers: fold-witness
        # uuid matches neither fold family.
        e = rows["hao_runtime"]
        cached_beta = cached.get("hao_runtime_beta1")
        if cached_beta and verify and sha256(cached_beta) == BETA1_RUNTIME["stock"]["sha256"]:
            e["status"] = "cache-verified-beta"
            e["detail"] = "beta.1 stock archive sha256 vérifié: " + cached_beta
        elif cached_beta and verify:
            e["status"] = "cache-sha-mismatch"
            e["detail"] = "beta.1 stock archive sha256 != pin beta.1"
        elif cached_beta:
            e["status"] = "cache-unverified"
            e["detail"] = "beta.1 stock archive en cache, sha non vérifié: " + cached_beta
        else:
            e["status"] = "downloadable-beta"
            e["detail"] = ("beta.1 public archive " + BETA1_RUNTIME["stock"]["file"]
                           + " sha256 " + BETA1_RUNTIME["stock"]["sha256"][:12]
                           + " (preview non signée, recettes/boot non prouvés)")
        e["store_path"] = BETA1_RUNTIME["stock"]["store_path"]
        for fold in ("hao_runtime_fold", "hao_runtime_fold_catalog"):
            if fold in rows:
                rows[fold]["detail"] += (" [beta.1 fold-witness uuid 31DA2287"
                    " != famille fold, ne satisfait pas cette row; non requis stock]")
        warnings.append("profil runtime beta.1 explicite: hao_runtime re-pinné "
                        "497f126, fold dev/variante non requis pour stock")
    for name, e in rows.items():
        if name in LINUX_PROVEN and e["status"] in ("made-on-mac", "producer-in-checkout"):
            e["status"] = "producer-linux-proven"
            if LINUX_PROVEN[name] not in e["detail"]:
                e["detail"] += " [producer prouvé Linux simulé, inputs à fournir: " + LINUX_PROVEN[name] + "]"
        elif name in MAC_ONLY and e["status"] in ("made-on-mac", "producer-in-checkout"):
            e["detail"] += " [Mac-only tel quel: " + MAC_ONLY[name] + "]"
    blockers = [n for n, e in rows.items() if e["status"] in BLOCKING]
    unproven = [n for n, e in rows.items() if e["status"] in UNPROVEN]
    optional = [n for n, e in rows.items()
                if e["status"] in ("optional-harvested", "variant-only")]
    return {"rows": rows, "warnings": warnings, "blockers": blockers,
            "optional": optional,
            "runtime_profile": runtime,
            "unproven": unproven,
            "buildable": not blockers and not unproven}

def place(root, cache, dry_run=True):
    """Copy sha-verified cache pieces into their hao store paths.
    Atomic (temp file in the destination folder + rename), re-hashed after
    the copy, and an existing destination is verified, never trusted."""
    pins = load_download_pins(root)
    cached, _ = scan_cache(cache)
    actions = []
    for row, src in sorted(cached.items()):
        pin = pins.get(row)
        if not pin:
            actions.append((row, "skip: pas de pin download"))
            continue
        if sha256(src) != pin["sha256"]:
            actions.append((row, f"REFUS sha256 != pin {pin['sha256'][:12]}"))
            continue
        dest = os.path.join(root, pin["path"])
        if os.path.exists(dest):
            if os.path.isfile(dest) and sha256(dest) == pin["sha256"]:
                actions.append((row, "déjà présent et vérifié: " + pin["path"]))
            else:
                actions.append((row, "REFUS destination présente mais sha256 != pin, "
                                     "non écrasée: " + pin["path"]))
            continue
        actions.append((row, ("dry-run copierait -> " if dry_run else "copié -> ") + pin["path"]))
        if not dry_run:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dest), prefix=".place-")
            try:
                with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
                    shutil.copyfileobj(inp, out)
                if sha256(tmp) != pin["sha256"]:
                    raise IOError("sha256 après copie != pin")
                os.rename(tmp, dest)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
    # Checkout-proven sources (efi_record_license): copy verified file
    # to its store path, same atomic/refuse rules via a temp cache shim.
    for row, (rel, pin_sha) in CHECKOUT_SOURCES.items():
        src = os.path.join(root, rel)
        # store path from release/inputs/<row>.json pins
        try:
            meta = json.load(open(os.path.join(root, "release/inputs", row + ".json")))
            pin = next(iter(meta["pins"].values()))
        except Exception:
            actions.append((row, "skip: pin store introuvable")); continue
        if not os.path.isfile(src) or sha256(src) != pin_sha or pin_sha != pin["sha256"]:
            actions.append((row, "REFUS source checkout sha256 != pin")); continue
        dest = os.path.join(root, pin["path"])
        if os.path.exists(dest):
            actions.append((row, "déjà présent et vérifié: " + pin["path"]
                            if os.path.isfile(dest) and sha256(dest) == pin_sha
                            else "REFUS destination présente mais sha256 != pin, non écrasée: " + pin["path"]))
            continue
        actions.append((row, ("dry-run copierait -> " if dry_run else "copié -> ") + pin["path"] + " (checkout)"))
        if not dry_run:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dest), prefix=".place-")
            try:
                with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
                    shutil.copyfileobj(inp, out)
                if sha256(tmp) != pin_sha: raise IOError("sha256 après copie != pin")
                os.rename(tmp, dest)
            except BaseException:
                if os.path.exists(tmp): os.unlink(tmp)
                raise
    return actions

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--cache", help="dossier cache PTech à scanner")
    ap.add_argument("--verify", action="store_true", help="sha256 complet des pièces cache")
    ap.add_argument("--place", action="store_true", help="copier les pièces vérifiées dans store/")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--runtime", choices=("pin", "beta1"), default="pin",
                    help="beta1 = profil explicite hao-runtime v0.0.1-beta.1")
    a = ap.parse_args(argv)
    if a.place and not a.cache:
        print("--place exige --cache", file=sys.stderr)
        return 2
    report = diagnose(a.root, a.cache, a.verify, a.runtime)
    place_failed = False
    if a.place:
        report["place"] = place(a.root, a.cache, dry_run=False)
        place_failed = any(act.startswith("REFUS") for _r, act in report["place"])
        report = diagnose(a.root, a.cache, a.verify, a.runtime) | {"place": report["place"]}
    if a.json:
        print(json.dumps(report, indent=1, ensure_ascii=False))
    else:
        from collections import Counter
        print("PTech Intel doctor — hao (toutes rows release-classes, pas le seul profil mbp92)")
        print(Counter(e["status"] for e in report["rows"].values()))
        for w in report["warnings"]:
            print("ATTENTION:", w)
        for row, act in report.get("place", []):
            print("PLACE", row, act)
        if report["blockers"]:
            print(f"BLOQUÉ: {len(report['blockers'])} rows bloquantes:")
            for n in report["blockers"]:
                print(" -", n, report["rows"][n]["status"], "|",
                      report["rows"][n]["detail"][:90])
        if report.get("optional"):
            print(f"OPTIONNEL/VARIANTE (non bloquant stock): {len(report['optional'])} rows: "
                  + ", ".join(report["optional"]))
        if report["unproven"]:
            print(f"NON PROUVÉ ici: {len(report['unproven'])} rows "
                  "(made-on-mac / recompilable / producer-in-checkout / non vérifiées): "
                  "le doctor ne promet pas qu'elles se feront sur cette machine.")
        if not report["blockers"] and not report["unproven"]:
            print("OK: aucune row bloquante ni non prouvée.")
        elif report["blockers"]:
            print("Ne télécharge rien de plus: l'image ne se construira pas "
                  "sans release hao ou reconstruction des rows bloquantes.")
    return 0 if report["buildable"] and not place_failed else 2

if __name__ == "__main__":
    sys.exit(main())
