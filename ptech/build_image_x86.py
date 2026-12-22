#!/usr/bin/env python3
"""PTech x86_64 Intel-only orchestration of hao `build-image --checkout`.

What this does, in order (mirroring plan/job/image.go, checkout mode):
  1. preflight-intel   Darwin x86_64 host only (no arm64, no Rosetta path),
                       APFS cryptex tools present, bundle name valid,
                       output absent, >=60 GiB work / >=20 GiB output free
                       (>=80 GiB when both share one volume).
  2. doctor-store-closure
                       intel_doctor classification restricted to the
                       assembly's required rows, plus the store closure
                       itself: every required row resolved through the
                       release/inputs locks (golden/<build>, <donor>,
                       common, first lock wins, as plan/place.OpenTree)
                       and present at its pinned store path. With
                       --verify-store (default on --execute) each row is
                       also sha256-checked exactly as plan/place.Row.Check
                       hashes it: file sha, or folder tree hash
                       ("rel mode body" lines, # hash: payload-only /
                       without / release-files honoured).
  3. hao-app-dry-run   (execute only) the x86_64 hao-app's own --dry-run.
  4. stage-kit / assemble-apfs-target.img / package-bundle
                       delegated to that hao-app binary (kit.Make,
                       work/assemble, bundle.Write). APFS assembly,
                       cryptex, kmutil and bless are macOS-only and are
                       NOT reimplemented here.
  5. verify-bundle     IMAGE format=ssdstream1, every sha256.* file,
                       index.bin geometry (64-byte entries = frames),
                       stream.NNN segments present (disk/bundle
                       checkMetadata), macos_build/model match.

Required rows come from ci/testdata/assemblies_baseline.json, whose
required_rows are kit.RequiredRows output guarded by the Go parity test
(ci/assembly_parity_test.go). The baseline entry must match the profile
(target/patch_set/golden/donor/size) or the closure is refused as stale
rather than guessed; the fixed+donor subset of plan/kit/required.go is
re-derived from the profile and must be contained in it. Optional
recipes are not required rows: hao runs one only when its inputs are
present, so an absent optional input skips the recipe, never blocks.

Dry-run by default and pure: it executes nothing (not even hao-app),
writes nothing, and only hashes store rows under --verify-store.
--execute is explicit, re-plans from scratch, and refuses on any
problem: wrong host, arm64-only hao-app (Mach-O header parsed, a
universal binary must contain an x86_64 slice), missing/sha-mismatched
store rows, doctor blockers inside the closure, bad name, existing
output, low space. --allow-unproven waives ONLY the doctor's
"unproven" classification of closure rows; it never waives a missing
or mismatched row. Bundle only: no disk is erased, no boot is proven.

Exit codes: 0 ok, 2 refused/not buildable, 3 built but bundle verify
failed, otherwise the hao-app exit code on --execute.
Stdlib only.
"""
import argparse, hashlib, json, os, platform, re, shutil, stat, struct
import subprocess, sys
from pathlib import Path

APFS_TOOLS = [
    "/System/Library/Filesystems/apfs.fs/Contents/Resources/newfs_apfs",
    "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_prepare_cryptex",
    "/usr/bin/hdiutil", "/usr/sbin/diskutil",
]
STEPS = ["preflight-intel", "doctor-store-closure", "hao-app-dry-run",
         "stage-kit", "assemble-apfs-target.img", "package-bundle",
         "verify-bundle"]
MIN_WORK_FREE = 60 << 30   # plan/job/image.go minWorkFreeBytes
MIN_OUT_FREE = 20 << 30    # plan/job/image.go minOutFreeBytes
BUNDLE_NAME = re.compile(r"^[A-Za-z0-9._,+-]+$")
PLAIN_NAME = re.compile(r"^[^/\\\x00]+$")
DONOR_ROLES = ["native", "extensions", "boot", "driverkit", "recovery"]
# core/producer/ops.go EFI row names + plan/kit/required.go fixed rows.
FIXED_ROWS = ["fl", "volgroup", "kdk", "efi_record",
              "oclp_source", "virtualsmc_release", "ocbinarydata_hfsplus"]
CPU_ARCHES = {7: "i386", 0x01000007: "x86_64", 12: "arm",
              0x0100000C: "arm64", 0x0200000C: "arm64_32"}


# ---------------------------------------------------------------- host/app

def host_ok(system=None, machine=None):
    system = system or platform.system()
    machine = machine or platform.machine()
    return system == "Darwin" and machine in ("x86_64", "AMD64")


def macho_arches(path):
    """Architectures in a Mach-O file (thin or fat), or None if not Mach-O.

    Pure header parse: an arm64-only hao-app must never be accepted on
    the Intel path just because it is executable and named hao-app.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(8)
            if len(head) < 4:
                return None
            magic = head[:4]
            thin = {b"\xfe\xed\xfa\xce": ">", b"\xce\xfa\xed\xfe": "<",
                    b"\xfe\xed\xfa\xcf": ">", b"\xcf\xfa\xed\xfe": "<"}
            if magic in thin:
                if len(head) < 8:
                    return None
                cpu = struct.unpack(thin[magic] + "I", head[4:8])[0]
                return [CPU_ARCHES.get(cpu, hex(cpu))]
            fat = {b"\xca\xfe\xba\xbe": (">", 20), b"\xbe\xba\xfe\xca": ("<", 20),
                   b"\xca\xfe\xba\xbf": (">", 32), b"\xbf\xba\xfe\xca": ("<", 32)}
            if magic in fat:
                endian, entry = fat[magic]
                if len(head) < 8:
                    return None
                count = struct.unpack(endian + "I", head[4:8])[0]
                if count > 64:
                    return None
                arches = []
                for _ in range(count):
                    rec = f.read(entry)
                    if len(rec) < 4:
                        return None
                    cpu = struct.unpack(endian + "I", rec[:4])[0]
                    arches.append(CPU_ARCHES.get(cpu, hex(cpu)))
                return arches
    except OSError:
        return None
    return None


def find_hao_app(root, explicit=None):
    """Explicit path wins; then the Makefile's build/bin/amd64, then PATH.

    Existence/executability only: plan() checks the Mach-O arch, so an
    arm64 binary found here is reported, not silently used or skipped.
    """
    root = Path(root)
    cands = [explicit, root / "build/bin/amd64/hao-app",
             root / "build/bin/x86_64/hao-app", shutil.which("hao-app")]
    for c in cands:
        if c and Path(c).is_file() and os.access(c, os.X_OK):
            return str(c)
    return None


# ------------------------------------------------------------------- rows

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _covers(paths, rel):
    return any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in paths)


def tree_sha256(top, only=None, without=()):
    """plan/place.Row.hashRow over a folder: per directory, entries by
    name, then subdirectories; line "rel %04o body" (core/work
    TreeHashLine), body = dir | link TARGET | file SHA256."""
    top = Path(top)
    entries = []

    def walk(rel_dir):
        names = sorted(os.listdir(top / rel_dir)) if rel_dir else sorted(os.listdir(top))
        below = []
        for name in names:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            st = os.lstat(top / rel)
            mode = stat.S_IMODE(st.st_mode) | (st.st_mode & 0o7000)
            if stat.S_ISDIR(st.st_mode):
                below.append(rel)
                body = "dir"
            elif stat.S_ISLNK(st.st_mode):
                body = "link " + os.readlink(top / rel)
            elif stat.S_ISREG(st.st_mode):
                body = None  # file, hashed below if covered
            else:
                raise ValueError(f"{top / rel}: not a file, folder or symlink")
            above = only is not None and any(p.startswith(rel + "/") for p in only)
            if (only is not None and not above and not _covers(only, rel)) \
                    or _covers(without, rel):
                continue
            entries.append((rel, mode, body))
        for rel in below:
            walk(rel)

    walk("")
    h = hashlib.sha256()
    for rel, mode, body in entries:
        if body is None:
            body = "file " + sha256_file(top / rel)
        h.update(f"{rel} {mode & 0o7777:04o} {body}\n".encode())
    return h.hexdigest()


def parse_row_file(path):
    """One release/inputs lock file: comment directives + "SHA256|- PATH"."""
    row = {"sha256": None, "path": None, "only": None, "without": [],
           "checks": [], "error": None}
    data = []
    for line in Path(path).read_text(errors="replace").splitlines():
        text = line.strip()
        if text.startswith("#"):
            body = text[1:].strip()
            if body.startswith("hash:"):
                rest = body[5:].strip()
                if rest.startswith("payload-only"):
                    if row["only"] is None:
                        row["only"] = ["payload"]
                elif rest.startswith("release-files"):
                    if row["only"] is None:
                        row["only"] = "release-files"
                elif rest.startswith("without"):
                    row["without"] += rest[len("without"):].split("#")[0].split()
            elif body.startswith("check:"):
                parts = body[len("check:"):].split()
                if parts:
                    kv = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
                    row["checks"].append({"kind": parts[0], "values": kv})
            continue
        fields = line.split("#")[0].split()
        if fields:
            data.append(fields)
    if len(data) != 1 or len(data[0]) != 2:
        row["error"] = f"{path}: want one line SHA256|- PATH"
    else:
        row["sha256"], row["path"] = data[0]
    return row


def load_profile(root, assembly):
    """profiles/<assembly>.json, else store/profiles/ (CheckoutOrder)."""
    root = Path(root)
    for cand in (root / "profiles" / f"{assembly}.json",
                 root / "store/profiles" / f"{assembly}.json"):
        if cand.is_file():
            try:
                return json.loads(cand.read_text()), cand, None
            except Exception as e:
                return None, cand, f"{cand}: {e}"
    return None, None, f"assembly profiles/{assembly}.json missing"


def fixed_rows(profile):
    """plan/kit/required.go fixed + EFI-archive + donor-input rows."""
    rows = list(FIXED_ROWS)
    # Go assembly.OpenCore has no json tag: key match is case-insensitive,
    # and profiles name the OCLP commit "oclp", not the archive variant,
    # so the archive row is opencore_release unless OpenCore is set.
    oc = ""
    for k, v in (profile or {}).items():
        if k.lower() == "opencore" and isinstance(v, str):
            oc = v
    rows.append("opencore_" + (oc or "release"))
    inputs = (profile or {}).get("inputs") or {}
    rows += [v for v in inputs.values() if isinstance(v, str) and v]
    return sorted(set(rows))


def baseline_required(root, assembly, profile):
    """(required_rows, error) from the parity-guarded baseline fixture."""
    path = Path(root) / "ci/testdata/assemblies_baseline.json"
    try:
        base = json.loads(path.read_text())
    except Exception as e:
        return None, f"closure source {path} unreadable: {e}"
    entry = next((a for a in base.get("assemblies", [])
                  if a.get("name") == assembly), None)
    if entry is None:
        return None, (f"assembly {assembly} not in ci/testdata/"
                      "assemblies_baseline.json: required-row closure "
                      "unknown, refusing to guess")
    want = {"target": profile.get("target"),
            "patch_set": profile.get("patch_set"),
            "golden_build": profile.get("golden_build"),
            "donor_build": profile.get("donor_build"),
            "size_bytes": profile.get("size_bytes")}
    drift = [k for k, v in want.items() if entry.get(k) != v]
    if drift:
        return None, ("baseline closure stale for " + assembly +
                      " (profile drifted on " + ", ".join(drift) +
                      "); regenerate via the Go parity test, not by hand")
    rows = entry.get("required_rows") or []
    missing_fixed = [r for r in fixed_rows(profile) if r not in rows]
    if missing_fixed:
        return None, ("baseline closure for " + assembly +
                      " lacks fixed/donor rows " + ", ".join(missing_fixed))
    return sorted(set(rows)), None


def _release_files_only(root, row_name):
    try:
        classes = json.loads((Path(root) / "release/release-classes.json")
                             .read_text())["rows"]
    except Exception:
        return None
    cls = classes.get(row_name) or {}
    include = cls.get("include") or []
    if not include:
        return None
    return list(include) + [m["path"] for m in cls.get("made_on_mac_files", [])
                            if m.get("path")]


def resolve_row(root, profile, name):
    """First lock containing the row wins (plan/place.OpenTree order)."""
    root = Path(root)
    locks = [root / "release/inputs/golden" / str(profile.get("golden_build")),
             root / "release/inputs" / str(profile.get("donor_build")),
             root / "release/inputs/common"]
    for lock in locks:
        f = lock / name
        if f.is_file():
            row = parse_row_file(f)
            row["name"] = name
            row["lock"] = str(lock.relative_to(root)) \
                if lock.is_relative_to(root) else str(lock)
            if row["path"]:
                p = row["path"]
                if p == "~" or p.startswith("~/"):
                    row["abspath"] = str(Path.home() / p[2:])
                elif os.path.isabs(p):
                    row["abspath"] = p
                else:
                    row["abspath"] = str(root / p)
            return row
    return None


def check_row(root, row, verify):
    """Presence, and under verify the pinned sha256 (Row.Check subset:
    row hash + payload manifest_sha256; per-file payload checks stay
    with kit.Make, which re-checks every row it reads)."""
    out = {"row": row["name"], "lock": row.get("lock"),
           "path": row.get("path"), "sha256": row.get("sha256")}
    if row.get("error"):
        out["state"] = "bad-row-file"
        out["detail"] = row["error"]
        return out
    path = Path(row["abspath"])
    if not os.path.lexists(path):
        out["state"] = "missing"
        return out
    if row["sha256"] == "-":
        out["state"] = "present-unpinned"
        out["detail"] = "sha256 '-' in lock: checkout-pinned, not hashable here"
        return out
    if not verify:
        out["state"] = "present-unverified"
        return out
    try:
        if path.is_dir() and not path.is_symlink():
            only = row["only"]
            if only == "release-files":
                only = _release_files_only(root, row["name"])
                if only is None:
                    out["state"] = "present-unverified"
                    out["detail"] = "# hash: release-files but no include list"
                    return out
            got = tree_sha256(path, only=only, without=row["without"])
        else:
            got = sha256_file(path)
    except (OSError, ValueError) as e:
        out["state"] = "unreadable"
        out["detail"] = str(e)
        return out
    if got != row["sha256"]:
        out["state"] = "sha-mismatch"
        out["detail"] = f"got {got[:12]}…, lock pins {row['sha256'][:12]}…"
        return out
    for check in row["checks"]:
        want = check["values"].get("manifest_sha256")
        if check["kind"] == "payload" and want:
            manifest = path / "payload-manifest.json"
            if not manifest.is_file() or sha256_file(manifest) != want:
                out["state"] = "sha-mismatch"
                out["detail"] = "payload-manifest.json sha256 != check line"
                return out
    out["state"] = "verified"
    return out


def store_closure(root, assembly, profile, verify=False):
    required, error = baseline_required(root, assembly, profile)
    closure = {"source": "ci/testdata/assemblies_baseline.json "
                         "(kit.RequiredRows, Go parity test)",
               "required": required or [], "rows": [], "missing": [],
               "sha_mismatch": [], "unknown": [], "verified": [],
               "present_unverified": [], "present_unpinned": [],
               "error": error, "verify": bool(verify)}
    if error:
        return closure
    for name in required:
        row = resolve_row(root, profile, name)
        if row is None:
            closure["unknown"].append(name)
            closure["rows"].append({"row": name, "state": "unknown",
                                    "detail": "no lock file in golden/donor/common"})
            continue
        checked = check_row(root, row, verify)
        closure["rows"].append(checked)
        state = checked["state"]
        if state == "missing":
            closure["missing"].append(name)
        elif state in ("sha-mismatch", "bad-row-file", "unreadable"):
            closure["sha_mismatch"].append(name)
        elif state == "verified":
            closure["verified"].append(name)
        elif state == "present-unpinned":
            closure["present_unpinned"].append(name)
        else:
            closure["present_unverified"].append(name)
    return closure


# ------------------------------------------------------------------ doctor

def doctor(root, runtime="pin", cache=None):
    cmd = [sys.executable, str(Path(root) / "ptech/intel_doctor.py"),
           "--runtime", runtime, "--json"]
    if cache:
        cmd += ["--cache", str(cache), "--verify"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    try:
        return json.loads(p.stdout[p.stdout.index("{"):])
    except Exception:
        return {"blockers": ["doctor-unparseable"], "unproven": [],
                "rows": {}, "warnings": [],
                "raw": (p.stdout + p.stderr)[-500:]}


# ------------------------------------------------------------------ bundle

def verify_bundle(bundle, expect_build=None, expect_model=None):
    """disk/bundle checkMetadata, in Python: IMAGE, sha256.* files,
    index.bin frames, stream segments. FINISH.json absence warns only
    (bundle.Write treats it as optional)."""
    bundle = Path(bundle)
    problems, warnings = [], []
    image = {}
    img_file = bundle / "IMAGE"
    if not img_file.is_file():
        return {"ok": False, "problems": [f"{img_file} missing"],
                "warnings": [], "image": {}}
    for line in img_file.read_text(errors="replace").splitlines():
        if "=" in line:
            k, v = line.rstrip("\r").split("=", 1)
            image[k] = v
    if image.get("format") != "ssdstream1":
        problems.append(f"IMAGE format {image.get('format')!r} != ssdstream1")
    for key, want in sorted(image.items()):
        if not key.startswith("sha256."):
            continue
        fn = key[len("sha256."):]
        if "/" in fn or fn in (".", ".."):
            problems.append(f"invalid sha256 file name {fn!r}")
            continue
        f = bundle / fn
        if not f.is_file():
            problems.append(f"{fn} missing (listed in IMAGE)")
        elif sha256_file(f) != want:
            problems.append(f"{fn} sha256 mismatch")
    idx = bundle / "index.bin"
    if not idx.is_file():
        problems.append("index.bin missing")
    else:
        size = idx.stat().st_size
        if size % 64:
            problems.append("index.bin size is not a multiple of 64 bytes")
        elif str(size // 64) != image.get("frames"):
            problems.append(f"index has {size // 64} entries, "
                            f"IMAGE says {image.get('frames')}")
    try:
        chunk = int(image.get("chunk_size", ""))
        if chunk <= 0:
            raise ValueError
    except ValueError:
        problems.append(f"IMAGE chunk_size {image.get('chunk_size')!r} is not a size")
    if image.get("segments") is not None:
        try:
            segs = int(image["segments"])
            if segs < 0:
                raise ValueError
        except ValueError:
            problems.append(f"IMAGE segments {image['segments']!r} is not a count")
            segs = 0
        for s in range(segs):
            f = bundle / f"stream.{s:03d}"
            if not f.is_file():
                problems.append(f"stream.{s:03d} missing")
    if not (bundle / "FINISH.json").is_file():
        warnings.append("FINISH.json absent (optional for bundle.Write, "
                        "expected from a checkout build)")
    if expect_build and image.get("macos_build") not in (None, expect_build):
        problems.append(f"IMAGE macos_build {image['macos_build']} != {expect_build}")
    if expect_model and image.get("model") not in (None, expect_model):
        problems.append(f"IMAGE model {image['model']} != {expect_model}")
    return {"ok": not problems, "problems": problems,
            "warnings": warnings, "image": image}


# -------------------------------------------------------------------- plan

def _nearest_existing(path):
    path = Path(path)
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


def _free_and_device(path):
    anchor = _nearest_existing(path)
    return shutil.disk_usage(anchor).free, os.stat(anchor).st_dev


def plan(root, assembly="mbp92-26B131", to=None, name=None, hao_app=None,
         system=None, machine=None, free_bytes=None, doc=None,
         runtime="pin", verify_store=False, volgroup=None, base_cache=None,
         log_fmt=None, apfs_tools=None, work_free_bytes=None,
         out_free_bytes=None, same_device=None):
    root = Path(root).resolve()
    system = system or platform.system()
    machine = machine or platform.machine()
    problems, warnings = [], []

    if not PLAIN_NAME.match(assembly or "") or assembly in (".", ".."):
        problems.append(f"assembly {assembly!r} is not a plain name")
        profile, profile_path = None, None
    else:
        profile, profile_path, err = load_profile(root, assembly)
        if err:
            problems.append(err)
    profile = profile or {}
    for field in ("target", "golden_build", "donor_build", "patch_set"):
        if profile and not PLAIN_NAME.match(str(profile.get(field, ""))):
            problems.append(f"profile {field} missing or not a plain name")
    if profile and profile.get("schema") != 1:
        problems.append("profile schema is not 1")
    if profile and not (isinstance(profile.get("size_bytes"), int)
                        and profile["size_bytes"] > 0):
        problems.append("profile size_bytes missing or not positive")
    inputs = profile.get("inputs") or {}
    for role in DONOR_ROLES:
        if profile and not PLAIN_NAME.match(str(inputs.get(role, ""))):
            problems.append(f"profile inputs.{role} missing (donor row)")

    model = None
    target_file = root / "release/targets" / f"{profile.get('target')}.json"
    if profile.get("target") and target_file.is_file():
        try:
            model = json.loads(target_file.read_text()).get("model")
        except Exception:
            pass
    if not name:
        if model and profile.get("golden_build"):
            name = (f"macOS-27-{profile['golden_build']}-"
                    f"{model.replace(',', '-')}-ptech")
        else:
            name = f"{assembly}-ptech"
    to = Path(to) if to else Path.home() / "hao-images"
    out = to / name
    if not BUNDLE_NAME.match(name) or name in (".", ".."):
        problems.append(f"bundle name {name!r}: letters, digits and "
                        ". _ , + - only (plan/job validBundleName)")
    if os.path.lexists(out):
        problems.append(f"output {out} already exists")
    try:
        if out.resolve().is_relative_to((root / "store").resolve()):
            problems.append(f"output {out} is inside the checkout store/ "
                            "(build workspace, cleaned by hao)")
    except Exception:
        pass
    if to.exists() and not to.is_dir():
        problems.append(f"--to {to} is not a folder")

    if not host_ok(system, machine):
        problems.append(f"host {system}/{machine} is not Intel macOS x86_64 "
                        "(arm64/Rosetta and Linux are refused by design)")
    else:
        tools = APFS_TOOLS if apfs_tools is None else apfs_tools
        missing_tools = [t for t in tools
                         if not (Path(t).is_file() and os.access(t, os.X_OK))]
        if missing_tools:
            problems.append("missing APFS tools: " + ", ".join(missing_tools))

    # Free space: work (root/store/tmp) and output, as hao preflights,
    # plus the same-volume sum hao does not check.
    if free_bytes is not None:
        work_free = out_free = free_bytes
        same = True if same_device is None else same_device
    else:
        work_free, work_dev = _free_and_device(root / "store/tmp")
        out_free, out_dev = _free_and_device(to)
        same = (work_dev == out_dev) if same_device is None else same_device
    if work_free_bytes is not None:
        work_free = work_free_bytes
    if out_free_bytes is not None:
        out_free = out_free_bytes
    if work_free < MIN_WORK_FREE:
        problems.append(f"work volume {work_free >> 30} GiB free < 60 GiB "
                        "(sparse target.img + kit + cache scratch)")
    if out_free < MIN_OUT_FREE:
        problems.append(f"output volume {out_free >> 30} GiB free < 20 GiB "
                        "(packaged bundle)")
    if same and min(work_free, out_free) < MIN_WORK_FREE + MIN_OUT_FREE:
        problems.append("work and output share one volume with "
                        f"{min(work_free, out_free) >> 30} GiB free < 80 GiB "
                        "(60 work + 20 bundle)")

    hao_info = {"path": hao_app, "arches": None}
    if not hao_app:
        problems.append("x86_64 hao-app binary not found "
                        "(build/bin/amd64/hao-app); assemble step cannot run")
    else:
        hao_info["arches"] = macho_arches(hao_app)
        if hao_info["arches"] is None:
            problems.append(f"hao-app {hao_app} is not a Mach-O binary")
        elif "x86_64" not in hao_info["arches"]:
            problems.append(f"hao-app {hao_app} has no x86_64 slice "
                            f"(arches: {', '.join(hao_info['arches'])})")
    if volgroup:
        vg_arches = macho_arches(volgroup)
        if not Path(volgroup).is_file() or not os.access(volgroup, os.X_OK):
            problems.append(f"volgroup {volgroup} missing or not executable")
        elif vg_arches is None or "x86_64" not in vg_arches:
            problems.append(f"volgroup {volgroup} has no x86_64 slice "
                            f"(arches: {vg_arches})")

    closure = (store_closure(root, assembly, profile, verify_store)
               if profile else
               {"required": [], "rows": [], "missing": [], "sha_mismatch": [],
                "unknown": [], "verified": [], "present_unverified": [],
                "present_unpinned": [], "error": "no profile",
                "verify": bool(verify_store), "source": None})
    if closure["error"] and profile:
        problems.append(closure["error"])
    if closure["missing"]:
        problems.append(f"{len(closure['missing'])} required store rows "
                        "missing: " + ", ".join(closure["missing"]))
    if closure["sha_mismatch"]:
        problems.append("required store rows failing sha256: "
                        + ", ".join(closure["sha_mismatch"]))
    if closure["unknown"]:
        problems.append("required rows with no lock file: "
                        + ", ".join(closure["unknown"]))
    if closure["present_unpinned"]:
        warnings.append("rows pinned '-' in their lock (presence only): "
                        + ", ".join(closure["present_unpinned"]))

    doc = doc if doc is not None else doctor(root, runtime=runtime)
    required = set(closure["required"])
    verified = set(closure["verified"])
    doc_blockers = list(doc.get("blockers") or [])
    doc_unproven = list(doc.get("unproven") or [])
    # A row present and sha-verified in the store is satisfied for this
    # build whatever the doctor's satisfiability class says; a blocker
    # outside the closure does not block this assembly.
    blockers = [r for r in doc_blockers if r in required and r not in verified]
    unproven = [r for r in doc_unproven if r in required and r not in verified]
    if "doctor-unparseable" in doc_blockers:
        problems.append("intel_doctor output unparseable; closure "
                        "classification unknown")
        blockers = []
    elif blockers:
        problems.append("doctor blockers inside the closure: "
                        + ", ".join(blockers))
    if unproven:
        warnings.append(f"{len(unproven)} closure rows unproven on this "
                        "machine (doctor): " + ", ".join(unproven))
    warnings += list(doc.get("warnings") or [])
    if runtime == "beta1":
        warnings.append("runtime beta1 re-pins the doctor only: the "
                        "hao_runtime lock path/sha are unchanged, so the "
                        "beta.1 payload does not satisfy the store closure "
                        "until the lock itself is re-pinned")

    cmd = [hao_app or "hao-app", "build-image", "--checkout", str(root),
           "--assembly", assembly, "--to", str(to), "--name", name]
    if volgroup:
        cmd += ["--volgroup", str(volgroup)]
    if base_cache:
        cmd += ["--base-cache", str(base_cache)]
    if log_fmt:
        cmd += ["--log", log_fmt]

    return {
        "schema": 1,
        "steps": STEPS,
        "step_details": [
            {"id": "preflight-intel", "where": "here"},
            {"id": "doctor-store-closure", "where": "here"},
            {"id": "hao-app-dry-run", "where": "hao-app", "execute_only": True},
            {"id": "stage-kit", "where": "hao-app (kit.Make)"},
            {"id": "assemble-apfs-target.img",
             "where": "hao-app (work/assemble, macOS-only)"},
            {"id": "package-bundle", "where": "hao-app (bundle.Write)"},
            {"id": "verify-bundle", "where": "here (after hao-app)"},
        ],
        "assembly": assembly,
        "profile": {"path": str(profile_path) if profile_path else None,
                    "target": profile.get("target"), "model": model,
                    "golden_build": profile.get("golden_build"),
                    "donor_build": profile.get("donor_build"),
                    "patch_set": profile.get("patch_set")},
        "host": {"system": system, "machine": machine,
                 "intel_macos": host_ok(system, machine)},
        "hao_app": hao_info,
        "out": str(out),
        "command": cmd,
        "dry_run_command": cmd + ["--dry-run"],
        "closure": closure,
        "doctor": {"runtime": runtime,
                   "blockers_in_closure": blockers,
                   "unproven_in_closure": unproven,
                   "blockers_total": len(doc_blockers),
                   "unproven_total": len(doc_unproven)},
        "blockers": blockers,
        "unproven": unproven,
        "unproven_count": len(unproven),
        "problems": problems,
        "warnings": warnings,
        "buildable": not problems,
        "proven": not problems and not unproven,
        "limits": [
            "APFS assemble/cryptex/kmutil/bless are macOS-only, delegated "
            "to the x86_64 hao-app, not reimplemented",
            "doctor unproven != proven; --allow-unproven waives only that "
            "classification, never a missing/sha-mismatched row",
            "optional recipes run only if their inputs are present "
            "(hao skips them otherwise); not part of the required closure",
            "bundle only, no disk erase, no boot proof",
        ],
    }


def execute_plan(p, allow_unproven=False, runner=None):
    """Run hao-app --dry-run, then the build, then verify the bundle.
    Refuses before running anything when the plan is not buildable."""
    runner = runner or (lambda cmd: subprocess.run(cmd).returncode)
    if p["problems"]:
        print("refusing execute: problems above", file=sys.stderr)
        return 2
    if p["unproven_count"] and not allow_unproven:
        print(f"refusing: {p['unproven_count']} unproven closure rows; "
              "pass --allow-unproven explicitly", file=sys.stderr)
        return 2
    code = runner(p["dry_run_command"])
    if code != 0:
        print(f"hao-app --dry-run failed ({code}); nothing built",
              file=sys.stderr)
        return code
    code = runner(p["command"])
    if code != 0:
        return code
    result = verify_bundle(p["out"],
                           expect_build=p["profile"].get("golden_build"),
                           expect_model=p["profile"].get("model"))
    print(json.dumps({"verify_bundle": result}, indent=2))
    if not result["ok"]:
        print("bundle built but verification failed", file=sys.stderr)
        return 3
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--assembly", default="mbp92-26B131")
    ap.add_argument("--to", help="bundle parent folder (default ~/hao-images)")
    ap.add_argument("--name", help="bundle folder name")
    ap.add_argument("--hao-app", help="x86_64 hao-app binary")
    ap.add_argument("--cache", help="PTech cache folder for the doctor")
    ap.add_argument("--runtime", choices=("pin", "beta1"), default="pin",
                    help="doctor runtime profile (beta1 does not re-pin "
                         "the store lock; see plan warnings)")
    ap.add_argument("--verify-store", action="store_true",
                    help="sha256-check every required store row "
                         "(default on --execute)")
    ap.add_argument("--skip-store-verify", action="store_true",
                    help="on --execute, presence only (kit.Make still "
                         "sha-checks rows as it reads them)")
    ap.add_argument("--volgroup", help="volgroup helper (x86_64 slice required)")
    ap.add_argument("--base-cache", help="APFS base-image cache folder or 'off'")
    ap.add_argument("--log", choices=("plain", "json"), dest="log_fmt")
    ap.add_argument("--json", action="store_true",
                    help="plan JSON only, no human summary line")
    ap.add_argument("--dry-run", action="store_true",
                    help="explicit dry-run (the default)")
    ap.add_argument("--execute", action="store_true",
                    help="actually build (Intel macOS + complete store)")
    ap.add_argument("--allow-unproven", action="store_true",
                    help="execute despite doctor-unproven closure rows")
    a = ap.parse_args(argv)
    if a.execute and a.dry_run:
        ap.error("--execute and --dry-run conflict")
    if a.verify_store and a.skip_store_verify:
        ap.error("--verify-store and --skip-store-verify conflict")
    root = Path(a.root).resolve()
    hao = find_hao_app(root, a.hao_app)
    doc = doctor(root, runtime=a.runtime, cache=a.cache)
    verify = a.verify_store or (a.execute and not a.skip_store_verify)
    p = plan(root, a.assembly, a.to, a.name, hao, doc=doc,
             runtime=a.runtime, verify_store=verify,
             volgroup=a.volgroup, base_cache=a.base_cache, log_fmt=a.log_fmt)
    print(json.dumps(p, indent=2))
    if not a.execute:
        if not a.json:
            state = ("buildable" if p["buildable"] else "not buildable")
            print(f"dry-run: nothing built, nothing executed ({state}; "
                  f"{len(p['closure']['missing'])} required rows missing, "
                  f"{p['unproven_count']} unproven in closure)")
        return 0 if p["buildable"] else 2
    try:
        return execute_plan(p, allow_unproven=a.allow_unproven)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
