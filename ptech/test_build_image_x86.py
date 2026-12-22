import hashlib, json, os, struct, tempfile, unittest
from pathlib import Path

from ptech.build_image_x86 import (execute_plan, host_ok, macho_arches, plan,
                                   store_closure, tree_sha256, verify_bundle)

ROOT = Path(__file__).resolve().parents[1]
CPU = {"x86_64": 0x01000007, "arm64": 0x0100000C}


def macho(path, *arches):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if len(arches) == 1:
        data = b"\xcf\xfa\xed\xfe" + struct.pack("<I", CPU[arches[0]]) + b"\0" * 24
    else:
        data = b"\xca\xfe\xba\xbe" + struct.pack(">I", len(arches))
        for a in arches:
            data += struct.pack(">I", CPU[a]) + b"\0" * 16
    path.write_bytes(data)
    path.chmod(0o755)
    return str(path)


def fake_root(tmp, rows=("fl", "volgroup", "kdk", "efi_record", "oclp_source",
                         "virtualsmc_release", "ocbinarydata_hfsplus",
                         "opencore_release", "donor_native", "donor_ext",
                         "donor_boot", "donor_dk", "donor_rec", "extra_row"),
              present=None, corrupt=()):
    """Minimal checkout: profile + baseline + locks + store files.

    `present` defaults to every row; folder row `extra_row` exercises the
    tree hash, file rows the plain sha. Returns (root, profile).
    """
    root = Path(tmp)
    profile = {"schema": 1, "target": "mbp92", "golden_build": "26B131",
               "donor_build": "25G342", "patch_set": "golden-gate-26B131",
               "name": "macOS", "size_bytes": 85899345920,
               "inputs": {"native": "donor_native", "extensions": "donor_ext",
                          "boot": "donor_boot", "driverkit": "donor_dk",
                          "recovery": "donor_rec"}}
    (root / "profiles").mkdir(parents=True)
    (root / "profiles/mbp92-26B131.json").write_text(json.dumps(profile))
    (root / "release/targets").mkdir(parents=True)
    (root / "release/targets/mbp92.json").write_text(
        json.dumps({"model": "MacBookPro9,2"}))
    base = {"schema": 1, "assemblies": [{
        "name": "mbp92-26B131", "target": "mbp92",
        "patch_set": "golden-gate-26B131", "golden_build": "26B131",
        "donor_build": "25G342", "size_bytes": 85899345920,
        "required_rows": sorted(rows)}]}
    (root / "ci/testdata").mkdir(parents=True)
    (root / "ci/testdata/assemblies_baseline.json").write_text(json.dumps(base))
    lock = root / "release/inputs/common"
    lock.mkdir(parents=True)
    present = set(rows if present is None else present)
    for row in rows:
        if row == "extra_row":
            payload = root / "store/artifacts/extra/payload"
            payload.mkdir(parents=True)
            (payload / "a.txt").write_text("alpha\n")
            (payload / "run.sh").write_text("#!/bin/sh\n")
            (payload / "run.sh").chmod(0o755)
            sha = tree_sha256(payload)
            rel = "store/artifacts/extra/payload"
            if row in corrupt:
                (payload / "a.txt").write_text("tampered\n")
        else:
            f = root / f"store/artifacts/{row}/file"
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(f"bytes-of-{row}".encode())
            sha = hashlib.sha256(f.read_bytes()).hexdigest()
            rel = f"store/artifacts/{row}/file"
            if row in corrupt:
                f.write_bytes(b"tampered")
        (lock / row).write_text(f"# test row\n{sha} {rel}\n")
        if row not in present:
            target = root / rel
            if target.is_dir():
                for p in sorted(target.rglob("*"), reverse=True):
                    p.unlink() if p.is_file() else p.rmdir()
                target.rmdir()
            else:
                target.unlink()
    return root, profile


def good_plan(root, hao, **kw):
    kw.setdefault("doc", {"blockers": [], "unproven": [], "rows": {},
                          "warnings": []})
    kw.setdefault("free_bytes", 200 << 30)
    kw.setdefault("apfs_tools", [])
    return plan(root, system="Darwin", machine="x86_64", hao_app=hao, **kw)


class HostAndApp(unittest.TestCase):
    def test_intel_only(self):
        self.assertTrue(host_ok("Darwin", "x86_64"))
        self.assertFalse(host_ok("Darwin", "arm64"))
        self.assertFalse(host_ok("Linux", "x86_64"))

    def test_macho_arches(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(macho_arches(macho(f"{tmp}/a", "x86_64")), ["x86_64"])
            self.assertEqual(macho_arches(macho(f"{tmp}/b", "arm64")), ["arm64"])
            self.assertEqual(macho_arches(macho(f"{tmp}/c", "x86_64", "arm64")),
                             ["x86_64", "arm64"])
            script = Path(tmp) / "s"
            script.write_text("#!/bin/sh\n")
            self.assertIsNone(macho_arches(script))

    def test_arm64_hao_app_refused_universal_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            p = good_plan(root, macho(f"{tmp}/hao-arm", "arm64"),
                          to=f"{tmp}/out")
            self.assertFalse(p["buildable"])
            self.assertTrue(any("no x86_64 slice" in x for x in p["problems"]))
            p = good_plan(root, macho(f"{tmp}/hao-uni", "arm64", "x86_64"),
                          to=f"{tmp}/out")
            self.assertTrue(p["buildable"], p["problems"])
            self.assertTrue(p["proven"])


class Closure(unittest.TestCase):
    def test_complete_store_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, profile = fake_root(tmp)
            c = store_closure(root, "mbp92-26B131", profile, verify=True)
            self.assertIsNone(c["error"])
            self.assertEqual(c["missing"], [])
            self.assertEqual(c["sha_mismatch"], [])
            self.assertEqual(len(c["verified"]), len(c["required"]))

    def test_missing_and_corrupt_rows_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp, present={"fl"}, corrupt=("kdk",))
            # kdk present-but-corrupt, everything else except fl missing
            (root / "store/artifacts/kdk").mkdir(parents=True, exist_ok=True)
            p = good_plan(root, macho(f"{tmp}/hao", "x86_64"),
                          to=f"{tmp}/out", verify_store=True)
            self.assertFalse(p["buildable"])
            self.assertIn("volgroup", p["closure"]["missing"])
            self.assertTrue(any("required store rows missing" in x
                                for x in p["problems"]))

    def test_sha_mismatch_folder_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, profile = fake_root(tmp, corrupt=("extra_row",))
            c = store_closure(root, "mbp92-26B131", profile, verify=True)
            self.assertEqual(c["sha_mismatch"], ["extra_row"])
            c = store_closure(root, "mbp92-26B131", profile, verify=False)
            self.assertEqual(c["sha_mismatch"], [])  # presence only
            self.assertIn("extra_row", c["present_unverified"])

    def test_baseline_drift_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, profile = fake_root(tmp)
            profile = dict(profile, patch_set="something-else")
            c = store_closure(root, "mbp92-26B131", profile)
            self.assertIn("stale", c["error"])

    def test_unknown_assembly_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, profile = fake_root(tmp)
            c = store_closure(root, "nope-26B131", profile)
            self.assertIn("closure", c["error"])

    def test_doctor_scoped_to_closure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            hao = macho(f"{tmp}/hao", "x86_64")
            doc = {"blockers": ["outside_row"], "unproven": ["also_outside"],
                   "rows": {}, "warnings": []}
            p = good_plan(root, hao, to=f"{tmp}/out", doc=doc)
            self.assertTrue(p["buildable"], p["problems"])
            self.assertEqual(p["unproven_count"], 0)
            self.assertEqual(p["doctor"]["blockers_total"], 1)
            doc = {"blockers": ["hao_runtime"], "unproven": ["fl"],
                   "rows": {}, "warnings": []}
            p = good_plan(root, hao, to=f"{tmp}/out", doc=doc)
            # hao_runtime not in this fake closure; fl unproven counts
            self.assertEqual(p["unproven"], ["fl"])
            self.assertTrue(p["buildable"])
            self.assertFalse(p["proven"])
            # sha-verified row clears its unproven classification
            p = good_plan(root, hao, to=f"{tmp}/out", doc=doc,
                          verify_store=True)
            self.assertEqual(p["unproven_count"], 0)
            self.assertTrue(p["proven"])

    def test_beta1_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            p = good_plan(root, macho(f"{tmp}/hao", "x86_64"),
                          to=f"{tmp}/out", runtime="beta1")
            self.assertTrue(any("beta1" in w for w in p["warnings"]))


class Preflight(unittest.TestCase):
    def test_plan_refuses_linux_and_missing_app(self):
        p = plan(ROOT, system="Linux", machine="x86_64", hao_app=None,
                 doc={"blockers": [], "unproven": ["hao_runtime"],
                      "rows": {}, "warnings": []},
                 free_bytes=200 << 30)
        self.assertFalse(p["buildable"])
        self.assertEqual(p["unproven_count"], 1)  # hao_runtime is required
        self.assertIn("assemble-apfs-target.img", p["steps"])
        # real checkout: closure resolves, store rows are the blockers
        self.assertEqual(len(p["closure"]["required"]), 41)
        self.assertIn("hao_runtime", p["closure"]["required"])
        self.assertIn("opencore_release", p["closure"]["required"])

    def test_command_shape_and_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            hao = macho(f"{tmp}/hao", "x86_64")
            vg = macho(f"{tmp}/volgroup", "x86_64", "arm64")
            p = good_plan(root, hao, to=f"{tmp}/out", volgroup=vg,
                          base_cache="off", log_fmt="json")
            self.assertEqual(p["command"][1:3], ["build-image", "--checkout"])
            self.assertIn("--volgroup", p["command"])
            self.assertIn("--base-cache", p["command"])
            self.assertEqual(p["dry_run_command"][-1], "--dry-run")
            self.assertEqual(p["name"] if "name" in p else
                             Path(p["out"]).name,
                             "macOS-27-26B131-MacBookPro9-2-ptech")

    def test_bad_name_and_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            hao = macho(f"{tmp}/hao", "x86_64")
            p = good_plan(root, hao, to=f"{tmp}/out", name="../escape")
            self.assertFalse(p["buildable"])
            self.assertTrue(any("bundle name" in x for x in p["problems"]))
            Path(tmp, "out", "taken").mkdir(parents=True)
            p = good_plan(root, hao, to=f"{tmp}/out", name="taken")
            self.assertTrue(any("already exists" in x for x in p["problems"]))
            p = plan(root, assembly="../etc", system="Darwin",
                     machine="x86_64", hao_app=hao, free_bytes=200 << 30,
                     apfs_tools=[],
                     doc={"blockers": [], "unproven": [], "rows": {},
                          "warnings": []})
            self.assertTrue(any("plain name" in x for x in p["problems"]))

    def test_free_space_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            hao = macho(f"{tmp}/hao", "x86_64")
            p = good_plan(root, hao, to=f"{tmp}/out",
                          work_free_bytes=70 << 30, out_free_bytes=70 << 30,
                          same_device=True, free_bytes=None)
            self.assertTrue(any("share one volume" in x for x in p["problems"]))
            p = good_plan(root, hao, to=f"{tmp}/out",
                          work_free_bytes=70 << 30, out_free_bytes=30 << 30,
                          same_device=False, free_bytes=None)
            self.assertTrue(p["buildable"], p["problems"])
            p = good_plan(root, hao, to=f"{tmp}/out",
                          work_free_bytes=10 << 30, out_free_bytes=30 << 30,
                          same_device=False, free_bytes=None)
            self.assertTrue(any("work volume" in x for x in p["problems"]))


class TreeHash(unittest.TestCase):
    def test_lines_match_place_row_format(self):
        # Independent oracle: "rel %04o body" lines, DFS, dirs after
        # siblings, as plan/place.Row.hashRow + core/work.TreeHashLine.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / "a.txt").write_text("a"); (root / "a.txt").chmod(0o644)
            (root / "sub/b.txt").write_text("b"); (root / "sub/b.txt").chmod(0o644); (root / "sub").chmod(0o755)
            os.symlink("a.txt", root / "link")
            fa = hashlib.sha256(b"a").hexdigest()
            fb = hashlib.sha256(b"b").hexdigest()
            lines = (f"a.txt {0o644:04o} file {fa}\n"
                     f"link {0o777:04o} link a.txt\n"
                     f"sub {0o755:04o} dir\n"
                     f"sub/b.txt {0o644:04o} file {fb}\n")
            self.assertEqual(tree_sha256(root),
                             hashlib.sha256(lines.encode()).hexdigest())
            self.assertEqual(tree_sha256(root, without=("sub",)),
                             hashlib.sha256(lines.split("sub ")[0]
                                            .encode()).hexdigest())


class ExecuteAndVerify(unittest.TestCase):
    def _bundle(self, tmp, frames=2, corrupt=False):
        bundle = Path(tmp) / "out" / "macOS-27-26B131-MacBookPro9-2-ptech"
        bundle.mkdir(parents=True)
        idx = b"\0" * (64 * frames)
        (bundle / "index.bin").write_bytes(idx)
        (bundle / "stream.000").write_bytes(b"data")
        (bundle / "FINISH.json").write_text("{}")
        lines = ["format=ssdstream1", f"frames={frames}", "chunk_size=4096",
                 "segments=1", "model=MacBookPro9,2", "macos_build=26B131",
                 "sha256.index.bin=" + hashlib.sha256(idx).hexdigest(),
                 "sha256.FINISH.json=" +
                 hashlib.sha256(b"{}").hexdigest()]
        (bundle / "IMAGE").write_text("\n".join(lines) + "\n")
        if corrupt:
            (bundle / "index.bin").write_bytes(b"\0" * 64)
        return bundle

    def test_verify_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = self._bundle(tmp)
            r = verify_bundle(bundle, expect_build="26B131",
                              expect_model="MacBookPro9,2")
            self.assertTrue(r["ok"], r)
            r = verify_bundle(bundle, expect_build="26B999")
            self.assertFalse(r["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            bundle = self._bundle(tmp, corrupt=True)
            self.assertFalse(verify_bundle(bundle)["ok"])

    def test_execute_refuses_without_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp, present=set())
            p = good_plan(root, macho(f"{tmp}/hao", "x86_64"),
                          to=f"{tmp}/out")
            ran = []
            code = execute_plan(p, allow_unproven=True,
                                runner=lambda c: ran.append(c) or 0)
            self.assertEqual(code, 2)
            self.assertEqual(ran, [])

    def test_execute_unproven_gate_and_happy_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            hao = macho(f"{tmp}/hao", "x86_64")
            doc = {"blockers": [], "unproven": ["fl"], "rows": {},
                   "warnings": []}
            p = good_plan(root, hao, to=f"{tmp}/out", doc=doc)
            ran = []
            self.assertEqual(execute_plan(p, runner=lambda c: ran.append(c) or 0), 2)
            self.assertEqual(ran, [])
            self._bundle(tmp)
            code = execute_plan(p, allow_unproven=True,
                                runner=lambda c: ran.append(c) or 0)
            self.assertEqual(code, 0)
            self.assertEqual(ran[0][-1], "--dry-run")   # hao dry-run first
            self.assertNotIn("--dry-run", ran[1])       # then the build

    def test_execute_hao_failure_propagates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = fake_root(tmp)
            p = good_plan(root, macho(f"{tmp}/hao", "x86_64"),
                          to=f"{tmp}/out")
            self.assertEqual(execute_plan(p, runner=lambda c: 7), 7)


if __name__ == "__main__":
    unittest.main()
