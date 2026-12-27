import hashlib, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import intel_doctor as d

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class Doctor(unittest.TestCase):
    def test_real_checkout_blocked_honestly(self):
        r = d.diagnose(ROOT)
        self.assertFalse(r["buildable"])
        self.assertIn("hao_runtime", r["blockers"])
        self.assertEqual(r["blockers"], ["hao_runtime"])  # codeid réparée: recompilable, non prouvée

    def test_opencore_108_warns_not_satisfies(self):
        with tempfile.TemporaryDirectory() as t:
            open(os.path.join(t, "OpenCore-1.0.8-RELEASE.zip"), "wb").write(b"x")
            found, warn = d.scan_cache(t)
            self.assertNotIn("opencore_release", found)
            self.assertTrue(any("1.0.5" in w for w in warn))

    def test_place_refuses_sha_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            open(os.path.join(t, "Kernel_Debug_Kit_26.7.3_build_25G342.dmg"), "wb").write(b"fake")
            acts = dict(d.place(ROOT, t, dry_run=True))
            self.assertIn("REFUS", acts["kdk"])

    def test_classes_cover_known(self):
        rows = d.load_classes(ROOT)
        self.assertEqual(rows["kdk"]["class"], "download")
        self.assertEqual(rows["darwin27_kernel"]["class"], "made-on-mac")

class DoctorAudit(unittest.TestCase):
    def test_common_pins_loaded(self):
        pins = d.load_download_pins(ROOT)
        for row in ("psp_2.0.5", "ipsw_tool", "virtualsmc_release",
                    "python_site_requests"):
            self.assertIn(row, pins)
            self.assertEqual(len(pins[row]["sha256"]), 64)

    def test_no_false_blockers_for_x86_targets_without_rows(self):
        r = d.diagnose(ROOT)
        for row in ("rec_bootguard", "rec_lcwrap", "ssdinstall",
                    "ssdpush_agent_x86_64", "efi_record"):
            self.assertNotIn(row, r["blockers"], row)
        self.assertEqual(r["rows"]["rec_bootguard"]["status"],
                         "recompilable-x86_64")

    def test_none_arch_is_not_recompilable(self):
        r = d.diagnose(ROOT)
        for row in ("oclp_source", "shader_caches_golden_gate",
                    "shared_cache_builder", "kernel_repair_efi"):
            self.assertNotEqual(r["rows"][row]["status"],
                                "recompilable-x86_64", row)
        self.assertEqual(r["rows"]["shader_caches_golden_gate"]["status"],
                         "optional-harvested")  # optional caches, pas recompilable

    def test_true_blockers_remain(self):
        r = d.diagnose(ROOT)
        self.assertEqual(r["rows"]["hao_runtime"]["status"], "release-asset-only")
        self.assertEqual(r["rows"]["efi_record_license"]["status"], "present")
        self.assertEqual(r["rows"]["swift_guest_region_26B131"]["status"], "optional-harvested")
        for fold in ("hao_runtime_fold", "hao_runtime_fold_catalog"):
            self.assertEqual(r["rows"][fold]["status"], "variant-only", fold)
            self.assertNotIn(fold, r["blockers"])
        self.assertFalse(r["buildable"])
        self.assertTrue(r["unproven"])

    def test_cache_mismatch_blocks_and_place_without_cache_fails(self):
        with tempfile.TemporaryDirectory() as t:
            open(os.path.join(t, "Universal-Binaries.dmg"), "wb").write(b"fake")
            r = d.diagnose(ROOT, t, verify=True)
            self.assertEqual(r["rows"]["psp_2.0.5"]["status"], "cache-sha-mismatch")
            self.assertIn("psp_2.0.5", r["blockers"])
            acts = dict(d.place(ROOT, t, dry_run=True))
            self.assertIn("REFUS", acts["psp_2.0.5"])
        self.assertEqual(d.main(["--root", ROOT, "--place"]), 2)

    def test_duplicate_cache_warns_and_keeps_first(self):
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, "a")); os.mkdir(os.path.join(t, "b"))
            for sub in ("a", "b"):
                open(os.path.join(t, sub, "InstallAssistant.pkg"), "wb").write(b"x")
            found, warn = d.scan_cache(t)
            self.assertTrue(found["installer"].endswith(os.path.join("a", "InstallAssistant.pkg")))
            self.assertTrue(any("doublon" in w for w in warn))

if __name__ == "__main__":
    unittest.main()

class Beta1Profile(unittest.TestCase):
    def test_beta1_repins_stock_only(self):
        r = d.diagnose(ROOT, runtime="beta1")
        self.assertNotIn("hao_runtime", r["blockers"])
        self.assertEqual(r["rows"]["hao_runtime"]["status"], "downloadable-beta")
        self.assertIn("hao_runtime", r["unproven"])  # jamais prouvé
        for fold in ("hao_runtime_fold", "hao_runtime_fold_catalog"):
            self.assertNotIn(fold, r["blockers"], fold)
            self.assertIn(fold, r["optional"], fold)
        self.assertEqual(r["blockers"], [])  # plus aucun blocker; buildable reste False (non prouvées)
        self.assertFalse(r["buildable"])
        self.assertEqual(r["runtime_profile"], "beta1")

    def test_beta1_cache_sha_decides(self):
        with tempfile.TemporaryDirectory() as t:
            open(os.path.join(t, d.BETA1_RUNTIME["stock"]["file"]), "wb").write(b"fake")
            r = d.diagnose(ROOT, t, verify=True, runtime="beta1")
            self.assertEqual(r["rows"]["hao_runtime"]["status"], "cache-sha-mismatch")
            self.assertIn("hao_runtime", r["blockers"])

    def test_beta1_pins_wellformed_and_profile_matches(self):
        import json as _json
        prof = _json.load(open(os.path.join(
            ROOT, "ptech/profiles/mbp92-26B131-runtime-beta1.json")))
        self.assertTrue(prof["explicit_beta"])
        self.assertEqual(prof["runtime"]["hao_runtime"]["sha256"],
                         d.BETA1_RUNTIME["stock"]["sha256"])
        self.assertEqual(prof["runtime"]["hao_runtime_fold_witness"]["satisfies"], [])
        for a in (d.BETA1_RUNTIME["stock"], d.BETA1_RUNTIME["fold_witness"]):
            self.assertEqual(len(a["sha256"]), 64)
            self.assertEqual(len(a["payload_row_sha256"]), 64)


class OptionalBlockersRemoved(unittest.TestCase):
    def test_eight_former_blockers_gone_beta1(self):
        r = d.diagnose(ROOT, runtime="beta1")
        for row in ("efi_record_license","hao_runtime_fold","hao_runtime_fold_catalog",
                    "font_registry_golden_gate","icon_caches_golden_gate",
                    "shader_caches_golden_gate","swift_guest_region_26B131",
                    "user_template_golden_gate"):
            self.assertNotIn(row, r["blockers"], row)
        self.assertEqual(len(r["optional"]), 7)
        self.assertFalse(r["buildable"])  # 60 non prouvées, pas de promesse
    def test_license_checkout_sha_is_pin(self):
        rel, pin = d.CHECKOUT_SOURCES["efi_record_license"]
        self.assertEqual(d.sha256(os.path.join(ROOT, rel)), pin)
        acts = dict(d.place(ROOT, tempfile.mkdtemp(), dry_run=True))
        self.assertIn("efi_record_license", acts)


class Rows71Audit(unittest.TestCase):
    def test_codeid_recompilable_unproven_not_blocked(self):
        # import cassé réparé (linker Go identity.Carrier, build() testé en
        # simulé): recompilable-x86_64, needs hao-runtime, jamais prouvée ici
        r = d.diagnose(ROOT, runtime="beta1")
        self.assertEqual(r["rows"]["codeid_carrier"]["status"], "recompilable-x86_64")
        self.assertIn("needs=hao-runtime", r["rows"]["codeid_carrier"]["detail"])
        self.assertIn("codeid_carrier", r["unproven"])
        self.assertNotIn("codeid_carrier", r["blockers"])
        self.assertEqual(len(r["unproven"]), 60)  # 71 - 11 producer-linux-proven
    def test_all_downloadable_recognisable_in_cache(self):
        pins = d.load_download_pins(ROOT)
        self.assertEqual(len(pins), 23)
        with tempfile.TemporaryDirectory() as t:
            for pin in pins.values():
                open(os.path.join(t, os.path.basename(pin["path"])), "wb").write(b"x")
            found, _ = d.scan_cache(t, pins)
            self.assertTrue(set(pins) <= set(found))


class LinuxProven20261221(unittest.TestCase):
    def test_eleven_producers_proven_linux_inputs_still_needed(self):
        r = d.diagnose(ROOT, runtime="beta1")
        proven = {n for n, e in r["rows"].items()
                  if e["status"] == "producer-linux-proven"}
        self.assertEqual(proven, set(d.LINUX_PROVEN))
        self.assertEqual(len(proven), 11)
        self.assertFalse(proven & set(r["unproven"]))
        self.assertFalse(r["buildable"])  # inputs réels + 60 non prouvées
        for n in proven:
            self.assertIn("inputs à fournir", r["rows"][n]["detail"], n)
    def test_seventeen_mac_only_exact(self):
        r = d.diagnose(ROOT, runtime="beta1")
        mac = {n for n, e in r["rows"].items()
               if e["status"] in ("made-on-mac", "producer-in-checkout")}
        self.assertEqual(mac, set(d.MAC_ONLY))
        self.assertEqual(len(mac), 17)
        self.assertIn("hdiutil", r["rows"]["golden_gate_installer_art"]["detail"])
        self.assertIn("codesign", r["rows"]["tahoe_native_donors"]["detail"])
        self.assertIn("ld64", r["rows"]["shared_cache_witness_template"]["detail"])
        self.assertIn("ditto", r["rows"]["oclp_hardware"]["detail"])

class ProducerAliases(unittest.TestCase):
    def test_moved_producers_resolve(self):
        for producer in (
            "the hao app (work/metallib): the shader_repair worker",
            "the hao app (work/quad): the quad_runtime worker",
            "src/kernel/foundation/kernel-foundation kernel",
            "src/metal/live-text/live-text inputs",
        ):
            self.assertTrue(d.producer_exists(ROOT, producer), producer)

    def test_unknown_producer_still_warns(self):
        self.assertFalse(d.producer_exists(ROOT, "src/nowhere/tool run"))
        self.assertFalse(d.producer_exists(ROOT, ""))
