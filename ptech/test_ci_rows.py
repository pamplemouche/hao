#!/usr/bin/env python3
"""ci_rows fetch/classification tests: no network, urlopen is stubbed.
Run: python3 -m unittest ptech.test_ci_rows (from repo top)."""
import hashlib, io, tempfile, unittest
from pathlib import Path
from unittest import mock
import importlib.util
spec=importlib.util.spec_from_file_location(
    'ci_rows',Path(__file__).with_name('ci_rows.py'))
ci=importlib.util.module_from_spec(spec); spec.loader.exec_module(ci)
DATA=b'elf.h bytes'; WANT=hashlib.sha256(DATA).hexdigest()
class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self,*a): self.close()
class Fetch(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old=ci.TOP; ci.TOP=Path(self.tmp.name)
    def tearDown(self): ci.TOP=self.old; self.tmp.cleanup()
    def fetch(self,side,rounds=2):
        with mock.patch.object(ci.urllib.request,'urlopen',side_effect=side) as u:
            ok=ci.fetch_verified(['https://a/x','https://b/x'],'in/elf.h',WANT,
                                 rounds=rounds,timeout=7,delay=0)
        return ok,u
    def test_mirror_after_timeout_and_timeout_passed(self):
        ok,u=self.fetch([TimeoutError('slow'),Resp(DATA)])
        self.assertTrue(ok)
        self.assertEqual((ci.TOP/'in/elf.h').read_bytes(),DATA)
        self.assertTrue(all(c.kwargs.get('timeout')==7 for c in u.call_args_list))
    def test_sha_mismatch_leaves_no_partial_or_dst(self):
        ok,_=self.fetch([Resp(b'wrong'),Resp(b'wrong2')],rounds=1)
        self.assertFalse(ok)
        self.assertFalse((ci.TOP/'in/elf.h').exists())
        self.assertFalse((ci.TOP/'in/elf.h.part').exists())
    def test_poisoned_existing_file_is_refetched(self):
        p=ci.TOP/'in/elf.h'; p.parent.mkdir(parents=True); p.write_bytes(b'partial')
        ok,_=self.fetch([Resp(DATA)],rounds=1)
        self.assertTrue(ok); self.assertEqual(p.read_bytes(),DATA)
    def test_cached_skips_network(self):
        p=ci.TOP/'in/elf.h'; p.parent.mkdir(parents=True); p.write_bytes(DATA)
        ok,u=self.fetch(AssertionError('network used'),rounds=1)
        self.assertTrue(ok); u.assert_not_called()
class Classify(unittest.TestCase):
    def test_blocked_fetch(self):
        self.assertEqual(ci.blocked_fetch('netboot-booter',{'elf_h':False}),['elf_h'])
        self.assertEqual(ci.blocked_fetch('netboot-booter',{'elf_h':True}),[])
        self.assertEqual(ci.blocked_fetch('runtime-helpers',
            {'frida_x86_devkit':True,'frida_arm64_devkit':False,'frida_gum':True}),
            ['frida_arm64_devkit'])
        self.assertEqual(ci.blocked_fetch('live-text',{'elf_h':False}),[],
                         'musl must never block live-text')
    def test_live_text_preflight_row(self):
        # Real lock tree: the Apple row resolves and is absent in a bare
        # checkout, so main() classifies blocked-store-apple, not failed.
        p=ci.row_store_path('live_text_inputs')
        self.assertEqual(p,'store/artifacts/live-text-inputs-26B131-20261111-5aaa286dfe6f')
    def test_elfh_pin_consistent_with_build_script(self):
        sh=(ci.TOP/'internal/install/netboot/booter/ipxe/build-ipxe.sh').read_text()
        self.assertIn('ELFH='+ci.ELFH_SHA,sh)
        for u in ci.ELFH_URLS: self.assertIn(u,sh)
if __name__=='__main__': unittest.main()
