"""helper_sign order: strip before any signature removal (run #7 regression).

On the Intel CI runner (no HAO_LLVM_TOOLCHAIN, so tool('strip') is Apple's
xcrun strip) `codesign --remove-signature` before `strip -S -x` left the
signature blob as slack in __LINKEDIT and Apple strip refused the x86_64
slice of the universal relocate helper. llvm-strip tolerates that slack,
which hid the ordering bug on a pinned-toolchain build Mac.
"""
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from dyld_rebuild import helper_sign


def thin_macho():
    raw = bytearray(128)
    struct.pack_into("<I", raw, 0, 0xFEEDFACF)   # MH_MAGIC_64
    struct.pack_into("<I", raw, 16, 1)           # ncmds
    struct.pack_into("<II", raw, 32, 0x1B, 24)   # LC_UUID, cmdsize
    raw[40:56] = bytes(range(16))
    return bytes(raw)


class HelperSignOrderTests(unittest.TestCase):
    def test_strip_runs_first_and_signature_is_never_removed_before_it(self):
        calls = []
        fake_compilers = types.ModuleType("dyld_rebuild.compilers")
        fake_compilers.tool = lambda name: "/usr/bin/" + name
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "relocate"
            binary.write_bytes(thin_macho())
            with patch.dict(sys.modules, {"dyld_rebuild.compilers": fake_compilers}), \
                 patch.object(helper_sign.subprocess, "run",
                              side_effect=lambda cmd, check: calls.append(cmd)):
                helper_sign.sign(binary, "org.hao.relocate")
            rewritten = binary.read_bytes()
        self.assertEqual(calls[0], ["/usr/bin/strip", "-S", "-x", str(binary)])
        self.assertNotIn("--remove-signature", [arg for cmd in calls for arg in cmd])
        self.assertEqual(calls[1][:4], ["codesign", "--force", "--sign", "-"])
        self.assertEqual(calls[2][:3], ["codesign", "--verify", "--strict"])
        # UUID was derived (version/variant bits set), not left as the input.
        self.assertNotEqual(rewritten[40:56], bytes(range(16)))
        self.assertEqual(rewritten[46] & 0xF0, 0x50)
        self.assertEqual(rewritten[48] & 0xC0, 0x80)


if __name__ == "__main__":
    unittest.main()
