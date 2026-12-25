# pylint:disable=no-self-use
from __future__ import annotations

import os
import unittest

import archinfo

try:
    import pypcode
except ImportError:
    pypcode = None

import cle
from cle.backends.elf.elf import ELF

test_location = str(os.path.join(os.path.dirname(os.path.realpath(__file__)), "../../binaries/tests"))


@unittest.skipIf(pypcode is None, "pypcode not installed")
class TestArchPcodeDetect(unittest.TestCase):
    """
    Test architecture detection.
    """

    def test_elf_m68k(self):
        binpath = os.path.join(test_location, "m68k/mul_add_sub_xor_m68k_be")
        ld = cle.Loader(binpath, auto_load_libs=True)
        arch = ld.main_object.arch
        assert isinstance(arch, archinfo.ArchPcode)
        assert arch.name == "68000:BE:32:default"

    def test_elf_hppa(self):
        binpath = os.path.join(test_location, "hppa/test-instr_hppa")
        ld = cle.Loader(binpath, auto_load_libs=False)
        arch = ld.main_object.arch
        self.assertIsInstance(arch, archinfo.ArchPcode)
        self.assertEqual(arch.name, "pa-risc:BE:32:default")

    def test_opinion_secondary_forms(self):
        matches = ELF._pcode_secondary_matches
        self.assertTrue(matches("528", 0x210))
        self.assertFalse(matches("528", 0x214))
        self.assertTrue(matches("0x2d", 0x2D))
        self.assertFalse(matches("0x2d", 0))
        self.assertTrue(matches("0b .... .... .... .... .... .... .... .011", 0x43))
        self.assertFalse(matches("0b .... .... .... .... .... .... .... .011", 0x42))
        self.assertTrue(matches("0b ....", 0xFF))
        self.assertFalse(matches("0b", 0))
        self.assertFalse(matches("0b   ", 0))
        self.assertFalse(matches("golang", 0))
        self.assertFalse(matches("0b .... malformed", 0))


if __name__ == "__main__":
    unittest.main()
