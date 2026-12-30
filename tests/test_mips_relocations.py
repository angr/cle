# pylint: disable=missing-class-docstring
from __future__ import annotations

import binascii
import io
import os
import unittest

import cle
from cle.backends.elf.relocation.mips import R_MIPS_HI16, R_MIPS_LO16

TEST_FILE = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    os.path.join("..", "..", "binaries", "tests"),
    os.path.join("mips", "mips-hilo.o"),
)


class TestMipsRellocations(unittest.TestCase):

    @staticmethod
    def test_mips_hilo16():
        # 0x21000:        R_MIPS_HI16     3c080002        lui     $t0, 2
        # 0x21004:        R_MIPS_HI16     3c090002        lui     $t1, 2
        # 0x21008:        R_MIPS_LO16     21081004        addi    $t0, $t0, 4100
        # 0x2100c:        R_MIPS_LO16     2108102c        addi    $t0, $t0, 4140
        # 0x21010:        R_MIPS_HI16     3c080003        lui     $t0, 3
        # 0x21014:        R_MIPS_HI16     3c090004        lui     $t1, 4
        # 0x21018:        R_MIPS_LO16     2108101c        addi    $t0, $t0, 4124
        EXPECTED_RESULT = b"3c0800023c090002210810042108102c3c0800033c0900042108101c"

        ld = cle.Loader(TEST_FILE, auto_load_libs=False, main_opts={"base_addr": 0x21000})
        assert EXPECTED_RESULT == binascii.hexlify(ld.memory.load(0x21000, 0x1C))


class TestMipsHiLo16(unittest.TestCase):
    """At 0x29000, every high half in mips-hilo.o has to be rounded up."""

    BASE = 0x29000
    # The same bytes as GNU ld, with .text at 0x29000 and .data at 0x29020 as CLE lays them out
    EXPECTED = bytes.fromhex(
        "3c080003"  # 0x29000: lui  $t0, %hi(0x29004)      __start + 4
        "3c090003"  # 0x29004: lui  $t1, %hi(0x2902c)      g1 + 8
        "21089004"  # 0x29008: addi $t0, $t0, %lo(0x29004)
        "2108902c"  # 0x2900c: addi $t0, $t0, %lo(0x2902c)
        "3c080004"  # 0x29010: lui  $t0, %hi(0x3901c)      .data + 0x10000 - 4
        "3c090005"  # 0x29014: lui  $t1, %hi(0x4901c)      .data + 0x20000 - 4
        "2108901c"  # 0x29018: addi $t0, $t0, %lo(0x3901c), which is also %lo(0x4901c)
    )

    def _load(self, perform_relocations):
        return cle.Loader(
            TEST_FILE,
            auto_load_libs=False,
            perform_relocations=perform_relocations,
            main_opts={"base_addr": self.BASE},
        )

    def _text(self, ld):
        return ld.memory.load(self.BASE, len(self.EXPECTED))

    def test_high_half_rounded_up(self):
        ld = self._load(perform_relocations=True)
        assert self._text(ld) == self.EXPECTED

    def test_hi16_pairs_with_next_lo16_of_its_symbol(self):
        ld = self._load(perform_relocations=False)
        hi16_to_lo16 = {}
        for reloc in ld.main_object.relocs:
            if isinstance(reloc, R_MIPS_HI16):
                assert reloc.matching_lo16 is not None
                hi16_to_lo16[reloc.rebased_addr] = reloc.matching_lo16.rebased_addr
        assert hi16_to_lo16 == {0x29000: 0x29008, 0x29004: 0x2900C, 0x29010: 0x29018, 0x29014: 0x29018}

    def test_relocations_in_any_order(self):
        orders = {
            "reversed table order": lambda relocs: relocs[::-1],
            "by address": lambda relocs: sorted(relocs, key=lambda reloc: reloc.rebased_addr),
            "every LO16 first": lambda relocs: sorted(relocs, key=lambda reloc: not isinstance(reloc, R_MIPS_LO16)),
        }
        for name, order in orders.items():
            with self.subTest(order=name):
                ld = self._load(perform_relocations=False)
                for reloc in order(list(ld.main_object.relocs)):
                    assert reloc.relocate()
                assert self._text(ld) == self.EXPECTED

    def test_single_hi16_relocated_alone(self):
        # Like relocating a single address range after loading with perform_relocations=False
        for relocate_lo16_first in (False, True):
            with self.subTest(relocate_lo16_first=relocate_lo16_first):
                ld = self._load(perform_relocations=False)
                relocs = {reloc.rebased_addr: reloc for reloc in ld.main_object.relocs}
                if relocate_lo16_first:
                    assert relocs[0x29018].relocate()
                before = self._text(ld)

                assert relocs[0x29014].relocate()

                # Only the lui at 0x29014 changed, to its final value
                assert self._text(ld) == before[:0x14] + self.EXPECTED[0x14:0x18] + before[0x18:]

    def test_hi16_relocated_twice(self):
        ld = self._load(perform_relocations=False)
        hi16s = [reloc for reloc in ld.main_object.relocs if isinstance(reloc, R_MIPS_HI16)]
        assert len(hi16s) == 4
        for reloc in hi16s:
            offset = reloc.rebased_addr - self.BASE
            for _ in range(2):
                assert reloc.relocate()
                assert self._text(ld)[offset : offset + 4] == self.EXPECTED[offset : offset + 4]

    def test_every_relocation_twice(self):
        ld = self._load(perform_relocations=True)
        for reloc in ld.main_object.relocs:
            assert reloc.relocate()
        assert self._text(ld) == self.EXPECTED

    def test_hi16_without_lo16(self):
        ld = self._load(perform_relocations=False)
        hi16 = next(reloc for reloc in ld.main_object.relocs if reloc.rebased_addr == 0x29000)
        assert isinstance(hi16, R_MIPS_HI16)  # for pyright, relocs are typed as Relocation
        hi16.matching_lo16 = None

        with self.assertLogs("cle.backends.elf.relocation.mips", level="WARNING") as logs:
            assert hi16.relocate()

        assert "0x29000 has no matching R_MIPS_LO16" in logs.output[0]
        assert self._text(ld)[:4] == self.EXPECTED[:4]

    def test_unpaired_hi16_is_not_kept_after_its_table(self):
        with open(TEST_FILE, "rb") as f:
            data = f.read()
        # Turn the R_MIPS_LO16 at 0x18 into R_MIPS_NONE, so the R_MIPS_HI16 at 0x10 and 0x14 have no match
        lo16 = bytes.fromhex("00000018 00000206")
        assert data.count(lo16) == 1
        data = data.replace(lo16, bytes.fromhex("00000018 00000200"))

        ld = cle.Loader(io.BytesIO(data), auto_load_libs=False, perform_relocations=False)
        obj = ld.main_object
        assert isinstance(obj, cle.ELF)
        unpaired = [r.relative_addr for r in obj.relocs if isinstance(r, R_MIPS_HI16) and r.matching_lo16 is None]
        assert unpaired == [0x10, 0x14]
        assert not obj._unpaired_mips_hi16

    def test_rela_hi16_without_lo16_does_not_warn(self):
        path = os.path.join(os.path.dirname(TEST_FILE), "..", "mipsn32", "n32_el.o")
        ld = cle.Loader(path, auto_load_libs=False, perform_relocations=False)
        hi16 = next(reloc for reloc in ld.main_object.relocs if isinstance(reloc, R_MIPS_HI16))
        assert hi16.is_rela
        hi16.matching_lo16 = None

        with self.assertNoLogs("cle.backends.elf.relocation.mips", level="WARNING"):
            assert hi16.relocate()


if __name__ == "__main__":
    unittest.main()
