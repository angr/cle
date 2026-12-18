"""Relocation types for MIPS 32-bit.

Reference: https://refspecs.linuxfoundation.org/elf/mipsabi.pdf page 4-19

The main document is old and does not contain all the relocation types. I
could not find a more recent document, so I had to rely on the source code of
GNU binutils for all relocations that are not in the main document. See
include/elf/mips.h in the binutils source code.
"""

from __future__ import annotations

from archinfo import Endness

from .generic import (
    GenericAbsoluteAddendReloc,
    GenericAbsoluteReloc,
    GenericCopyReloc,
    GenericRelativeReloc,
    GenericTLSDoffsetReloc,
    GenericTLSModIdReloc,
    GenericTLSOffsetReloc,
)

# pylint: disable=missing-class-docstring


class R_MIPS_32(GenericAbsoluteAddendReloc):
    __slots__ = ()


class R_MIPS_REL32(GenericRelativeReloc):
    __slots__ = ()


class R_MIPS_26(GenericAbsoluteReloc):
    __slots__ = ()

    def relocate(self):
        if not self.resolved:
            return False

        original_value = self.owner.memory.unpack_word(self.dest_addr)
        original_value += self.value // 4

        self.owner.memory.pack_word(self.dest_addr, original_value)
        return True


class R_MIPS_JUMP_SLOT(GenericAbsoluteReloc):
    __slots__ = ()


class R_MIPS_GLOB_DAT(GenericAbsoluteReloc):
    __slots__ = ()


class R_MIPS_TLS_DTPMOD32(GenericTLSModIdReloc):
    __slots__ = ()


class R_MIPS_TLS_TPREL32(GenericTLSOffsetReloc):
    __slots__ = ()


class R_MIPS_TLS_DTPREL32(GenericTLSDoffsetReloc):
    __slots__ = ()


def _immediate_addr(reloc) -> int:
    """Address of the 16-bit immediate of the instruction a relocation patches: the low half of the word."""
    if reloc.arch.memory_endness == Endness.BE:
        return reloc.dest_addr + 2
    return reloc.dest_addr


class R_MIPS_HI16(GenericAbsoluteReloc):
    """
    The high half of an address, as in ``lui $t0, %hi(sym)``.

    The address is the symbol plus an addend, and the addend is split between two instructions: its high half
    is this instruction's immediate, and its low half is the immediate of the matching R_MIPS_LO16. That is the
    next R_MIPS_LO16 for the same symbol in the relocation table, and several R_MIPS_HI16 can share it.
    """

    __slots__ = ("_matching_lo16",)

    def __init__(self, owner, symbol, relative_addr, addend=None):
        super().__init__(owner, symbol, relative_addr, addend)
        # Wait in the owner for the next R_MIPS_LO16 with this symbol, which sets _matching_lo16 when created
        self._matching_lo16: R_MIPS_LO16 | None = None
        owner._unpaired_mips_hi16.setdefault(symbol, []).append(self)

    def find_matching_lo16_relocation(self):
        return self._matching_lo16

    def relocate(self):
        if not self.resolved:
            return False

        immediate_addr = _immediate_addr(self)
        high_addend = self.owner.memory.unpack_word(immediate_addr, size=2)
        low_addend = self.find_matching_lo16_relocation()._original_immediate
        address = self.value + (high_addend << 16) + low_addend

        # The R_MIPS_LO16 instruction sign-extends the low half, which subtracts 0x10000 when the low half is
        # 0x8000 or more. Adding 0x8000 before shifting rounds the high half up by one to make up for that.
        high_half = (address + 0x8000) >> 16
        self.owner.memory.pack_word(immediate_addr, high_half, size=2)  # pack_word keeps the low 16 bits
        return True


class R_MIPS_LO16(GenericAbsoluteReloc):
    """The low half of an address, as in ``lw $t1, %lo(sym)($t0)``. See R_MIPS_HI16."""

    __slots__ = ("_original_immediate",)

    def __init__(self, owner, symbol, relative_addr, addend=None):
        super().__init__(owner, symbol, relative_addr, addend)
        # The low half of the addend, which the matching R_MIPS_HI16 relocations need. Saved now, before
        # relocate() overwrites it, so that the relocations can be applied in any order.
        self._original_immediate = owner.memory.unpack_word(_immediate_addr(self), size=2, signed=True)

        # Relocations are created in table order, so this is the next R_MIPS_LO16 after every R_MIPS_HI16 that
        # is still waiting for this symbol: it is their match
        for hi16 in owner._unpaired_mips_hi16.pop(symbol, ()):
            hi16._matching_lo16 = self

    def relocate(self):
        if not self.resolved:
            return False

        immediate_addr = _immediate_addr(self)
        low_addend = self.owner.memory.unpack_word(immediate_addr, size=2)
        address = self.value + low_addend
        self.owner.memory.pack_word(immediate_addr, address, size=2)  # pack_word keeps the low 16 bits
        return True


class R_MIPS_64(GenericAbsoluteAddendReloc):
    __slots__ = ()


class R_MIPS_COPY(GenericCopyReloc):
    __slots__ = ()


class R_MIPS_TLS_DTPMOD64(GenericTLSModIdReloc):
    __slots__ = ()


class R_MIPS_TLS_DTPREL64(GenericTLSDoffsetReloc):
    __slots__ = ()


class R_MIPS_TLS_TPREL64(GenericTLSOffsetReloc):
    __slots__ = ()


relocation_table_mips = {
    # 1: R_MIPS_16,
    2: R_MIPS_32,
    3: R_MIPS_REL32,
    4: R_MIPS_26,
    5: R_MIPS_HI16,
    6: R_MIPS_LO16,
    # 7: R_MIPS_GPREL16,
    # 8: R_MIPS_LITERAL,
    # 9: R_MIPS_GOT16,
    # 10: R_MIPS_PC16,
    # 11: R_MIPS_CALL16,
    # 12: R_MIPS_GPREL32,
    # 13: R_MIPS_UNUSED1,
    # 14: R_MIPS_UNUSED2,
    # 15: R_MIPS_UNUSED3,
    # 16: R_MIPS_SHIFT5,
    # 17: R_MIPS_SHIFT6,
    18: R_MIPS_64,
    # 19: R_MIPS_GOT_DISP,
    # 20: R_MIPS_GOT_PAGE,
    # 21: R_MIPS_GOT_OFST,
    # 22: R_MIPS_GOT_HI16,
    # 23: R_MIPS_GOT_LO16,
    # 24: R_MIPS_SUB,
    # 25: R_MIPS_INSERT_A,
    # 26: R_MIPS_INSERT_B,
    # 27: R_MIPS_DELETE,
    # 28: R_MIPS_HIGHER,
    # 29: R_MIPS_HIGHEST,
    # 30: R_MIPS_CALL_HI16,
    # 31: R_MIPS_CALL_LO16,
    # 32: R_MIPS_SCN_DISP,
    # 33: R_MIPS_REL16,
    # 34: R_MIPS_ADD_IMMEDIATE,
    # 35: R_MIPS_PJUMP,
    # 36: R_MIPS_RELGOT,
    # 37: R_MIPS_JALR,
    38: R_MIPS_TLS_DTPMOD32,
    39: R_MIPS_TLS_DTPREL32,
    40: R_MIPS_TLS_DTPMOD64,
    41: R_MIPS_TLS_DTPREL64,
    # 42: R_MIPS_TLS_GD,
    # 43: R_MIPS_TLS_LDM,
    # 44: R_MIPS_TLS_DTPREL_HI16,
    # 45: R_MIPS_TLS_DTPREL_LO16,
    # 46: R_MIPS_TLS_GOTTPREL,
    47: R_MIPS_TLS_TPREL32,
    48: R_MIPS_TLS_TPREL64,
    # 49: R_MIPS_TLS_TPREL_HI16,
    # 50: R_MIPS_TLS_TPREL_LO16,
    51: R_MIPS_GLOB_DAT,
    # 60: R_MIPS_PC21_S2,
    # 61: R_MIPS_PC26_S2,
    # 62: R_MIPS_PC18_S3,
    # 63: R_MIPS_PC19_S2,
    # 64: R_MIPS_PCHI16,
    # 65: R_MIPS_PCLO16,
    126: R_MIPS_COPY,
    127: R_MIPS_JUMP_SLOT,
    # 248: R_MIPS_PC32,
    # 249: R_MIPS_EH,
    # 250: R_MIPS_GNU_REL16_S2,
    # 253: R_MIPS_GNU_VTINHERIT,
    # 254: R_MIPS_GNU_VTENTRY,
}

__all__ = ("relocation_table_mips",)
