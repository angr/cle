from __future__ import annotations

import copy
import io
import os
import pickle
import struct

import pytest
from elftools.elf import dynamic, enums, sections
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

import cle
from cle.backends.elf import elf as elfmod

TEST_BASE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "binaries", "tests")

# (path, ELF class, little endian) of binaries with symbol tables
SYMBOL_BINARIES = [
    ("x86_64/fauxware", 64, True),
    ("i386/fauxware", 32, True),
    ("ppc/fauxware", 32, False),
    ("s390x/fauxware", 64, False),
]

# (path, section type) of binaries with relocation sections
RELOCATION_BINARIES = [
    ("x86_64/fauxware", "SHT_RELA"),  # 64-bit LE RELA
    ("s390x/fauxware", "SHT_RELA"),  # 64-bit BE RELA
    ("i386/fauxware", "SHT_REL"),  # 32-bit LE REL
    ("armel/fauxware", "SHT_REL"),  # 32-bit LE REL
    ("mips/checkbyte", "SHT_REL"),  # 32-bit BE REL
    ("ppc/fauxware", "SHT_RELA"),  # 32-bit BE RELA
    ("mipsn32/n32_el.o", "SHT_RELA"),  # 32-bit LE RELA
]


def _path(rel):
    return os.path.join(TEST_BASE, rel)


def _read(rel):
    with open(_path(rel), "rb") as f:
        return f.read()


def _open(data):
    elf = ELFFile(io.BytesIO(data))
    return elf, list(elf.iter_sections())


def _container_signature(container):
    """Capture every field of a pyelftools Container, including field order and value types."""
    items = []
    for key, value in container.items():
        if isinstance(value, dict):
            value = _container_signature(value)
        else:
            value = (type(value).__name__, value)
        items.append((key, value))
    return tuple(items)


def _symbol_signature(sym):
    return (type(sym).__name__, sym.name, type(sym.name).__name__, _container_signature(sym.entry))


def _relocation_signature(rel):
    return (type(rel).__name__, rel.is_RELA(), rel.elffile is None, _container_signature(rel.entry))


def _symbol_tables(secs):
    return [s for s in secs if isinstance(s, sections.SymbolTableSection)]


def _relocation_sections(secs):
    return [s for s in secs if isinstance(s, RelocationSection)]


class _LimitedStream(io.BytesIO):
    """A stream that behaves as if the data ended at the given limit."""

    def __init__(self, data, limit):
        super().__init__(data)
        self.limit = limit

    def read(self, size=-1):
        pos = self.tell()
        if pos >= self.limit:
            return b""
        if size is None or size < 0:
            size = self.limit - pos
        return super().read(min(size, self.limit - pos))


def _section_header_offset(data, index):
    endian = "<" if data[5] == 1 else ">"
    if data[4] == 2:  # ELFCLASS64
        e_shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
        e_shentsize = struct.unpack_from(endian + "H", data, 0x3A)[0]
    else:
        e_shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
        e_shentsize = struct.unpack_from(endian + "H", data, 0x2E)[0]
    return e_shoff + index * e_shentsize


def _set_sh_entsize(data, index, value):
    data = bytearray(data)
    off = _section_header_offset(data, index)
    endian = "<" if data[5] == 1 else ">"
    if data[4] == 2:
        struct.pack_into(endian + "Q", data, off + 0x38, value)
    else:
        struct.pack_into(endian + "I", data, off + 0x24, value)
    return bytes(data)


def _make_elf64_rel(little_endian):
    """Build a minimal ELF64 relocatable object with one SHT_REL section."""
    endian = "<" if little_endian else ">"
    shstrtab = b"\0.rel.test\0.shstrtab\0"
    relocs = struct.pack(endian + "QQ", 0x10, (1 << 32) | 2) + struct.pack(endian + "QQ", 0x20, (3 << 32) | 0xFFFFFFFF)
    ehsize = 64
    shentsize = 64
    rel_off = ehsize
    shstr_off = rel_off + len(relocs)
    shoff = shstr_off + len(shstrtab)
    ident = b"\x7fELF" + bytes([2, 1 if little_endian else 2, 1, 0]) + b"\0" * 8
    ehdr = ident + struct.pack(
        endian + "HHIQQQIHHHHHH",
        1,  # ET_REL
        62,  # EM_X86_64
        1,
        0,
        0,
        shoff,
        0,
        ehsize,
        0,
        0,
        shentsize,
        3,
        2,
    )

    def shdr(name, sh_type, offset, size, entsize):
        return struct.pack(endian + "IIQQQQIIQQ", name, sh_type, 0, 0, offset, size, 0, 0, 1, entsize)

    shdrs = shdr(0, 0, 0, 0, 0) + shdr(1, 9, rel_off, len(relocs), 16) + shdr(11, 3, shstr_off, len(shstrtab), 0)
    return ehdr + relocs + shstrtab + shdrs


#
# Symbol tables
#


@pytest.mark.parametrize(("rel", "elfclass", "little_endian"), SYMBOL_BINARIES)
def test_bulk_symbol_table_matches_pyelftools(rel, elfclass, little_endian):
    elf, secs = _open(_read(rel))
    assert elf.elfclass == elfclass
    assert elf.little_endian == little_endian
    symtabs = _symbol_tables(secs)
    assert symtabs
    for symtab in symtabs:
        expected = list(symtab.iter_symbols())
        actual = elfmod._bulk_parse_symbol_table(symtab)
        assert actual is not None, symtab.name
        assert len(actual) == len(expected) == symtab.num_symbols()
        for got, ref in zip(actual, expected):
            assert _symbol_signature(got) == _symbol_signature(ref)


def test_bulk_symbol_table_non_utf8_names():
    data = bytearray(_read("x86_64/fauxware"))
    elf, _ = _open(bytes(data))
    dynstr = elf.get_section_by_name(".dynstr")
    # Replace the first character of the first name with an invalid UTF-8 byte.
    data[dynstr["sh_offset"] + 1] = 0xFF
    elf, _ = _open(bytes(data))
    symtab = elf.get_section_by_name(".dynsym")
    expected = list(symtab.iter_symbols())
    actual = elfmod._bulk_parse_symbol_table(symtab)
    assert actual is not None
    assert any("\ufffd" in s.name for s in expected)
    assert [_symbol_signature(s) for s in actual] == [_symbol_signature(s) for s in expected]


def test_bulk_symbol_table_unknown_enum_values():
    data = bytearray(_read("x86_64/fauxware"))
    elf, _ = _open(bytes(data))
    dynsym = elf.get_section_by_name(".dynsym")
    off = dynsym["sh_offset"] + 24  # second symbol, Elf64_Sym
    data[off + 4] = 0xF7  # st_info: unknown bind and type
    data[off + 5] = 0x7F  # st_other: local bits and unknown visibility
    struct.pack_into("<H", data, off + 6, 0xFFF0)  # st_shndx: reserved, unnamed value
    elf, _ = _open(bytes(data))
    symtab = elf.get_section_by_name(".dynsym")
    expected = list(symtab.iter_symbols())
    actual = elfmod._bulk_parse_symbol_table(symtab)
    assert actual is not None
    assert isinstance(expected[1]["st_shndx"], int)
    assert [_symbol_signature(s) for s in actual] == [_symbol_signature(s) for s in expected]


def test_bulk_symbol_table_empty():
    data = bytearray(_read("x86_64/fauxware"))
    elf, secs = _open(bytes(data))
    index = [s.name for s in secs].index(".symtab")
    off = _section_header_offset(data, index)
    struct.pack_into("<Q", data, off + 0x20, 0)  # sh_size = 0
    elf, _ = _open(bytes(data))
    symtab = elf.get_section_by_name(".symtab")
    assert symtab.num_symbols() == 0
    assert elfmod._bulk_parse_symbol_table(symtab) == []


def test_bulk_symbol_table_falls_back_on_non_standard_entsize():
    data = _read("x86_64/fauxware")
    elf, secs = _open(data)
    index = [s.name for s in secs].index(".dynsym")
    elf, _ = _open(_set_sh_entsize(data, index, 8))
    symtab = elf.get_section_by_name(".dynsym")
    assert symtab["sh_entsize"] == 8
    assert elfmod._bulk_parse_symbol_table(symtab) is None
    assert symtab.num_symbols() > 0


def test_bulk_symbol_table_falls_back_on_short_symbol_table_read():
    data = _read("x86_64/fauxware")
    elf, _ = _open(data)
    symtab = elf.get_section_by_name(".dynsym")
    symtab.stream = _LimitedStream(data, symtab["sh_offset"] + symtab["sh_size"] - 8)
    assert elfmod._bulk_parse_symbol_table(symtab) is None
    with pytest.raises(Exception):
        list(symtab.iter_symbols())


def test_bulk_symbol_table_falls_back_on_short_string_table_read():
    data = _read("x86_64/fauxware")
    elf, _ = _open(data)
    symtab = elf.get_section_by_name(".dynsym")
    strtab = symtab.stringtable
    strtab.stream = _LimitedStream(data, strtab["sh_offset"] + strtab["sh_size"] - 1)
    assert elfmod._bulk_parse_symbol_table(symtab) is None


def test_bulk_symbol_table_falls_back_when_name_runs_past_string_table():
    # pyelftools keeps reading past the end of the string table section until it finds a NUL byte,
    # so names that are not terminated inside the section must be left to pyelftools.
    data = bytearray(_read("x86_64/fauxware"))
    elf, _ = _open(bytes(data))
    dynstr = elf.get_section_by_name(".dynstr")
    start = dynstr["sh_offset"]
    data[start : start + dynstr["sh_size"]] = b"a" * dynstr["sh_size"]
    elf, _ = _open(bytes(data))
    assert elfmod._bulk_parse_symbol_table(elf.get_section_by_name(".dynsym")) is None

    # st_name pointing exactly at the end of the string table is also read past the section.
    data = bytearray(_read("x86_64/fauxware"))
    elf, _ = _open(bytes(data))
    dynsym = elf.get_section_by_name(".dynsym")
    dynstr = elf.get_section_by_name(".dynstr")
    struct.pack_into("<I", data, dynsym["sh_offset"] + 24, dynstr["sh_size"])
    elf, _ = _open(bytes(data))
    assert elfmod._bulk_parse_symbol_table(elf.get_section_by_name(".dynsym")) is None


def test_bulk_symbol_table_falls_back_on_custom_section_classes():
    class CustomSymbolTable(sections.SymbolTableSection):
        pass

    class CustomStringTable(sections.StringTableSection):
        pass

    data = _read("x86_64/fauxware")
    elf, _ = _open(data)
    symtab = elf.get_section_by_name(".dynsym")
    custom = CustomSymbolTable(symtab.header, symtab.name, elf, symtab.stringtable)
    assert elfmod._bulk_parse_symbol_table(custom) is None

    elf, _ = _open(data)
    symtab = elf.get_section_by_name(".dynsym")
    strtab = symtab.stringtable
    symtab.stringtable = CustomStringTable(strtab.header, strtab.name, elf)
    assert elfmod._bulk_parse_symbol_table(symtab) is None


def test_bulk_symbol_table_falls_back_for_dynamic_string_table():
    # Binaries without section headers get a _DynamicStringTable, which decodes names differently.
    data = _read("x86_64/fauxware")
    elf, _ = _open(data)
    symtab = elf.get_section_by_name(".dynsym")
    symtab.stringtable = dynamic._DynamicStringTable(io.BytesIO(data), symtab.stringtable["sh_offset"])
    symtab.elffile = None
    assert elfmod._bulk_parse_symbol_table(symtab) is None


def _strip_section_headers(data):
    data = bytearray(data)
    struct.pack_into("<Q", data, 0x28, 0)  # e_shoff
    struct.pack_into("<HHH", data, 0x3A, 0, 0, 0)  # e_shentsize, e_shnum, e_shstrndx
    return bytes(data)


def _loader_signature(loader):
    result = []
    for obj in loader.all_objects:
        syms = sorted(
            (s.name or "", s.relative_addr, s.size, str(s.type), bool(s.is_import), bool(s.is_export))
            for s in obj.symbols
        )
        relocs = [
            (type(r).__name__, r.relative_addr, r.symbol.name if r.symbol is not None else None) for r in obj.relocs
        ]
        result.append((str(obj.binary), syms, relocs))
    return result


def test_section_header_less_binary_loads_with_symbols_and_relocations():
    data = _strip_section_headers(_read("x86_64/fauxware"))
    loader = cle.Loader(io.BytesIO(data), auto_load_libs=False)
    obj = loader.main_object
    assert obj.hashtable is not None
    assert type(obj.hashtable.symtab.stringtable) is dynamic._DynamicStringTable
    assert len(obj.symbols) > 0
    assert len(obj.relocs) > 0
    signature = _loader_signature(loader)
    assert _loader_signature(pickle.loads(pickle.dumps(loader))) == signature
    assert _loader_signature(copy.deepcopy(loader)) == signature


def test_loaded_elf_pickle_and_deepcopy_round_trip():
    loader = cle.Loader(_path("x86_64/fauxware"), auto_load_libs=True)
    signature = _loader_signature(loader)
    assert _loader_signature(pickle.loads(pickle.dumps(loader))) == signature
    assert _loader_signature(copy.deepcopy(loader)) == signature


#
# Relocations
#


@pytest.mark.parametrize(("rel", "sh_type"), RELOCATION_BINARIES)
def test_bulk_relocations_match_pyelftools(rel, sh_type):
    elf, secs = _open(_read(rel))
    reloc_secs = [s for s in _relocation_sections(secs) if s["sh_type"] == sh_type]
    assert reloc_secs
    for section in reloc_secs:
        expected = list(section.iter_relocations())
        actual = elfmod._bulk_parse_relocations(section)
        assert actual is not None, section.name
        assert len(actual) == len(expected) == section.num_relocations()
        for got, ref in zip(actual, expected):
            assert _relocation_signature(got) == _relocation_signature(ref)


@pytest.mark.parametrize("little_endian", [True, False])
def test_bulk_relocations_64bit_rel(little_endian):
    elf, _ = _open(_make_elf64_rel(little_endian))
    assert elf.elfclass == 64
    assert elf.little_endian == little_endian
    section = elf.get_section_by_name(".rel.test")
    assert section["sh_type"] == "SHT_REL"
    expected = list(section.iter_relocations())
    actual = elfmod._bulk_parse_relocations(section)
    assert actual is not None
    assert len(actual) == len(expected) == 2
    assert [_relocation_signature(r) for r in actual] == [_relocation_signature(r) for r in expected]
    assert actual[1]["r_info_type"] == 0xFFFFFFFF


def test_bulk_relocations_negative_addend():
    data = bytearray(_read("x86_64/fauxware"))
    elf, _ = _open(bytes(data))
    rela = elf.get_section_by_name(".rela.plt")
    struct.pack_into("<q", data, rela["sh_offset"] + 16, -4)
    elf, _ = _open(bytes(data))
    section = elf.get_section_by_name(".rela.plt")
    expected = list(section.iter_relocations())
    actual = elfmod._bulk_parse_relocations(section)
    assert actual is not None
    assert expected[0]["r_addend"] == -4
    assert [_relocation_signature(r) for r in actual] == [_relocation_signature(r) for r in expected]


def test_bulk_relocations_with_redirected_stream_and_no_elffile():
    # Dynamic relocation tables built by cle read from the object's memory and have elffile set to None.
    data = _read("x86_64/fauxware")
    elf, _ = _open(data)
    section = elf.get_section_by_name(".rela.dyn")
    expected = [_container_signature(r.entry) for r in section.iter_relocations()]
    section.stream = io.BytesIO(data)
    section._stream = io.BytesIO(data)
    section.elffile = None
    actual = elfmod._bulk_parse_relocations(section)
    assert actual is not None
    assert all(r.elffile is None for r in actual)
    assert [_container_signature(r.entry) for r in actual] == expected


def test_bulk_relocations_fall_back_on_short_read():
    data = _read("x86_64/fauxware")
    elf, _ = _open(data)
    section = elf.get_section_by_name(".rela.plt")
    section._stream = _LimitedStream(data, section["sh_offset"] + section["sh_size"] - 8)
    assert elfmod._bulk_parse_relocations(section) is None


def test_bulk_relocations_fall_back_on_custom_subclass():
    class CustomRelocationSection(RelocationSection):
        pass

    data = _read("x86_64/fauxware")
    elf, _ = _open(data)
    section = elf.get_section_by_name(".rela.dyn")
    custom = CustomRelocationSection(section.header, section.name, elf)
    assert elfmod._bulk_parse_relocations(custom) is None


def test_bulk_relocations_fall_back_on_mips64():
    elf, secs = _open(_read("mips64/ld.so.1"))
    reloc_secs = _relocation_sections(secs)
    assert reloc_secs
    for section in reloc_secs:
        assert elfmod._bulk_parse_relocations(section) is None
        assert len(list(section.iter_relocations())) == section.num_relocations()


def test_mips64_symbols_still_use_bulk_parsing():
    elf, secs = _open(_read("mips64/ld.so.1"))
    for symtab in _symbol_tables(secs):
        actual = elfmod._bulk_parse_symbol_table(symtab)
        assert actual is not None
        assert [_symbol_signature(s) for s in actual] == [_symbol_signature(s) for s in symtab.iter_symbols()]


#
# GNU versym
#


def test_versym_index_matches_pyelftools():
    loader = cle.Loader("/bin/bash", auto_load_libs=False)
    vertable = loader.main_object._vertable
    if vertable is None:
        pytest.skip("binary has no versym table")
    count = vertable["sh_size"] // vertable["sh_entsize"]
    for i in range(count):
        expected = vertable.get_symbol(i).entry.ndx
        if isinstance(expected, str):
            expected = enums.ENUM_VERSYM[expected]
        assert loader.main_object._symbol_version_index(i) == expected
