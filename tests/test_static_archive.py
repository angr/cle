from __future__ import annotations

from pathlib import Path

import cle
from cle.backends.static_archive import _ARArchive

GNU_ARCHIVE = (
    Path(__file__).resolve().parents[2]
    / "binaries"
    / "tests_src"
    / "i2c_master_read-nucleol152re"
    / "mbed"
    / "TARGET_NUCLEO_L152RE"
    / "TOOLCHAIN_GCC_ARM"
    / "libmbed.a"
)
SYM64_ARCHIVE = Path(__file__).resolve().parents[2] / "binaries" / "tests" / "mips64" / "sym64_archive.a"


def test_gnu_long_name_table():
    archive = cle.Loader(GNU_ARCHIVE, auto_load_libs=False, rebase_granularity=0x1000).main_object

    assert isinstance(archive, cle.StaticArchive)
    assert archive.arch.name == "ARMCortexM"
    children = [child.binary_basename for child in archive.child_objects]
    assert children[:3] == ["AnalogIn.o", "BusIn.o", "BusOut.o"]
    assert "mbed_wait_api_no_rtos.o" in children


def test_sym64_symbol_table():
    archive = cle.Loader(SYM64_ARCHIVE, auto_load_libs=False).main_object

    assert isinstance(archive, cle.StaticArchive)
    assert archive.arch.name == "MIPS64"
    assert archive.arch.memory_endness == "Iend_BE"
    assert [child.binary_basename for child in archive.child_objects] == ["x11_xcb.o"]
    assert "XGetXCBConnection" in {symbol.name for symbol in archive.child_objects[0].symbols}


def test_sym64_symbol_table_public_arpy_io():
    with SYM64_ARCHIVE.open("rb") as stream:
        archive = _ARArchive(fileobj=stream)
        private_read = archive._read
        private_seek = archive._seek
        setattr(archive, "_read", None)
        setattr(archive, "_seek", None)
        setattr(archive, "read", private_read)
        setattr(archive, "seek", private_seek)

        archive._skip_sym64_symbol_table()

    assert archive.next_header_offset == 180
