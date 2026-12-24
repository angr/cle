from __future__ import annotations

import json
import os
import tempfile
import unittest
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest import mock

import archinfo
import sortedcontainers

from cle.backends.pe import pdb_symbol_cache
from cle.backends.pe import pe as pe_module
from cle.backends.pe.pdb_symbol_cache import zstd
from cle.backends.pe.pe import PE
from cle.backends.symbol import SymbolType

_PUBLICS = [
    {"name": "?f@@YAXXZ", "relativeVirtualAddress": 0x2000, "symTag": "PublicSymbol", "is_function": True},
    {"name": "g_data", "relativeVirtualAddress": 0x1000, "symTag": "PublicSymbol", "is_function": False},
    {"name": "no_address", "relativeVirtualAddress": None, "symTag": "PublicSymbol", "is_function": True},
    {"name": "same_address", "relativeVirtualAddress": 0x2000, "symTag": "PublicSymbol"},
]
_GLOBALS = [
    {"name": "typed_data", "relativeVirtualAddress": 0x3000, "symTag": "Data"},
    {"name": "typed_function", "relativeVirtualAddress": 0x2000, "symTag": "Function"},
    {"name": "annotation", "relativeVirtualAddress": 0x10, "symTag": "Annotation"},
]


class _FakePyxdia:
    """
    A fake pyxdia module that counts the loaded PDB files.
    """

    def __init__(self, globals_: list[dict[str, Any]] | None):
        self.loads = 0
        self.globals = globals_

    def PDB(self, pdb_path) -> SimpleNamespace:  # pylint:disable=invalid-name,unused-argument
        self.loads += 1
        return SimpleNamespace(globals=self.globals, publics=_PUBLICS)


def _load(pdb_path: str) -> list[tuple[str, int, SymbolType]]:
    pe: Any = object.__new__(PE)
    pe._arch = archinfo.ArchAMD64()
    pe.symbols = sortedcontainers.SortedKeyList(key=PE._get_symbol_relative_addr)
    pe.load_symbols_from_pdb(pdb_path)
    return [(sym.name, sym.relative_addr, sym.type) for sym in pe.symbols]


def _edited(edit: Callable[[dict[str, Any]], Any]) -> Callable[[bytes], bytes]:
    def corrupt(data: bytes) -> bytes:
        doc = json.loads(zstd.decompress(data))
        edit(doc)
        return zstd.compress(json.dumps(doc).encode("ascii"))

    return corrupt


@unittest.skipIf(zstd is None, "zstd is unavailable")
class TestPDBSymbolCache(unittest.TestCase):
    """
    Test the cache files of the symbols of PDB files.
    """

    def setUp(self):
        tmp_dir = tempfile.TemporaryDirectory()  # pylint:disable=consider-using-with
        self.addCleanup(tmp_dir.cleanup)
        self.pdb_dir = tmp_dir.name
        self.pdb_path = os.path.join(self.pdb_dir, "test.pdb")
        self.cache_path = self.pdb_path + pdb_symbol_cache.PDB_SYMBOL_CACHE_SUFFIX
        with open(self.pdb_path, "wb") as f:
            f.write(b"not a real PDB file")

        self.pyxdia = _FakePyxdia(_GLOBALS)
        for patch in (
            mock.patch.object(pe_module, "pyxdia", self.pyxdia),
            mock.patch.object(pdb_symbol_cache, "PDB_SYMBOL_CACHE_MIN_PDB_SIZE", 0),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def _assert_never_cached(self):
        assert _load(self.pdb_path) == _load(self.pdb_path)
        assert self.pyxdia.loads == 2
        assert os.listdir(self.pdb_dir) == ["test.pdb"]

    def test_symbols_from_the_cache_equal_parsed_symbols(self):
        parsed = _load(self.pdb_path)
        assert self.pyxdia.loads == 1
        assert parsed == [
            ("annotation", 0x10, SymbolType.TYPE_OTHER),
            ("g_data", 0x1000, SymbolType.TYPE_OBJECT),
            ("typed_function", 0x2000, SymbolType.TYPE_FUNCTION),
            ("?f@@YAXXZ", 0x2000, SymbolType.TYPE_FUNCTION),
            ("same_address", 0x2000, SymbolType.TYPE_OBJECT),
            ("typed_data", 0x3000, SymbolType.TYPE_OBJECT),
        ]
        assert os.path.exists(self.cache_path)

        assert _load(self.pdb_path) == parsed
        assert self.pyxdia.loads == 1

    def test_pdb_without_globals(self):
        self.pyxdia.globals = None
        parsed = _load(self.pdb_path)
        assert [name for name, _, _ in parsed] == ["g_data", "?f@@YAXXZ", "same_address"]
        assert _load(self.pdb_path) == parsed
        assert self.pyxdia.loads == 1

    def test_a_changed_pdb_is_parsed_again(self):
        parsed = _load(self.pdb_path)

        # The size is the same and the modification time is different
        pdb_stat = os.stat(self.pdb_path)
        os.utime(self.pdb_path, ns=(pdb_stat.st_atime_ns, pdb_stat.st_mtime_ns + 1_000_000_000))
        assert _load(self.pdb_path) == parsed
        assert self.pyxdia.loads == 2
        assert _load(self.pdb_path) == parsed
        assert self.pyxdia.loads == 2

        # The size is different and the modification time is the same
        pdb_stat = os.stat(self.pdb_path)
        with open(self.pdb_path, "ab") as f:
            f.write(b"more")
        os.utime(self.pdb_path, ns=(pdb_stat.st_atime_ns, pdb_stat.st_mtime_ns))
        assert _load(self.pdb_path) == parsed
        assert self.pyxdia.loads == 3
        assert _load(self.pdb_path) == parsed
        assert self.pyxdia.loads == 3

    def test_a_corrupted_cache_is_written_again(self):
        parsed = _load(self.pdb_path)
        with open(self.cache_path, "rb") as f:
            data = f.read()

        cases: dict[str, Callable[[bytes], bytes]] = {
            "empty": lambda data: b"",
            "truncated": lambda data: data[: len(data) // 2],
            "bad magic": lambda data: b"\xff" + data[1:],
            "not compressed": zstd.decompress,
            "not JSON": lambda data: zstd.compress(b"\xff\x00[[[["),
            "truncated JSON": lambda data: zstd.compress(zstd.decompress(data)[:-20]),
            "missing name": _edited(lambda doc: doc["names"].pop()),
            "name of a wrong type": _edited(lambda doc: doc["names"].__setitem__(0, 5)),
            "string address": _edited(lambda doc: doc["relative_addrs"].__setitem__(0, "0x10")),
            "bool address": _edited(lambda doc: doc["relative_addrs"].__setitem__(0, True)),
            "unknown symbol type": _edited(lambda doc: doc["types"].__setitem__(0, 100)),
            "other version": _edited(
                lambda doc: doc.__setitem__("version", pdb_symbol_cache.PDB_SYMBOL_CACHE_VERSION + 1)
            ),
            "missing types": _edited(lambda doc: doc.pop("types")),
        }
        for name, corrupt in cases.items():
            with self.subTest(name):
                with open(self.cache_path, "wb") as f:
                    f.write(corrupt(data))
                self.pyxdia.loads = 0
                assert _load(self.pdb_path) == parsed
                assert self.pyxdia.loads == 1
                assert _load(self.pdb_path) == parsed
                assert self.pyxdia.loads == 1

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "needs a directory that is not writable")
    def test_a_directory_that_is_not_writable_gets_no_cache(self):
        os.chmod(self.pdb_dir, 0o500)
        try:
            self._assert_never_cached()
        finally:
            os.chmod(self.pdb_dir, 0o700)

    def test_a_small_pdb_gets_no_cache(self):
        with mock.patch.object(pdb_symbol_cache, "PDB_SYMBOL_CACHE_MIN_PDB_SIZE", 1024):
            self._assert_never_cached()

    def test_no_cache_without_zstd(self):
        with mock.patch.object(pdb_symbol_cache, "zstd", None):
            self._assert_never_cached()


if __name__ == "__main__":
    unittest.main()
