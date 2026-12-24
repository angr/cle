"""
A cache of the symbols of PDB files.

PE stores the name, the relative address and the type of each symbol of a PDB file in a cache file next to the PDB file.
A cache file is a JSON file that is compressed with zstd.
A cache file is only used for a PDB file with the size and the modification time that the cache file records.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
from typing import NamedTuple

try:
    if sys.version_info >= (3, 14):
        from compression import zstd
    else:
        from backports import zstd
except ImportError:
    zstd = None

from cle.backends.symbol import SymbolType

log = logging.getLogger(name=__name__)

# The version of the format of cache files.
# Remember to update this number if you change the format of cache files, or how `PE._parse_pdb_symbols` gets the
# name, the relative address or the type of a symbol from a PDB file.
PDB_SYMBOL_CACHE_VERSION = 1
PDB_SYMBOL_CACHE_SUFFIX = ".cle-symbols.json.zst"
# The minimum size in bytes of a PDB file with a cache file
PDB_SYMBOL_CACHE_MIN_PDB_SIZE = 16 * 1024 * 1024

_SYMBOL_TYPE_VALUES = frozenset(symbol_type.value for symbol_type in SymbolType)


class PDBSymbols(NamedTuple):
    """
    The symbols of a PDB file.

    :ivar names:            The name of each symbol.
    :ivar relative_addrs:   The relative virtual address of each symbol.
    :ivar types:            The type of each symbol.
    """

    names: list[str]
    relative_addrs: list[int]
    types: list[SymbolType]


class PDBSymbolCacheKey(NamedTuple):
    """
    The path of the cache file, the size and the modification time of a PDB file.

    :ivar cache_path:   The path of the cache file.
    :ivar pdb_size:     The size of the PDB file in bytes.
    :ivar pdb_mtime_ns: The modification time of the PDB file in nanoseconds.
    """

    cache_path: str
    pdb_size: int
    pdb_mtime_ns: int


def pdb_symbol_cache_key(pdb_path: str | os.PathLike[str]) -> PDBSymbolCacheKey | None:
    """
    Get the cache key of a PDB file.

    :return: The cache key. None if the PDB file is missing or too small, or if zstd is not available.
    """
    if zstd is None:
        return None
    try:
        pdb_stat = os.stat(pdb_path)
    except OSError:
        return None
    if pdb_stat.st_size < PDB_SYMBOL_CACHE_MIN_PDB_SIZE:
        return None
    return PDBSymbolCacheKey(os.fspath(pdb_path) + PDB_SYMBOL_CACHE_SUFFIX, pdb_stat.st_size, pdb_stat.st_mtime_ns)


def _is_valid(names: object, relative_addrs: object, type_values: object) -> bool:
    if not isinstance(names, list) or not isinstance(relative_addrs, list) or not isinstance(type_values, list):
        return False
    if len(names) != len(relative_addrs) or len(names) != len(type_values):
        return False
    # We compare the types because bool is a subclass of int
    return (
        all(type(name) is str for name in names)  # pylint:disable=unidiomatic-typecheck
        and all(type(addr) is int for addr in relative_addrs)  # pylint:disable=unidiomatic-typecheck
        and all(
            type(value) is int and value in _SYMBOL_TYPE_VALUES  # pylint:disable=unidiomatic-typecheck
            for value in type_values
        )
    )


def load_pdb_symbol_cache(key: PDBSymbolCacheKey) -> PDBSymbols | None:
    """
    Load the symbols of a PDB file from its cache file.

    :return: The symbols. None if the cache file does not exist, is not valid for the PDB file, or is corrupted.
    """
    try:
        with open(key.cache_path, "rb") as f:
            doc = json.loads(zstd.decompress(f.read()))
    except (OSError, zstd.ZstdError, ValueError, RecursionError):
        return None
    if (
        not isinstance(doc, dict)
        or doc.get("version") != PDB_SYMBOL_CACHE_VERSION
        or doc.get("pdb_size") != key.pdb_size
        or doc.get("pdb_mtime_ns") != key.pdb_mtime_ns
    ):
        return None
    names = doc.get("names")
    relative_addrs = doc.get("relative_addrs")
    type_values = doc.get("types")
    if not _is_valid(names, relative_addrs, type_values):
        return None
    assert isinstance(names, list) and isinstance(relative_addrs, list) and isinstance(type_values, list)
    symbol_types = {value: SymbolType(value) for value in _SYMBOL_TYPE_VALUES}
    return PDBSymbols(names, relative_addrs, [symbol_types[value] for value in type_values])


def store_pdb_symbol_cache(key: PDBSymbolCacheKey, symbols: PDBSymbols) -> bool:
    """
    Store the symbols of a PDB file in its cache file.

    :return: True if the cache file was written. False otherwise.
    """
    type_values = [symbol_type.value for symbol_type in symbols.types]
    if not _is_valid(symbols.names, symbols.relative_addrs, type_values):
        return False
    doc = {
        "version": PDB_SYMBOL_CACHE_VERSION,
        "pdb_size": key.pdb_size,
        "pdb_mtime_ns": key.pdb_mtime_ns,
        "names": symbols.names,
        "relative_addrs": symbols.relative_addrs,
        "types": type_values,
    }
    cache_dir, cache_name = os.path.split(key.cache_path)
    tmp_path = None
    try:
        # We write a temporary file and rename it, so that another process never reads a partial cache file
        fd, tmp_path = tempfile.mkstemp(dir=cache_dir or ".", prefix=cache_name + ".", suffix=".tmp")
        with os.fdopen(fd, "wb") as f:
            f.write(zstd.compress(json.dumps(doc, separators=(",", ":")).encode("ascii"), level=9))
        os.replace(tmp_path, key.cache_path)
    except OSError:
        log.debug("Cannot write the PDB symbol cache file %s", key.cache_path, exc_info=True)
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False
    return True
