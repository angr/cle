from __future__ import annotations

import pickle
from typing import Any

import sortedcontainers

from cle.backends.backend import Backend
from cle.backends.symbol import Symbol, SymbolType


def _make_backend() -> Any:
    backend: Any = object.__new__(Backend)
    backend.symbols = sortedcontainers.SortedKeyList(key=Backend._get_symbol_relative_addr)
    backend._symbol_cache = {}
    return backend


def _add(backend: Backend, name: str, relative_addr: int) -> Symbol:
    symbol = Symbol(backend, name, relative_addr, 1, SymbolType.TYPE_FUNCTION)
    backend.symbols.add(symbol)
    return symbol


def test_get_symbol_returns_the_first_symbol_with_a_name():
    backend = _make_backend()
    _add(backend, "other", 0x10)
    high = _add(backend, "dup", 0x30)
    first = _add(backend, "dup", 0x20)
    second = _add(backend, "dup", 0x20)
    assert [sym for sym in backend.symbols if sym.name == "dup"] == [first, second, high]
    assert backend.get_symbol("dup") is first
    assert backend.get_symbol("missing") is None


def test_get_symbol_sees_symbols_that_are_added_after_a_lookup():
    backend = _make_backend()
    _add(backend, "a", 0x10)
    assert backend.get_symbol("b") is None
    assert backend.get_symbol("c") is None

    high = _add(backend, "b", 0x30)
    low = _add(backend, "c", 0x20)
    assert backend.get_symbol("c") is low
    lowest = _add(backend, "b", 0x8)
    assert backend.get_symbol("b") is lowest
    # get_symbol keeps returning the symbol that it found first
    _add(backend, "c", 0x4)
    assert backend.get_symbol("c") is low
    assert backend.get_symbol("b") is lowest
    assert high in backend.symbols


def test_get_symbol_after_pickling():
    backend = _make_backend()
    _add(backend, "a", 0x10)
    assert backend.get_symbol("missing") is None
    assert "_symbol_name_index" not in backend.__getstate__()

    loaded = pickle.loads(pickle.dumps(backend))
    assert loaded.get_symbol("missing") is None
    symbol = loaded.get_symbol("a")
    assert symbol is not None and symbol.relative_addr == 0x10 and symbol.owner is loaded
    _add(loaded, "missing", 0x20)
    assert loaded.get_symbol("missing") is not None
