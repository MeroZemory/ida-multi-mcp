"""classify_functions/func_profile must only scan the page they return."""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


IDA_MCP_ROOT = Path(__file__).resolve().parents[1] / "src" / "ida_multi_mcp" / "ida_mcp"
SIZES = {0x1000 * i: size for i, size in enumerate([30, 10, 50, 20, 40], start=1)}


@pytest.fixture
def ida(monkeypatch):
    """Load api_analysis/api_composite against stubbed IDA modules."""
    import ida_multi_mcp

    for name in list(sys.modules):
        if name.startswith("ida_multi_mcp.ida_mcp"):
            monkeypatch.delitem(sys.modules, name)
    pkg = types.ModuleType("ida_multi_mcp.ida_mcp")
    pkg.__path__ = [str(IDA_MCP_ROOT)]
    monkeypatch.setitem(sys.modules, "ida_multi_mcp.ida_mcp", pkg)
    monkeypatch.setattr(ida_multi_mcp, "ida_mcp", pkg, raising=False)

    for name in ("ida_hexrays", "ida_lines", "ida_funcs", "idaapi", "idautils", "ida_typeinf",
                 "ida_nalt", "ida_kernwin", "ida_bytes", "ida_ida", "ida_entry", "ida_idaapi",
                 "ida_xref", "ida_ua", "ida_name", "ida_segment", "idc"):
        monkeypatch.setitem(sys.modules, name, MagicMock())
    sys.modules["ida_hexrays"].user_lvar_modifier_t = object

    rpc = types.ModuleType("ida_multi_mcp.ida_mcp.rpc")
    rpc.tool = rpc.unsafe = lambda func: func
    sync = types.ModuleType("ida_multi_mcp.ida_mcp.sync")
    sync.IDAError = type("IDAError", (Exception,), {})
    sync.idasync = lambda func: func
    sync.tool_timeout = lambda _seconds: lambda func: func
    survey = types.ModuleType("ida_multi_mcp.ida_mcp.api_survey")
    survey._classify_func = lambda _func, _callees: "leaf"
    for module in (rpc, sync, survey):
        monkeypatch.setitem(sys.modules, module.__name__, module)

    analysis = importlib.import_module("ida_multi_mcp.ida_mcp.api_analysis")
    analysis.idaapi.FUNC_LIB = 4
    analysis.idaapi.get_func.side_effect = lambda ea: SimpleNamespace(
        start_ea=ea, end_ea=ea + SIZES[ea], flags=0, size=lambda: SIZES[ea]
    ) if ea in SIZES else None
    analysis.idaapi.get_func_name.side_effect = lambda ea: f"sub_{ea:x}"
    analysis.idaapi.FlowChart.return_value = []
    analysis.idautils.Functions.side_effect = lambda: iter(SIZES)
    analysis.idautils.FuncItems.return_value = []
    analysis.idautils.XrefsTo.return_value = []
    composite = importlib.import_module("ida_multi_mcp.ida_mcp.api_composite")
    yield SimpleNamespace(analysis=analysis, composite=composite)

    # Leave no stub-bound modules behind for the next test file.
    for name in list(sys.modules):
        if name.startswith("ida_multi_mcp.ida_mcp"):
            sys.modules.pop(name)


def test_classify_scans_only_the_page(ida):
    page = ida.analysis.classify_functions(offset=1, count=2)

    assert [f["addr"] for f in page["data"]] == ["0x2000", "0x3000"]
    assert page["next_offset"] == 3
    assert page["total_classified"] == 5
    assert ida.analysis.idautils.FuncItems.call_count == 2


def test_classify_skips_non_functions(ida):
    page = ida.analysis.classify_functions(["0x1000", "0x9999", "0x2000"])

    assert [f["addr"] for f in page["data"]] == ["0x1000", "0x2000"]
    assert page["total_classified"] == 2


@pytest.mark.parametrize("sort_by, descending, expected", [
    ("size", True, [50, 40]),
    ("size", False, [10, 20]),
    ("name", False, [30, 10]),
    ("bogus", True, [50, 40]),
])
def test_profile_scans_only_the_page_for_cheap_keys(ida, sort_by, descending, expected):
    page = ida.analysis.func_profile(count=2, sort_by=sort_by, descending=descending)

    assert [f["size"] for f in page["data"]] == expected
    assert page["next_offset"] == 2
    assert page["total_profiled"] == 5
    assert ida.analysis.idaapi.FlowChart.call_count == 2


def test_profile_scans_everything_for_computed_keys(ida):
    page = ida.analysis.func_profile(count=2, sort_by="complexity")

    assert len(page["data"]) == 2
    assert page["total_profiled"] == 5
    assert ida.analysis.idaapi.FlowChart.call_count == 5


def test_filter_constants_keeps_interesting_values(ida):
    raw = [{"addr": "0x1", "value": hex(v), "decimal": v}
           for v in (0, 0x10, 0x1234, 0xEDB88320, 0xFFFFFFFF)]

    assert [c["decimal"] for c in ida.composite._filter_constants(raw)] == [0xEDB88320, 0x1234]
