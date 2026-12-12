"""Guard for the read/write split in the IDA tools.

@idaread tools are dispatched with MFF_READ, which IDA runs even while the user
has a modal dialog open. That is only safe for code that does not modify the
database, so a write API showing up inside an @idaread function is a bug: it
would mutate the IDB underneath the user's open dialog. Static AST check, no IDA
needed.
"""

import ast
import pathlib

import pytest

_API_DIR = pathlib.Path(__file__).resolve().parents[1] / "src" / "ida_multi_mcp" / "ida_mcp"

# IDA SDK calls that change the database. Not exhaustive; it catches the usual
# suspects an edit could pull into a read tool.
_WRITE_CALLS = {
    "set_name", "set_cmt", "set_func_cmt", "set_extra_cmt", "patch_bytes", "patch_byte",
    "patch_word", "patch_dword", "patch_qword", "put_bytes", "apply_tinfo", "apply_cdecl",
    "set_tinfo", "del_items", "create_insn", "create_data", "add_func", "del_func",
    "set_func_end", "define_stkvar", "save_database", "set_type", "SetType",
    "rename_lvar", "modify_user_lvars", "save_user_cmts", "set_named_type", "del_named_type",
    "add_udm", "del_udm", "rename_udm", "set_udm_type", "add_enum_member",
    "auto_make_step", "plan_and_wait", "assemble", "set_op_type", "op_offset",
}

_KNOWN_WRITES = {
    "rename", "set_comments", "append_comments", "patch", "put_int", "patch_asm",
    "define_func", "define_code", "undefine", "set_type", "declare_type", "enum_upsert",
    "declare_stack", "delete_stack", "idb_save", "py_eval",
    "diff_before_after", "analysis_step", "server_warmup",
}


def _decorated():
    for f in sorted(_API_DIR.glob("api_*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                names = {d.id for d in node.decorator_list if isinstance(d, ast.Name)}
                if names & {"idaread", "idasync", "idawrite"}:
                    yield f.name, node, "idaread" in names


def _read_functions():
    return [(f, n) for f, n, ro in _decorated() if ro]


def test_some_tools_are_read_only():
    assert len(_read_functions()) > 40


@pytest.mark.parametrize("module, node", _read_functions(), ids=lambda v: getattr(v, "name", v))
def test_read_tools_call_no_write_api(module, node):
    called = {
        c.func.attr if isinstance(c.func, ast.Attribute) else getattr(c.func, "id", "")
        for c in ast.walk(node) if isinstance(c, ast.Call)
    }
    bad = sorted(called & _WRITE_CALLS)
    assert not bad, f"{module}:{node.name} is @idaread but calls {bad}; use @idasync"


def test_known_write_tools_stay_on_mff_write():
    read_names = {n.name for _, n in _read_functions()}
    assert not (read_names & _KNOWN_WRITES), sorted(read_names & _KNOWN_WRITES)
    all_names = {n.name for _, n, _ in _decorated()}
    assert not (_KNOWN_WRITES - all_names), sorted(_KNOWN_WRITES - all_names)
