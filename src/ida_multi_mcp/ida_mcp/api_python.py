from collections.abc import Iterable, Iterator
from typing import IO, Annotated, Any
import ast
import contextlib
import io
import sys
import threading
import idaapi
import idc
import ida_bytes
import ida_dbg
import ida_entry
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_kernwin
import ida_lines
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf
import ida_xref

from .rpc import tool, unsafe
from .sync import idasync
from .utils import parse_address, get_function

# ============================================================================
# Python Evaluation
# ============================================================================


_OPTIONAL_IDA_MODULE_CACHE: dict[str, object | None] = {}


def _lazy_ida_import(module_name, globals=None, locals=None, fromlist=(), level=0):
    # Security: only allow IDA-related module imports.
    allowed_prefixes = ("ida_", "idaapi", "idautils", "idc")
    if level != 0 or not any(module_name.startswith(p) for p in allowed_prefixes):
        raise ImportError(
            f"Module '{module_name}' is not allowed in py_eval. "
            "Only IDA modules (ida_*, idaapi, idautils, idc) are permitted."
        )
    try:
        return __import__(module_name, globals, locals, fromlist, level)
    except ImportError:
        # Module not available in this IDA build — bind None so user code can
        # guard with `if mod is not None`. This is expected for optional
        # modules. Expected misses remain bindable as None, while explicit
        # imports are retried on each call in case the module becomes available.
        return None


def _optional_ida_import(module_name):
    """Load an optional prebound IDA module once across py_eval calls."""
    if module_name not in _OPTIONAL_IDA_MODULE_CACHE:
        _OPTIONAL_IDA_MODULE_CACHE[module_name] = _lazy_ida_import(module_name)
    return _OPTIONAL_IDA_MODULE_CACHE[module_name]


def _execute_py_eval_code(code: str, exec_globals: dict[str, Any]) -> str | None:  # pyright: ignore[reportExplicitAny]
    tree = ast.parse(code, mode="exec")

    def _eval_expr(expr_node: ast.expr) -> str | None:
        expr = ast.Expression(expr_node)
        ast.fix_missing_locations(expr)
        value = eval(compile(expr, "<py_eval>", "eval"), exec_globals)
        # Return None (not "None") so py_eval's `result_value or ""` renders
        # a None result as "" — preserving the original output contract where
        # a statement that produces no value yields an empty result string.
        return None if value is None else str(value)

    if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
        return _eval_expr(tree.body[0].value)

    before_keys = set(exec_globals.keys())
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        prefix = ast.Module(body=tree.body[:-1], type_ignores=tree.type_ignores)
        ast.fix_missing_locations(prefix)
        if prefix.body:
            exec(compile(prefix, "<py_eval>", "exec"), exec_globals)
        return _eval_expr(tree.body[-1].value)

    exec(compile(tree, "<py_eval>", "exec"), exec_globals)
    if "result" in exec_globals:
        return str(exec_globals["result"])

    new_keys = [
        key
        for key in exec_globals.keys()
        if key not in before_keys and not key.startswith("__")
    ]
    if new_keys:
        return str(exec_globals[new_keys[-1]])
    return None


# ============================================================================
# Per-thread output capture
# ============================================================================
#
# py_eval used to swap the process-wide sys.stdout/sys.stderr. While it ran,
# every other thread's print() landed in the tool result instead of IDA's Output
# window - most visibly the MCP HTTP thread's "[MCP] >> ..." request log. The
# router below is installed in their place: writes from a thread that is
# capturing go to its buffer, everything else goes to the stream that was there
# before.


class _ThreadRoutedStream:
    """sys.stdout/sys.stderr stand-in that routes writes by calling thread."""

    def __init__(self, fallback: IO[str] | None) -> None:
        self.fallback: IO[str] | None = fallback
        self.users: int = 0
        self._local: threading.local = threading.local()

    def buffers(self) -> list[io.StringIO]:
        """This thread's capture stack (innermost last)."""
        stack: list[io.StringIO] | None = getattr(self._local, "stack", None)
        if stack is None:
            stack = []
            self._local.stack = stack
        return stack

    def _target(self) -> IO[str] | None:
        stack = self.buffers()
        return stack[-1] if stack else self.fallback

    def write(self, text: str) -> int:
        target = self._target()
        if target is None:  # no console (pythonw); drop like print() would
            return len(text)
        return target.write(text)

    def writelines(self, lines: Iterable[str]) -> None:
        for line in lines:
            _ = self.write(line)

    def flush(self) -> None:
        target = self._target()
        if target is not None:
            target.flush()

    def __getattr__(self, name: str) -> Any:  # pyright: ignore[reportAny]
        # encoding, isatty, fileno, ... of whichever stream this thread sees.
        return getattr(self._target(), name)  # pyright: ignore[reportAny]


_ROUTE_LOCK = threading.Lock()


@contextlib.contextmanager
def _capture_thread_output() -> Iterator[tuple[io.StringIO, io.StringIO]]:
    """Capture stdout/stderr written by the current thread only."""
    buffers = {"stdout": io.StringIO(), "stderr": io.StringIO()}
    routes: dict[str, _ThreadRoutedStream] = {}
    with _ROUTE_LOCK:
        for name in buffers:
            current: object = getattr(sys, name)
            if isinstance(current, _ThreadRoutedStream):
                route = current
            else:
                route = _ThreadRoutedStream(current)  # pyright: ignore[reportArgumentType]
                setattr(sys, name, route)
            route.users += 1
            routes[name] = route
    for name, route in routes.items():
        route.buffers().append(buffers[name])
    try:
        yield buffers["stdout"], buffers["stderr"]
    finally:
        for name, route in routes.items():
            stack = route.buffers()
            if stack and stack[-1] is buffers[name]:
                _ = stack.pop()
        with _ROUTE_LOCK:
            for name, route in routes.items():
                route.users -= 1
                # Leave sys.<name> alone if something replaced the router meanwhile.
                if route.users == 0 and getattr(sys, name) is route:
                    setattr(sys, name, route.fallback)


@tool
@idasync
@unsafe
def py_eval(
    code: Annotated[str, "Python code"],
) -> dict[str, str]:
    """Execute Python code in IDA context.
    Returns dict with result/stdout/stderr.
    Has access to all IDA API modules.
    Supports Jupyter-style evaluation."""
    with _capture_thread_output() as (stdout_capture, stderr_capture):
        return _py_eval_captured(code, stdout_capture, stderr_capture)


def _py_eval_captured(code: str, stdout_capture: io.StringIO, stderr_capture: io.StringIO) -> dict[str, str]:
    try:
        # Security: restricted builtins - remove dangerous functions that enable
        # arbitrary file/network/process access outside IDA's analysis context.

        # Wrap getattr/setattr to block dunder attribute access (sandbox escape prevention)
        def _safe_getattr(obj, name, *default):
            if isinstance(name, str) and name.startswith("__") and name.endswith("__"):
                raise AttributeError(f"Access to dunder attribute '{name}' is blocked in py_eval")
            return getattr(obj, name, *default)

        def _safe_setattr(obj, name, value):
            if isinstance(name, str) and name.startswith("__") and name.endswith("__"):
                raise AttributeError(f"Setting dunder attribute '{name}' is blocked in py_eval")
            return setattr(obj, name, value)

        _safe_builtins = {
            # Core types and conversions
            "True": True, "False": False, "None": None,
            "int": int, "float": float, "str": str, "bool": bool,
            "bytes": bytes, "bytearray": bytearray, "complex": complex,
            "list": list, "tuple": tuple, "dict": dict, "set": set, "frozenset": frozenset,
            # Utility functions
            "abs": abs, "all": all, "any": any, "bin": bin, "chr": chr, "ord": ord,
            "divmod": divmod, "enumerate": enumerate, "filter": filter,
            "format": format, "getattr": _safe_getattr, "hasattr": hasattr,
            "hash": hash, "hex": hex, "id": id, "isinstance": isinstance,
            "issubclass": issubclass, "iter": iter, "len": len, "map": map,
            "max": max, "min": min, "next": next, "oct": oct, "pow": pow,
            "print": print, "range": range, "repr": repr, "reversed": reversed,
            "round": round, "setattr": _safe_setattr, "slice": slice, "sorted": sorted,
            "sum": sum, "zip": zip,
            "callable": callable, "property": property,
            "staticmethod": staticmethod, "classmethod": classmethod,
            # Exceptions (needed for try/except)
            "Exception": Exception, "ValueError": ValueError, "TypeError": TypeError,
            "KeyError": KeyError, "IndexError": IndexError, "AttributeError": AttributeError,
            "RuntimeError": RuntimeError, "StopIteration": StopIteration,
            "NotImplementedError": NotImplementedError, "ZeroDivisionError": ZeroDivisionError,
            # Restricted import - only IDA modules allowed
            "__import__": _lazy_ida_import,
        }

        exec_globals = {
            "__builtins__": _safe_builtins,
            "__name__": "__py_eval__",
            "idaapi": idaapi,
            "idc": idc,
            "idautils": _optional_ida_import("idautils"),
            "ida_allins": _optional_ida_import("ida_allins"),
            "ida_auto": _optional_ida_import("ida_auto"),
            "ida_bitrange": _optional_ida_import("ida_bitrange"),
            "ida_bytes": ida_bytes,
            "ida_dbg": ida_dbg,
            "ida_dirtree": _optional_ida_import("ida_dirtree"),
            "ida_diskio": _optional_ida_import("ida_diskio"),
            "ida_entry": ida_entry,
            "ida_expr": _optional_ida_import("ida_expr"),
            "ida_fixup": _optional_ida_import("ida_fixup"),
            "ida_fpro": _optional_ida_import("ida_fpro"),
            "ida_frame": ida_frame,
            "ida_funcs": ida_funcs,
            "ida_gdl": _optional_ida_import("ida_gdl"),
            "ida_graph": _optional_ida_import("ida_graph"),
            "ida_hexrays": ida_hexrays,
            "ida_ida": ida_ida,
            "ida_idd": _optional_ida_import("ida_idd"),
            "ida_idp": _optional_ida_import("ida_idp"),
            "ida_ieee": _optional_ida_import("ida_ieee"),
            "ida_kernwin": ida_kernwin,
            "ida_libfuncs": _optional_ida_import("ida_libfuncs"),
            "ida_lines": ida_lines,
            "ida_loader": _optional_ida_import("ida_loader"),
            "ida_merge": _optional_ida_import("ida_merge"),
            "ida_mergemod": _optional_ida_import("ida_mergemod"),
            "ida_moves": _optional_ida_import("ida_moves"),
            "ida_nalt": ida_nalt,
            "ida_name": ida_name,
            "ida_netnode": _optional_ida_import("ida_netnode"),
            "ida_offset": _optional_ida_import("ida_offset"),
            "ida_pro": _optional_ida_import("ida_pro"),
            "ida_problems": _optional_ida_import("ida_problems"),
            "ida_range": _optional_ida_import("ida_range"),
            "ida_regfinder": _optional_ida_import("ida_regfinder"),
            "ida_registry": _optional_ida_import("ida_registry"),
            "ida_search": _optional_ida_import("ida_search"),
            "ida_segment": ida_segment,
            "ida_segregs": _optional_ida_import("ida_segregs"),
            "ida_srclang": _optional_ida_import("ida_srclang"),
            "ida_strlist": _optional_ida_import("ida_strlist"),
            "ida_struct": _optional_ida_import("ida_struct"),
            "ida_tryblks": _optional_ida_import("ida_tryblks"),
            "ida_typeinf": ida_typeinf,
            "ida_ua": _optional_ida_import("ida_ua"),
            "ida_undo": _optional_ida_import("ida_undo"),
            "ida_xref": ida_xref,
            "ida_enum": _optional_ida_import("ida_enum"),
            "parse_address": parse_address,
            "get_function": get_function,
        }

        result_value = _execute_py_eval_code(code, exec_globals)

        # Collect output
        stdout_text = stdout_capture.getvalue()
        stderr_text = stderr_capture.getvalue()

        return {
            "result": result_value or "",
            "stdout": stdout_text,
            "stderr": stderr_text,
        }

    except Exception:
        import traceback

        return {
            "result": "",
            "stdout": stdout_capture.getvalue(),
            "stderr": stderr_capture.getvalue() + traceback.format_exc(),
        }
