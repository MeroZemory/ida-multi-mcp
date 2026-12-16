"""Tests for ida_mcp/sync.py reentrancy and GUI-safe handling (IDA stubbed).

sync.py imports IDA modules at module scope, so every IDA module is replaced
with a stub before importing it. idaapi.execute_sync is stubbed to call the
callback inline, which is exactly the situation the real one creates: the
callback runs on the IDA main thread while the requesting thread waits. The
idc stub records the batch flag so tests can check it is scoped and restored.

Regression coverage for two bugs:
  1. A reentrant @idasync call drained the LifoQueue, so the outer call's
     finally blocked forever on Queue.get() and froze the IDA main thread.
  2. Batch mode (dialog suppression) leaked: it must be set only for the
     tool's own main-thread run and restored to its previous value after.
"""

import sys
import threading
import time
import types
from typing import Any
from unittest.mock import MagicMock

import pytest

_PKG = "ida_multi_mcp.ida_mcp"

# Sentinel for "this sys.modules key did not exist before we stubbed it".
_ABSENT = object()


# Importing ida_mcp.sync executes the package __init__, which eagerly imports
# every api_* module. Stub the whole IDA surface plus those submodules so only
# sync.py itself really runs.
_IDA_MODULES = [
    "idaapi", "idautils", "idc", "ida_auto", "ida_bytes", "ida_dbg", "ida_dirtree",
    "ida_entry", "ida_frame", "ida_funcs", "ida_gdl", "ida_hexrays", "ida_ida",
    "ida_idaapi", "ida_idp", "ida_kernwin", "ida_lines", "ida_loader", "ida_moves",
    "ida_nalt", "ida_name", "ida_netnode", "ida_offset", "ida_pro", "ida_range",
    "ida_search", "ida_segment", "ida_strlist", "ida_struct", "ida_typeinf", "ida_ua",
    "ida_xref",
]

_SIBLING_MODULES = [
    "http", "framework", "utils", "compat",
    "api_core", "api_analysis", "api_memory", "api_types", "api_modify",
    "api_stack", "api_debug", "api_python", "api_resources", "api_survey",
    "api_composite", "api_similarity", "api_ui",
]


def _install_stubs(saved):
    """Stub every module sync.py touches, then import it fresh.

    Every sys.modules key written here is recorded in `saved` so the fixture
    can put the real (or absent) modules back; otherwise these stubs leak into
    whatever test runs next.
    """

    def _stub(name, value):
        if name not in saved:
            saved[name] = sys.modules.get(name, _ABSENT)
        sys.modules[name] = value

    for name in _IDA_MODULES:
        _stub(name, MagicMock())
    for name in _SIBLING_MODULES:
        _stub(f"{_PKG}.{name}", MagicMock())

    sys.modules["idaapi"].get_kernel_version.return_value = "9.3"
    sys.modules["idaapi"].MFF_WRITE = 0x2

    # execute_sync runs the callback inline, mirroring the real main-thread
    # dispatch. Exceptions escaping the callback are swallowed by IDA.
    def _execute_sync(callback, _flags):
        try:
            callback()
        except Exception:
            pass
        return 1

    sys.modules["idaapi"].execute_sync.side_effect = _execute_sync

    # Track batch state and calls so tests detect any attempt to suppress GUI
    # dialogs through IDA's process-global batch flag.
    batch_state = {"value": 0}

    def _batch(new_value):
        previous = batch_state["value"]
        batch_state["value"] = new_value
        return previous

    sys.modules["idc"].batch.side_effect = _batch

    # sync.py imports McpToolError from .rpc and cancel helpers from zeromcp;
    # stub both so no HTTP/MCP machinery is pulled in.
    rpc_stub = types.ModuleType(f"{_PKG}.rpc")
    rpc_stub.McpToolError = type("McpToolError", (Exception,), {})
    # Names the package __init__ pulls out of .rpc
    rpc_stub.MCP_SERVER = MagicMock()
    rpc_stub.MCP_UNSAFE = set()
    rpc_stub.MCP_EXTENSIONS = {}
    rpc_stub.tool = lambda f: f
    rpc_stub.unsafe = lambda f: f
    rpc_stub.ext = lambda _group: (lambda f: f)
    rpc_stub.resource = lambda _uri: (lambda f: f)
    rpc_stub.get_cached_output = lambda _id: None
    rpc_stub.set_download_base_url = lambda _url: None
    rpc_stub.get_download_base_url = lambda: ""
    _stub(f"{_PKG}.rpc", rpc_stub)

    jsonrpc_stub = types.ModuleType(f"{_PKG}.zeromcp.jsonrpc")
    jsonrpc_stub.get_current_cancel_event = lambda: None
    jsonrpc_stub.RequestCancelledError = type("RequestCancelledError", (Exception,), {})
    _stub(f"{_PKG}.zeromcp", MagicMock())
    _stub(f"{_PKG}.zeromcp.jsonrpc", jsonrpc_stub)

    saved.setdefault(f"{_PKG}.sync", sys.modules.get(f"{_PKG}.sync", _ABSENT))
    sys.modules.pop(f"{_PKG}.sync", None)
    import importlib

    return importlib.import_module(f"{_PKG}.sync"), batch_state


def _call_without_hanging(fn, timeout=5.0):
    """Run fn on a worker thread and fail (rather than hang) if it blocks.

    The regression this guards is an unbounded Queue.get(), so a plain call
    would wedge the whole test session instead of reporting a failure.
    """
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised on the main thread
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        pytest.fail(f"call blocked for more than {timeout}s (deadlock regression)")
    if "error" in box:
        raise box["error"]
    return box["value"]


@pytest.fixture
def sync_mod():
    saved: dict[str, object] = {}
    module, batch_state = _install_stubs(saved)
    module._test_batch_state = batch_state
    # Timeout machinery installs a profile hook; disable it so the tests
    # exercise the queue and GUI-state logic directly.
    module._DEFAULT_TOOL_TIMEOUT_SEC = 0.0
    try:
        yield module
    finally:
        while not module.call_stack.empty():
            module.call_stack.get_nowait()
        for name, previous in saved.items():
            if previous is _ABSENT:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


def test_reentrant_idasync_does_not_hang_outer_call(sync_mod):
    """A nested @idasync must not leave the outer call blocked on the queue.

    Reentrancy is rejected by design (the guard raises IDASyncError). The bug
    was what happened next: the rejected inner call had already drained the
    LifoQueue, so the outer call's finally then blocked forever on a blocking
    Queue.get() and froze the IDA main thread for every later request.
    """

    @sync_mod.idasync
    def inner():
        return "inner-done"

    @sync_mod.idasync
    def outer():
        try:
            inner()
        except sync_mod.IDASyncError:
            pass  # guard rejected the reentrant call; the outer tool carries on
        return "outer-done"

    result = _call_without_hanging(outer)
    assert result == "outer-done"
    assert sync_mod.call_stack.empty()


def test_sync_errors_reach_the_client_unredacted(sync_mod):
    """Only McpToolError messages survive JSON-RPC error mapping; anything else
    becomes 'Internal Error: <type>', which hid the timeout message."""
    assert issubclass(sync_mod.IDASyncError, sync_mod.McpToolError)


def test_reentrant_call_reports_error_instead_of_blocking(sync_mod):
    """The non-empty-call-stack guard must surface, not deadlock the caller."""
    sync_mod.call_stack.put("someone_else")

    @sync_mod.idasync
    def tool():
        return "unreachable"

    with pytest.raises(sync_mod.IDASyncError, match="Call stack is not empty"):
        tool()


def test_idasync_scopes_batch_mode_to_the_tool_run(sync_mod, monkeypatch):
    """With IDA_MCP_SUPPRESS_DIALOGS=1, dialogs raised by a tool are answered, not shown.

    The batch flag is process-global, so it may only be set for the tool's own
    main-thread run and must be back to its previous value afterwards; the
    old leak muted every IDA dialog until restart.
    """
    monkeypatch.setenv("IDA_MCP_SUPPRESS_DIALOGS", "1")
    observed = {}

    @sync_mod.idasync
    def tool():
        observed["during"] = sync_mod._test_batch_state["value"]
        return "ok"

    assert tool() == "ok"
    assert observed["during"] == 1
    assert sync_mod._test_batch_state["value"] == 0


@pytest.mark.parametrize("value", [None, "", "0", "off", "maybe"])
def test_batch_mode_is_opt_in(sync_mod, monkeypatch, value):
    """Unless IDA_MCP_SUPPRESS_DIALOGS is set to a true value, tools prompt as before (#40)."""
    if value is None:
        monkeypatch.delenv("IDA_MCP_SUPPRESS_DIALOGS", raising=False)
    else:
        monkeypatch.setenv("IDA_MCP_SUPPRESS_DIALOGS", value)

    @sync_mod.idasync
    def tool():
        return sync_mod._test_batch_state["value"]

    assert tool() == 0
    sys.modules["idc"].batch.assert_not_called()


@pytest.mark.parametrize(
    ("value", "policy"),
    [(None, "report"), ("", "report"), ("bogus", "report"), ("report", "report"), ("dismiss", "dismiss")],
)
def test_auto_dismiss_is_opt_in(sync_mod, monkeypatch, value, policy):
    """Message boxes a tool raised are only auto-dismissed with IDA_MCP_DIALOG_POLICY=dismiss."""
    _ = sync_mod  # installs the IDA stubs the package import below needs
    import importlib

    guard = importlib.import_module(f"{_PKG}.ui_guard")
    if value is None:
        monkeypatch.delenv("IDA_MCP_DIALOG_POLICY", raising=False)
    else:
        monkeypatch.setenv("IDA_MCP_DIALOG_POLICY", value)
    assert guard.dialog_policy() == policy


def test_preexisting_batch_mode_is_preserved(sync_mod, monkeypatch):
    """Headless idalib already runs in batch mode; a tool must not clear it."""
    monkeypatch.setenv("IDA_MCP_SUPPRESS_DIALOGS", "1")
    sync_mod._test_batch_state["value"] = 1

    @sync_mod.idasync
    def tool():
        return "ok"

    assert tool() == "ok"
    assert sync_mod._test_batch_state["value"] == 1


def test_native_cancel_fires_at_the_deadline(sync_mod):
    """A pure-C SDK call can only be preempted via ida_kernwin.set_cancelled().

    Ported from upstream ida-pro-mcp 55533c4. The setprofile hook cannot
    interrupt a C call, so the deadline schedules set_cancelled() on a Timer;
    SDK calls that poll user_cancelled() then bail on their own.
    """
    kernwin = sys.modules["ida_kernwin"]
    kernwin.reset_mock()
    sync_mod._DEFAULT_TOOL_TIMEOUT_SEC = 0.15

    fired = threading.Event()
    kernwin.set_cancelled.side_effect = lambda: fired.set()

    @sync_mod.idasync
    def slow_c_call():
        # Stands in for a C SDK call: no Python bytecode executes during it,
        # so profilefunc never runs and only the Timer can intervene.
        fired.wait(3)
        return "done"

    assert _call_without_hanging(slow_c_call, timeout=10) == "done"
    assert fired.is_set(), "set_cancelled() was never fired at the deadline"
    # Sticky flag must be cleared or every later user_cancelled() returns True.
    assert kernwin.clr_cancelled.call_count >= 2, (
        f"clr_cancelled called {kernwin.clr_cancelled.call_count}x; "
        "expected one at entry and one in the finally"
    )


def test_native_cancel_timer_is_cancelled_on_fast_calls(sync_mod):
    """A tool finishing well inside the deadline must not fire set_cancelled."""
    kernwin = sys.modules["ida_kernwin"]
    kernwin.reset_mock()
    kernwin.set_cancelled.side_effect = None
    sync_mod._DEFAULT_TOOL_TIMEOUT_SEC = 5.0

    @sync_mod.idasync
    def quick():
        return "fast"

    assert _call_without_hanging(quick) == "fast"
    time.sleep(0.3)
    assert kernwin.set_cancelled.call_count == 0, "timer was not cancelled"


def test_failing_tool_restores_batch_mode(sync_mod, monkeypatch):
    monkeypatch.setenv("IDA_MCP_SUPPRESS_DIALOGS", "1")
    entered = {}

    @sync_mod.idasync
    def failing_tool():
        entered["batch"] = sync_mod._test_batch_state["value"]
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        failing_tool()

    assert entered["batch"] == 1
    assert sync_mod._test_batch_state["value"] == 0
    assert sync_mod.call_stack.empty()


# ---------------------------------------------------------------------------
# Modal-dialog guard: GUI requests are queued (MFF_NOWAIT) so a wait can fail
# fast behind a dialog, and an abandoned request must never run late.
# ---------------------------------------------------------------------------


@pytest.fixture
def gui_guard(sync_mod, monkeypatch):
    """Install a fake GUI: ui_guard 'installed' and an async execute_sync."""
    _ = sync_mod  # requested only so the IDA stubs are installed first
    import importlib

    guard = importlib.import_module(f"{_PKG}.ui_guard")
    idaapi: Any = sys.modules["idaapi"]
    idaapi.MFF_NOWAIT = 0x4
    queued = []

    def _execute_sync(callback, flags):
        if flags & idaapi.MFF_NOWAIT:
            queued.append(callback)
            return len(queued)
        callback()
        return 1

    idaapi.execute_sync.side_effect = _execute_sync
    monkeypatch.setenv("IDA_MCP_MODAL_WAIT_SEC", "0.2")
    with guard._lock:
        guard._state.update(installed=True, modal=None, since=0.0, owner=None, active_tool=None)
    try:
        yield guard, queued
    finally:
        with guard._lock:
            guard._state.update(installed=False, modal=None, owner=None, active_tool=None)


def _set_modal(guard, kind="dialog", title="Jump!", owner=None, age=10.0):
    with guard._lock:
        guard._state.update(
            modal={"kind": kind, "class": "QDialog", "title": title, "text": ["Jump to address"]},
            since=time.monotonic() - age,
            owner=owner,
        )


def test_gui_request_runs_normally_without_a_dialog(sync_mod, gui_guard):
    _guard, queued = gui_guard

    @sync_mod.idasync
    def tool():
        return "ran"

    box = {}
    worker = threading.Thread(target=lambda: box.setdefault("r", tool()), daemon=True)
    worker.start()
    deadline = time.monotonic() + 3
    while not queued and time.monotonic() < deadline:
        time.sleep(0.01)
    queued.pop()()  # the IDA main thread services the request
    worker.join(3)
    assert box["r"] == "ran"


def test_request_behind_user_dialog_fails_fast_and_never_runs_late(sync_mod, gui_guard):
    """IDA defers requests while the user has a modal open. The caller must get
    a clear error naming the dialog, and the queued request must be dropped."""
    guard, queued = gui_guard
    _set_modal(guard)
    ran = []

    @sync_mod.idasync
    def tool():
        ran.append(True)
        return "should not run"

    with pytest.raises(sync_mod.IDASyncError, match="NOT executed") as exc:
        _call_without_hanging(tool, timeout=5)
    assert "Jump!" in str(exc.value)

    # The dialog closes and IDA finally services the stale request.
    for callback in queued:
        callback()
    assert ran == [], "abandoned request executed after the caller saw an error"
    assert sync_mod.call_stack.empty()


def test_wait_box_does_not_count_as_blocking(gui_guard):
    """A progress dialog is not a question; requests just wait for it."""
    guard, _queued = gui_guard
    _set_modal(guard, kind="wait_box", title="Please wait...")
    assert guard.blocking_modal() is None


def test_tool_stuck_in_its_own_dialog_reports_instead_of_hanging(sync_mod, gui_guard):
    """A non-message-box dialog the tool opened cannot be auto-dismissed; the
    caller must be told, not left waiting forever."""
    guard, queued = gui_guard
    entered = threading.Event()
    release = threading.Event()

    @sync_mod.idasync
    def opens_dialog():
        entered.set()
        _ = release.wait(5)  # stands in for a nested modal event loop
        return "late"

    box = {}

    def caller():
        try:
            _ = opens_dialog()
        except Exception as e:  # noqa: BLE001 - asserted below
            box["err"] = e

    worker = threading.Thread(target=caller, daemon=True)
    worker.start()
    deadline = time.monotonic() + 3
    while not queued and time.monotonic() < deadline:
        time.sleep(0.01)
    main = threading.Thread(target=queued.pop(), daemon=True)  # the "main thread"
    main.start()
    assert entered.wait(3)
    _set_modal(guard, title="Custom form", owner="opens_dialog")
    worker.join(5)
    release.set()
    main.join(5)
    assert isinstance(box.get("err"), sync_mod.IDASyncError)
    assert "waiting on a dialog it opened" in str(box["err"])


def test_profile_timeout_never_raises_inside_the_guard_tick(sync_mod):
    """The sampler runs nested inside a stuck tool; the timeout profiler must
    skip its frames or it would kill the sampler instead of the tool."""
    _ = sync_mod  # installs the IDA stubs the package import below needs
    import importlib

    guard = importlib.import_module(f"{_PKG}.ui_guard")
    frame = types.SimpleNamespace(f_globals={"__name__": guard.__name__})
    assert guard.is_guard_frame(frame)
    other = types.SimpleNamespace(f_globals={"__name__": "some.tool.module"})
    assert not guard.is_guard_frame(other)


# ---------------------------------------------------------------------------
# Read-only dispatch: MFF_READ keeps working while a user dialog is open
# ---------------------------------------------------------------------------
# IDA's contract (ida_kernwin docs): MFF_WRITE "will suspend execution if there
# is a modal dialog box on the screen"; MFF_READ is safe for queries even while
# IDA waits for the user in a modal dialog. Verified live on IDA 9.5 with the
# "xrefs to ..." chooser and the Jump box open.


@pytest.fixture
def flag_spy(gui_guard):
    guard, queued = gui_guard
    idaapi: Any = sys.modules["idaapi"]
    idaapi.MFF_READ = 0x1
    idaapi.MFF_WRITE = 0x2
    flags = []
    inner = idaapi.execute_sync.side_effect

    def _spy(callback, f):
        flags.append(f)
        return inner(callback, f)

    idaapi.execute_sync.side_effect = _spy
    return guard, queued, flags


def _run_in_thread(fn):
    box = {}
    t = threading.Thread(target=lambda: box.update(r=_safe(fn)), daemon=True)
    t.start()
    return t, box


def _safe(fn):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - asserted by callers
        return e


def _service(queued, timeout=3.0):
    deadline = time.monotonic() + timeout
    while not queued and time.monotonic() < deadline:
        time.sleep(0.01)
    queued.pop(0)()


def test_read_tools_dispatch_with_mff_read(sync_mod, flag_spy):
    _guard, queued, flags = flag_spy

    @sync_mod.idaread
    def reader():
        return "read"

    @sync_mod.idasync
    def writer():
        return "write"

    for fn, want in ((reader, "read"), (writer, "write")):
        t, box = _run_in_thread(fn)
        _service(queued)
        t.join(3)
        assert box["r"] == want
    assert flags[0] & 0x1 and not flags[0] & 0x2, "read tool must use MFF_READ"
    assert flags[1] & 0x2, "write tool must keep MFF_WRITE"
    assert getattr(reader, "__ida_mcp_read_only__") is True
    assert getattr(writer, "__ida_mcp_read_only__") is False


def test_read_under_modal_can_be_disabled(sync_mod, flag_spy, monkeypatch):
    monkeypatch.setenv("IDA_MCP_READ_UNDER_MODAL", "0")
    _guard, queued, flags = flag_spy

    @sync_mod.idaread
    def reader():
        return "read"

    t, box = _run_in_thread(reader)
    _service(queued)
    t.join(3)
    assert box["r"] == "read" and flags[0] & 0x2


def test_read_serviced_inside_a_running_tool_is_requeued_not_failed(sync_mod, flag_spy):
    """IDA services MFF_READ inside another tool's nested event loop (wait box,
    user_cancelled polling). That used to raise "Call stack is not empty"; it
    must instead wait and run after the outer tool."""
    _guard, queued, _flags = flag_spy
    sync_mod.call_stack.put("outer_tool")  # a tool is mid-run on the main thread
    ran = []

    @sync_mod.idaread
    def reader():
        ran.append(True)
        return "late but fine"

    t, box = _run_in_thread(reader)
    _service(queued)          # serviced while outer_tool is still running
    time.sleep(0.15)
    assert not ran and "r" not in box, "must not run or fail while nested"
    sync_mod.call_stack.get_nowait()  # outer tool finishes
    _service(queued)          # the re-queued request
    t.join(3)
    assert box["r"] == "late but fine" and ran == [True]


def test_write_behind_user_dialog_says_reads_still_work(sync_mod, gui_guard):
    guard, _queued = gui_guard
    _set_modal(guard, title="xrefs to g_config_flag")

    @sync_mod.idasync
    def rename():
        return "never"

    with pytest.raises(sync_mod.IDASyncError) as exc:
        _call_without_hanging(rename, timeout=5)
    msg = str(exc.value)
    assert "xrefs to g_config_flag" in msg
    assert "modifies the database" in msg and "Read-only tools keep working" in msg


def test_request_behind_another_tools_stuck_dialog_fails_fast(sync_mod, gui_guard):
    guard, _queued = gui_guard
    _set_modal(guard, title="Please enter a string", owner="py_eval")

    @sync_mod.idaread
    def reader():
        return "never"

    with pytest.raises(sync_mod.IDASyncError, match="tool 'py_eval' is waiting on a dialog"):
        _call_without_hanging(reader, timeout=5)
