"""IDA Pro plugin for ida-multi-mcp.

Replaces the original ida_mcp.py plugin loader. Does everything the original
does (starts MCP HTTP server with all 71+ tools) PLUS auto-registers with
the central instance registry for multi-instance support.

The ida_mcp package is bundled with ida-multi-mcp and provides all IDA tools.
"""

import os
import sys
import threading
from pathlib import Path

import idaapi
import ida_kernwin

# Import registration functions (add parent to path for ida_multi_mcp imports)
_pkg_dir = str(Path(__file__).parent.parent.parent)
if _pkg_dir not in sys.path:
    sys.path.append(_pkg_dir)

from ida_multi_mcp.plugin.registration import (
    register_instance,
    unregister_instance,
    update_heartbeat,
    get_binary_metadata,
)


def _is_gui_runtime() -> bool:
    """Return True when running inside the interactive IDA GUI."""
    checker = getattr(ida_kernwin, "is_idaq", None)
    if checker is None:
        return True
    try:
        return bool(checker())
    except Exception:
        return True


def _ignore_sigpipe() -> bool:
    """Stop a vanished MCP client from killing the whole IDA process.

    Embedded IDAPython does not ignore SIGPIPE the way a normal ``python``
    interpreter does. When a client gives up on a request (timeout, cancel,
    router restart) and the tool's response is later written to the closed
    socket, the default SIGPIPE action terminates IDA on the spot: no save, no
    log, no core dump. Ignoring it turns that write into an ordinary
    BrokenPipeError, which the HTTP handler already swallows.

    Only replaces the default disposition. A handler someone else installed
    (getsignal() returns a callable, or None for a C-level handler) is kept.
    Returns True if SIGPIPE is now ignored.
    """
    import signal

    sigpipe = getattr(signal, "SIGPIPE", None)
    if sigpipe is None:  # Windows has no SIGPIPE
        return False
    try:
        current = signal.getsignal(sigpipe)
        if current == signal.SIG_IGN:
            return True
        if current != signal.SIG_DFL:
            return False
        signal.signal(sigpipe, signal.SIG_IGN)
        return True
    except (ValueError, OSError):  # not on the main thread, or unsupported
        return False


def _load_ida_mcp():
    """Load the ida_mcp package (bundled with ida-multi-mcp).

    Returns:
        Tuple of (MCP_SERVER, IdaMcpHttpRequestHandler, init_caches)

    Raises:
        ImportError: If ida_mcp package is not available
    """
    from ida_multi_mcp.ida_mcp import MCP_SERVER, IdaMcpHttpRequestHandler, init_caches
    return MCP_SERVER, IdaMcpHttpRequestHandler, init_caches


class IdaMultiMcpPlugin(idaapi.plugin_t):
    """IDA plugin that runs MCP server and registers with central registry.

    This plugin replaces the original ida_mcp.py loader. It:
    1. Loads the ida_mcp package (all 71+ tools and 24 resources)
    2. Starts an HTTP server on an OS-assigned port (port 0)
    3. Registers with the central instance registry (~/.ida-mcp/instances.json)
    4. Sends periodic heartbeats
    5. Unregisters on database close or plugin termination
    """

    flags = idaapi.PLUGIN_FIX  # Auto-load on startup
    comment = "Multi-instance MCP server plugin"
    help = "Runs MCP server and registers with ida-multi-mcp"
    wanted_name = "ida-multi-mcp"
    wanted_hotkey = ""

    def __init__(self):
        super().__init__()
        self.mcp_server = None
        self.stop_event = threading.Event()
        self.heartbeat_thread = None
        self.instance_id = None
        self.server_port = None
        self.hooks_installed = False
        self.caches_premature = False

    def init(self):
        """Plugin initialization — install hooks, start if DB already open."""
        if _is_gui_runtime():
            print("[ida-multi-mcp] Plugin loaded (PLUGIN_FIX)")
        else:
            print("[ida-multi-mcp] Plugin loaded (headless mode, server managed externally)")

        # IDA 9.0 SP0 (build 240925) dropped Python API methods that 8.5 added
        # and 9.0 SP1 restored. Say so here rather than letting individual tools
        # fail with an opaque AttributeError halfway through a call.
        try:
            from ida_multi_mcp.ida_mcp import compat

            missing = compat.missing_required_apis()
            if missing:
                print(
                    f"[ida-multi-mcp] WARNING: IDA {idaapi.get_kernel_version()} is missing "
                    f"{', '.join(missing)}. Some tools will fail. "
                    f"If this is IDA 9.0, upgrade to 9.0 SP1 (build 241217) or later."
                )
        except Exception:
            pass  # never block plugin load on the version probe itself

        _ignore_sigpipe()

        # Install hooks for database lifecycle events
        self.idb_hooks = IdbHooks(self)
        self.ui_hooks = UiHooks(self)
        self.idb_hooks.hook()
        self.ui_hooks.hook()
        self.hooks_installed = True

        # If database is already open, start immediately
        if _is_gui_runtime() and idaapi.get_input_file_path():
            self.start_server()

        return idaapi.PLUGIN_KEEP

    def start_server(self):
        """Start the MCP server with all IDA tools and register with registry."""
        if self.mcp_server and self.mcp_server._running:
            print("[ida-multi-mcp] Server already running")
            return

        print("[ida-multi-mcp] Starting MCP server...")

        # Get binary metadata for registration
        metadata = get_binary_metadata()

        try:
            # Load the ida_mcp package (provides MCP_SERVER with 71+ tools)
            mcp_server, handler_class, init_caches = _load_ida_mcp()
        except ImportError as e:
            print(f"[ida-multi-mcp] ERROR: ida_mcp package failed to load: {e}")
            print("[ida-multi-mcp] This indicates a broken installation. Reinstall ida-multi-mcp.")
            return

        try:
            # Initialize caches (function cache, etc.). On a new database this
            # runs before auto-analysis; IdbHooks rebuilds them once it is done.
            self.caches_premature = not idaapi.auto_is_ok()
            init_caches()
        except Exception as e:
            print(f"[ida-multi-mcp] Cache init warning: {e}")

        try:
            # Start HTTP server on port 0 (OS-assigned) — key difference from original!
            mcp_server.serve(
                host="127.0.0.1",
                port=0,
                background=True,
                request_handler=handler_class,
            )
            self.mcp_server = mcp_server

            # Get the actual port assigned by the OS
            if self.mcp_server._http_server:
                self.server_port = self.mcp_server._http_server.server_address[1]
                print(f"[ida-multi-mcp] Server listening on 127.0.0.1:{self.server_port}")

                # Update download base URL to reflect the actual dynamic port
                from ida_multi_mcp.ida_mcp.rpc import set_download_base_url
                set_download_base_url(f"http://127.0.0.1:{self.server_port}")

                # Register with central instance registry
                self.instance_id = register_instance(
                    pid=os.getpid(),
                    port=self.server_port,
                    idb_path=metadata["idb_path"],
                    binary_path=metadata["binary_path"],
                    binary_name=metadata["binary_name"],
                    input_fingerprint=metadata.get("input_fingerprint"),
                    arch=metadata["arch"],
                    host="127.0.0.1",
                )
                print(f"[ida-multi-mcp] Registered as instance '{self.instance_id}' "
                      f"({metadata['binary_name']})")

                # Start heartbeat thread
                self.stop_event.clear()
                self.heartbeat_thread = threading.Thread(
                    target=self._heartbeat_loop,
                    daemon=True,
                )
                self.heartbeat_thread.start()
            else:
                print("[ida-multi-mcp] Failed to get server port")

        except OSError as e:
            if e.errno in (48, 98, 10048):  # Address already in use
                print(f"[ida-multi-mcp] Error: Port binding failed")
            else:
                print(f"[ida-multi-mcp] Failed to start server: {e}")
                import traceback
                traceback.print_exc()

    def _heartbeat_loop(self):
        """Send periodic heartbeats to the central registry (every 60s)."""
        while not self.stop_event.is_set():
            try:
                if self.instance_id:
                    update_heartbeat(self.instance_id)
            except Exception as e:
                print(f"[ida-multi-mcp] Heartbeat error: {e}")
            self.stop_event.wait(timeout=60.0)

    def stop_server(self):
        """Stop the MCP server and unregister from the central registry."""
        if not self.mcp_server:
            return

        print("[ida-multi-mcp] Stopping server...")

        # Stop heartbeat
        self.stop_event.set()
        if self.heartbeat_thread:
            self.heartbeat_thread.join(timeout=2.0)
            self.heartbeat_thread = None

        # Unregister from central registry
        if self.instance_id:
            try:
                unregister_instance(self.instance_id)
                print(f"[ida-multi-mcp] Unregistered instance '{self.instance_id}'")
            except Exception as e:
                print(f"[ida-multi-mcp] Failed to unregister: {e}")
            self.instance_id = None

        # Stop MCP HTTP server
        if self.mcp_server:
            self.mcp_server.stop()
            self.mcp_server = None

        self.server_port = None

    def run(self, arg):
        """Toggle server on/off when activated via menu or hotkey."""
        if self.mcp_server and self.mcp_server._running:
            self.stop_server()
        else:
            self.start_server()

    def term(self):
        """Plugin termination — cleanup everything."""
        print("[ida-multi-mcp] Plugin terminating")

        if self.hooks_installed:
            self.idb_hooks.unhook()
            self.ui_hooks.unhook()
            self.hooks_installed = False

        self.stop_server()


class IdbHooks(idaapi.IDB_Hooks):
    """IDB hooks for database close and the end of the initial auto-analysis."""

    def __init__(self, plugin):
        super().__init__()
        self.plugin = plugin

    def closebase(self):
        """Called when database is being closed — stop server and unregister."""
        print("[ida-multi-mcp] Database closing")
        self.plugin.stop_server()
        return 0

    def auto_empty_finally(self):
        """Called when auto-analysis is done — rebuild caches filled before it."""
        if self.plugin.caches_premature:
            self.plugin.caches_premature = False
            try:
                from ida_multi_mcp.ida_mcp import init_caches

                init_caches()
            except Exception as e:
                print(f"[ida-multi-mcp] Cache rebuild warning: {e}")
        return 0


class UiHooks(idaapi.UI_Hooks):
    """UI hooks for detecting database initialization."""

    def __init__(self, plugin):
        super().__init__()
        self.plugin = plugin

    def database_inited(self, is_new_database, idc_script):
        """Called when a new database is initialized — start server."""
        print("[ida-multi-mcp] Database initialized")
        if _is_gui_runtime():
            self.plugin.start_server()
        return 0


def PLUGIN_ENTRY():
    """IDA plugin entry point."""
    return IdaMultiMcpPlugin()
