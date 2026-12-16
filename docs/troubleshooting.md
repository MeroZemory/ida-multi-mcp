# Troubleshooting

Last updated: 2026-11-24

[← back to README](../README.md)

## Troubleshooting

<details>
<summary>"IDA is blocked by a modal dialog ..." / tool calls hang while a dialog is open</summary>

Read-only tools and resources keep working while a modal dialog (xrefs window, Jump box,
warning, ...) is open: they are dispatched with IDA's `MFF_READ`, which IDA runs even then.
Tools that modify the database use `MFF_WRITE`, which IDA holds until the dialog closes;
they fail after `IDA_MCP_MODAL_WAIT_SEC` (default 3s) with the dialog's title instead of
hanging, and are abandoned, so they do not run later when the dialog closes. Close the dialog
and retry, or call `ui_dialogs(action="list")` to see it and `ui_dialogs(action="dismiss")`
to close it. `IDA_MCP_READ_UNDER_MODAL=0` dispatches everything with `MFF_WRITE` again.

A dialog raised by a tool itself is shown as usual, and calls waiting behind it fail fast
with its title. Two opt-ins answer such dialogs instead: `IDA_MCP_SUPPRESS_DIALOGS=1`
answers them with their defaults (batch mode, scoped to that tool's run) and never shows
them, and `IDA_MCP_DIALOG_POLICY=dismiss` auto-dismisses a message box the tool raised.
If IDA stops showing dialogs at all, `ui_dialogs(action="unstick")` resets a leaked batch
flag and a stuck cancel flag. Implementation: [sync.py](../src/ida_multi_mcp/ida_mcp/sync.py),
[ui_guard.py](../src/ida_multi_mcp/ida_mcp/ui_guard.py).

</details>

<details>
<summary>"input identity changed or could not be verified" after updating</summary>

Routing now checks the original-input digest stored in the IDB, as specified in [Routing Contract v2](.ssot/contracts/routing_contract.md#loaded-input-identity). Old registrations and older running plugins cannot supply that identity.

Update the installed package and restart the GUI IDA process to load the updated plugin and register the database again, or close and reopen a managed idalib session. Call `list_instances()` and use the new `instance_id`. If the worker is busy, retry after its current operation completes. Databases without a stored SHA-256 or MD5 digest cannot be routed; reload from the original input to create a database with an input digest. Do not bypass the check with a filename-derived digest.

The guard identifies the original loaded input; it does not detect edits made inside the IDB. Implementation: [router.py](../src/ida_multi_mcp/router.py) and [identity.py](../src/ida_multi_mcp/identity.py).

</details>

<details>
<summary>"No IDA instances registered"</summary>

Make sure:
1. IDA Pro is running with a binary loaded
2. Check IDA's plugin list (Edit → Plugins → Scan) to confirm `ida-multi-mcp` plugin loaded
3. Check IDA console for error messages
4. Run `ida-multi-mcp --list` again

</details>

<details>
<summary>"Instance 'k7m2' not found"</summary>

The instance has crashed or expired. Run:
```bash
ida-multi-mcp --list
```
to see available instances, then use a valid ID.

</details>

<details>
<summary>"Instance 'k7m2' expired. Replaced by 'px3a'"</summary>

You opened a different binary in that IDA instance. This is expected. Use the new instance ID (`px3a`).

</details>

<details>
<summary>Plugin doesn't load in IDA / "No module named 'ida_multi_mcp'"</summary>

This usually means IDA's Python cannot find the package due to a **Python version mismatch**.

1. Check IDA's Python version — in the IDA console, run:
   ```
   import sys; print(sys.version)
   ```
2. Install the package for that specific Python version:

   **macOS:**
   ```bash
   # Replace 3.11 with IDA's actual Python version
   python3.11 -m pip install --user git+https://github.com/MeroZemory/ida-multi-mcp.git
   ```

   **Windows:**
   ```bash
   # Replace 3.12 with IDA's actual Python version
   py -3.12 -m pip install git+https://github.com/MeroZemory/ida-multi-mcp.git
   ```

3. Ensure the IDA plugins directory contains `ida_multi_mcp.py`:
   - macOS/Linux: `~/.idapro/plugins/`
   - Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins\`
4. Restart IDA Pro

</details>

<details>
<summary>MCP handshake fails on Windows: "connection closed: initialize response"</summary>

This happens when the MCP client starts Python in UTF-8 mode (`PYTHONUTF8=1`, Grok and some Codex/Claude setups) on a non-English Windows console.

`ida-multi-mcp` scans for live IDA GUI processes with `tasklist` / `netstat` **before** answering MCP `initialize`. Those utilities emit OEM/GBK. With `text=True` and UTF-8 decoding, CPython's stdout reader raises `UnicodeDecodeError`, `check_output` returns `None`, and `out.strip()` crashes the process.

Current `ida-multi-mcp` decodes those commands as OEM with replacement and treats discovery failures as "no GUI instances" so headless `idalib_*` tools still start.

The Windows discovery implementation is in [`src/ida_multi_mcp/health.py`](../src/ida_multi_mcp/health.py).

If you are on an older install:

```bash
pip install -U git+https://github.com/MeroZemory/ida-multi-mcp.git
```

Then restart the MCP client. You do **not** need IDA GUI running for the stdio server to handshake.

</details>

<details>
<summary>MCP server fails to connect (macOS)</summary>

If your MCP client shows `Status: failed` for ida-multi-mcp, the registered command may point to the wrong Python version.

1. Check what command is configured (e.g., in `.claude.json`, `.cursor/mcp.json`)
2. If it shows `python3 -m ida_multi_mcp`, replace it with the pipx-managed CLI:

   **Claude Code:**
   ```bash
   claude mcp remove ida-multi-mcp -s user
   claude mcp add ida-multi-mcp -s user -- ida-multi-mcp
   ```

   **Other clients:** Edit the MCP config JSON and change:
   ```json
   {
     "command": "ida-multi-mcp",
     "args": []
   }
   ```

3. Restart the MCP client

</details>

<details>
<summary>Codex fails to start on Windows with TOML parse error</summary>

If Codex prints an error like `invalid unquoted key` for `%USERPROFILE%\.codex\config.toml`, the config contains Windows paths that are not valid TOML syntax.

Use literal quoted keys/strings for Windows paths:

```toml
[projects.'\\?\C:\Git\MeroZemory\tidy-up']
trust_level = "trusted"

[mcp_servers.ida-multi-mcp]
command = 'C:\Users\MeroZemory\AppData\Local\Programs\Python\Python311\python.exe'
args = ["-m", "ida_multi_mcp"]
```

Do not use unquoted `\\?\...` project table keys, and do not use double-quoted Windows paths unless backslashes are escaped.

</details>

## Uninstallation

<details>
<summary><b>macOS</b></summary>

```bash
# 1. Remove IDA plugin + MCP client configurations
ida-multi-mcp --uninstall

# 2. Remove packages
pipx uninstall ida-multi-mcp
python3.11 -m pip uninstall -y ida-multi-mcp  # replace 3.11 with IDA's version
```

</details>

<details>
<summary><b>Windows</b></summary>

```bash
# 1. Remove IDA plugin + MCP client configurations
ida-multi-mcp --uninstall

# (optional) If IDA is installed in a custom location
ida-multi-mcp --uninstall --ida-dir "C:\Program Files\IDA Pro 9.0"

# 2. Remove the Python package
python -m pip uninstall -y ida-multi-mcp
```

</details>

After uninstalling, fully restart IDA Pro and your MCP client(s) so the removed configuration is picked up.
