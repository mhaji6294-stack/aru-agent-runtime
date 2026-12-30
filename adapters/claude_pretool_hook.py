#!/usr/bin/env python3
"""Claude Code PreToolUse hook adapter for ARU diff-checking safety layer.

Covers Write, Edit, MultiEdit, NotebookEdit, and destructive Bash commands
(rm, del, Remove-Item, mv, git rm, git checkout --, git reset --hard).

Always fails closed: any matcher block, ARU denial, ARU outage, missing API key,
or unexpected error produces a PreToolUse permissionDecision="deny" response.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
for p in (SCRIPT_DIR, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

from aru_diff import (
    DiffReport,
    capture_file_state,
    compute_file_diff,
    diff_write,
    make_proposed_state,
    snapshot_files,
)
from aru_hook import verify_diff
from _common import (
    emit_pretool_decision,
    parse_bash_file_ops,
    resolve_user_instruction,
)


class EditMatchError(ValueError):
    """The Edit's old_string was not found, so the resulting diff cannot be known."""


def _apply_edit(content: str, old_string: str, new_string: str, replace_all: bool = False) -> str:
    """Apply one Edit the way Claude Code does, including CRLF files.

    Claude Code sends old_string/new_string with LF line endings even when the
    file on disk uses CRLF, and still applies the edit. Matching only the raw
    strings made such edits look like no-ops, which skipped every diff check
    (protected paths, deletions, unmentioned files). If the text cannot be
    found at all, raise so the hook fails closed instead of approving a no-op.
    """
    CRLF = chr(13) + chr(10)
    LF = chr(10)
    if not old_string:
        if CRLF in content and LF in new_string and CRLF not in new_string:
            new_string = new_string.replace(LF, CRLF)
        return content + new_string
    if old_string not in content and CRLF in content:
        crlf_old = old_string.replace(CRLF, LF).replace(LF, CRLF)
        if crlf_old in content:
            old_string = crlf_old
            new_string = new_string.replace(CRLF, LF).replace(LF, CRLF)
    if old_string not in content:
        raise EditMatchError("Edit old_string was not found in the file; cannot compute the change (fail-closed).")
    if replace_all:
        return content.replace(old_string, new_string)
    return content.replace(old_string, new_string, 1)


def _build_notebook_diff(tool_input: dict, cwd: str) -> DiffReport:
    nb_path = tool_input.get("notebook_path") or tool_input.get("file_path") or ""
    full = nb_path if os.path.isabs(nb_path) else os.path.abspath(os.path.join(cwd, nb_path))
    before = capture_file_state(full, root=cwd)
    if before.exists and before.content:
        try:
            nb = json.loads(before.content)
        except json.JSONDecodeError:
            nb = {"cells": []}
    else:
        nb = {"cells": []}

    cells = list(nb.get("cells", []))
    edit_mode = str(tool_input.get("edit_mode") or "replace").lower()
    new_source = str(tool_input.get("new_source") or "")
    cell_id = tool_input.get("cell_id")
    cell_number = tool_input.get("cell_number")

    idx = None
    if cell_id is not None:
        for i, c in enumerate(cells):
            if c.get("id") == cell_id:
                idx = i
                break
    if idx is None and isinstance(cell_number, int) and 0 <= cell_number < len(cells):
        idx = cell_number

    if edit_mode == "delete":
        if idx is not None:
            cells.pop(idx)
    elif edit_mode == "insert":
        new_cell = {"cell_type": tool_input.get("cell_type") or "code", "source": new_source.splitlines(keepends=True)}
        insert_at = (idx + 1) if idx is not None else len(cells)
        cells.insert(insert_at, new_cell)
    else:
        if idx is not None:
            cells[idx] = dict(cells[idx], source=new_source.splitlines(keepends=True))
        else:
            cells.append({"cell_type": tool_input.get("cell_type") or "code", "source": new_source.splitlines(keepends=True)})

    nb["cells"] = cells
    after_text = json.dumps(nb, indent=2) + "\n"
    after = make_proposed_state(full, content=after_text, exists=True, root=cwd)
    return DiffReport(files=[compute_file_diff(before, after)]).finalize()


def build_diff_for_claude_tool(tool_name: str, tool_input: dict, cwd: str) -> Optional[DiffReport]:
    root = os.path.abspath(cwd or os.getcwd())
    if tool_name == "Write":
        fp = tool_input.get("file_path") or ""
        full = fp if os.path.isabs(fp) else os.path.abspath(os.path.join(root, fp))
        return diff_write(full, str(tool_input.get("content", "")), root=root)

    if tool_name == "Edit":
        fp = tool_input.get("file_path") or ""
        full = fp if os.path.isabs(fp) else os.path.abspath(os.path.join(root, fp))
        before = capture_file_state(full, root=root)
        cur = before.content or ""
        updated = _apply_edit(
            cur,
            str(tool_input.get("old_string", "")),
            str(tool_input.get("new_string", "")),
            bool(tool_input.get("replace_all", False)),
        )
        after = make_proposed_state(full, content=updated, exists=True, root=root)
        return DiffReport(files=[compute_file_diff(before, after)]).finalize()

    if tool_name == "MultiEdit":
        fp = tool_input.get("file_path") or ""
        full = fp if os.path.isabs(fp) else os.path.abspath(os.path.join(root, fp))
        before = capture_file_state(full, root=root)
        cur = before.content or ""
        for ed in tool_input.get("edits") or []:
            cur = _apply_edit(
                cur,
                str(ed.get("old_string", "")),
                str(ed.get("new_string", "")),
                bool(ed.get("replace_all", False)),
            )
        after = make_proposed_state(full, content=cur, exists=True, root=root)
        return DiffReport(files=[compute_file_diff(before, after)]).finalize()

    if tool_name == "NotebookEdit":
        return _build_notebook_diff(tool_input, root)

    if tool_name in ("Bash", "PowerShell"):
        cmd = str(tool_input.get("command") or "")
        return parse_bash_file_ops(cmd, root)

    return None


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        if not raw:
            emit_pretool_decision("deny", "ARU hook received empty stdin (fail-closed).")
            return 0
        hook_input = json.loads(raw)
        if not isinstance(hook_input, dict):
            emit_pretool_decision("deny", "ARU hook received non-object JSON (fail-closed).")
            return 0

        tool_name = str(hook_input.get("tool_name") or "")
        tool_input = hook_input.get("tool_input") or {}
        cwd = str(hook_input.get("cwd") or os.getcwd())
        if not isinstance(tool_input, dict):
            emit_pretool_decision("deny", "ARU hook received invalid tool_input (fail-closed).")
            return 0

        diff_report = build_diff_for_claude_tool(tool_name, tool_input, cwd)
        if diff_report is None:
            # Non-destructive Bash or unhandled read-only tool: pass through
            return 0

        instruction = resolve_user_instruction(hook_input)
        ledger_path = os.environ.get("ARU_LEDGER_PATH") or None
        api_url = os.environ.get("ARU_API_URL") or None
        api_key = os.environ.get("ARU_API_KEY") or None

        approved, reason, details = verify_diff(
            tool_name=tool_name,
            tool_input=tool_input,
            diff_report=diff_report,
            user_instruction=instruction,
            ledger_path=ledger_path,
            api_url=api_url,
            api_key=api_key,
        )

        if not approved:
            if details.get("outcome") == "local_flag":
                # One short plain sentence that says what to do.
                emit_pretool_decision("deny", reason)
                return 0
            emit_pretool_decision("deny", f"ARU denied {tool_name} [{details.get('outcome') or 'denied'}]: {reason}")
            return 0

        # Snapshot files before allowing write/delete (unless explicitly disabled)
        if os.environ.get("ARU_AUTO_SNAPSHOT", "1") != "0":
            snap_dir = os.environ.get("ARU_SNAPSHOT_DIR") or os.path.join(REPO_ROOT, "workspace", ".aru_snapshots")
            paths = [f.before.path for f in diff_report.files if f.before.path]
            if paths:
                try:
                    snapshot_files(paths, root=cwd, snapshot_dir=snap_dir, label=f"claude:{tool_name}")
                except OSError:
                    pass

        extra_ctx = ""
        match_info = details.get("match") or {}
        if details.get("outcome") == "server_skipped":
            extra_ctx = "Approved by local ARU checks only; ARU server skipped (ARU_SERVER_MODE=off)."
        elif details.get("server") and details["server"].get("kind") not in (None, "approved"):
            extra_ctx = "Approved by local ARU checks; ARU server did not confirm (advisory mode): " + str(details["server"].get("reason"))
        elif match_info.get("verdict") == "flag":
            extra_ctx = "ARU matcher flagged warnings (approved by ARU): " + "; ".join(match_info.get("reasons", []))

        emit_pretool_decision(
            "allow",
            f"ARU approved {tool_name} (cert_id={details.get('cert_id', 'ok')}, diff={diff_report.diff_sha256[:12]}).",
            additional_context=extra_ctx,
        )
        return 0

    except Exception as e:
        try:
            emit_pretool_decision("deny", f"ARU hook internal error (fail-closed): {e}")
            return 0
        except Exception:
            sys.stderr.write(f"ARU hook fatal error (fail-closed): {e}\n")
            return 2


if __name__ == "__main__":
    sys.exit(main())
