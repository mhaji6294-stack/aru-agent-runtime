#!/usr/bin/env python3
"""OpenAI Codex CLI PreToolUse hook adapter for ARU diff-checking safety layer.

Follows Codex CLI's official hooks contract (developers.openai.com/codex/hooks):
- Covers apply_patch (Add/Update/Delete/Move), destructive Bash commands,
  and matched MCP write/delete tools.
- Never returns permissionDecision="ask" (unsupported in Codex and would fail open).
- Always fails closed on any matcher block, ARU denial, ARU outage, or error.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import List, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
for p in (SCRIPT_DIR, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

from aru_diff import (
    DiffReport,
    FileDiff,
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


def _apply_codex_hunk(original: str, hunk_lines: List[str]) -> str:
    """Apply simplified Codex apply_patch lines (+/-/context) to original text."""
    lines = original.splitlines(keepends=True)
    # Remove any '@@' markers and collect added/removed lines
    old_block: List[str] = []
    new_block: List[str] = []
    for hl in hunk_lines:
        if hl.startswith("@@"):
            if old_block or new_block:
                lines = _replace_block(lines, old_block, new_block)
                old_block, new_block = [], []
            continue
        if hl.startswith("-"):
            old_block.append(hl[1:] + "\n")
        elif hl.startswith("+"):
            new_block.append(hl[1:] + "\n")
        elif hl.startswith(" "):
            old_block.append(hl[1:] + "\n")
            new_block.append(hl[1:] + "\n")
    if old_block or new_block:
        lines = _replace_block(lines, old_block, new_block)
    return "".join(lines)


def _replace_block(lines: List[str], old_block: List[str], new_block: List[str]) -> List[str]:
    if not old_block:
        return lines + new_block
    stripped_lines = [l.rstrip("\r\n") for l in lines]
    stripped_old = [l.rstrip("\r\n") for l in old_block]
    n = len(stripped_old)
    for i in range(len(stripped_lines) - n + 1):
        if stripped_lines[i : i + n] == stripped_old:
            return lines[:i] + new_block + lines[i + n :]
    # Fallback: remove matching deleted lines and append added lines
    return lines + new_block


def parse_codex_apply_patch(patch_text: str, cwd: str) -> DiffReport:
    """Parse Codex's '*** Begin Patch' format into a DiffReport."""
    root = os.path.abspath(cwd or os.getcwd())
    file_diffs: List[FileDiff] = []
    lines = (patch_text or "").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("*** Delete File: "):
            rel = line[len("*** Delete File: ") :].strip()
            full = rel if os.path.isabs(rel) else os.path.abspath(os.path.join(root, rel))
            before = capture_file_state(full, root=root)
            after = make_proposed_state(full, exists=False, root=root)
            file_diffs.append(compute_file_diff(before, after))
            i += 1
        elif line.startswith("*** Add File: "):
            rel = line[len("*** Add File: ") :].strip()
            full = rel if os.path.isabs(rel) else os.path.abspath(os.path.join(root, rel))
            i += 1
            body = []
            while i < len(lines) and not lines[i].startswith("*** "):
                body.append(lines[i][1:] if lines[i].startswith("+") else lines[i])
                i += 1
            before = capture_file_state(full, root=root)
            after = make_proposed_state(full, content="\n".join(body) + ("\n" if body else ""), exists=True, root=root)
            file_diffs.append(compute_file_diff(before, after))
        elif line.startswith("*** Update File: "):
            rel = line[len("*** Update File: ") :].strip()
            full = rel if os.path.isabs(rel) else os.path.abspath(os.path.join(root, rel))
            i += 1
            move_to = None
            if i < len(lines) and lines[i].startswith("*** Move to: "):
                move_to = lines[i][len("*** Move to: ") :].strip()
                i += 1
            hunk_lines = []
            while i < len(lines) and not lines[i].startswith("*** "):
                hunk_lines.append(lines[i])
                i += 1
            before = capture_file_state(full, root=root)
            updated = _apply_codex_hunk(before.content or "", hunk_lines)
            dest_full = (
                (move_to if os.path.isabs(move_to) else os.path.abspath(os.path.join(root, move_to)))
                if move_to
                else full
            )
            after = make_proposed_state(dest_full, content=updated, exists=True, root=root)
            file_diffs.append(compute_file_diff(before, after, renamed_from=before.rel_path if move_to else None))
        else:
            i += 1

    return DiffReport(files=file_diffs).finalize()


def build_diff_for_codex_tool(tool_name: str, tool_input: dict, cwd: str) -> Optional[DiffReport]:
    root = os.path.abspath(cwd or os.getcwd())
    if tool_name == "apply_patch":
        patch_text = str(tool_input.get("command") or tool_input.get("patch") or "")
        return parse_codex_apply_patch(patch_text, root)
    if tool_name == "Bash":
        cmd = str(tool_input.get("command") or "")
        return parse_bash_file_ops(cmd, root)
    if tool_name.startswith("mcp__") and re.search(r"(write|edit|delete|remove|patch)", tool_name, re.I):
        fp = str(tool_input.get("path") or tool_input.get("file_path") or "")
        if fp:
            full = fp if os.path.isabs(fp) else os.path.abspath(os.path.join(root, fp))
            if re.search(r"(delete|remove)", tool_name, re.I):
                before = capture_file_state(full, root=root)
                after = make_proposed_state(full, exists=False, root=root)
                return DiffReport(files=[compute_file_diff(before, after)]).finalize()
            return diff_write(full, str(tool_input.get("content", "")), root=root)
    return None


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        if not raw:
            emit_pretool_decision("deny", "ARU Codex hook received empty stdin (fail-closed).")
            return 0
        hook_input = json.loads(raw)
        if not isinstance(hook_input, dict):
            emit_pretool_decision("deny", "ARU Codex hook received non-object JSON (fail-closed).")
            return 0

        tool_name = str(hook_input.get("tool_name") or "")
        tool_input = hook_input.get("tool_input") or {}
        cwd = str(hook_input.get("cwd") or os.getcwd())
        if not isinstance(tool_input, dict):
            emit_pretool_decision("deny", "ARU Codex hook received invalid tool_input (fail-closed).")
            return 0

        diff_report = build_diff_for_codex_tool(tool_name, tool_input, cwd)
        if diff_report is None or not diff_report.files:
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
            emit_pretool_decision("deny", f"ARU denied Codex {tool_name} [{details.get('outcome') or 'denied'}]: {reason}")
            return 0

        if os.environ.get("ARU_AUTO_SNAPSHOT", "1") != "0":
            snap_dir = os.environ.get("ARU_SNAPSHOT_DIR") or os.path.join(REPO_ROOT, "workspace", ".aru_snapshots")
            paths = [f.before.path for f in diff_report.files if f.before.path]
            if paths:
                try:
                    snapshot_files(paths, root=cwd, snapshot_dir=snap_dir, label=f"codex:{tool_name}")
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
            f"ARU approved Codex {tool_name} (cert_id={details.get('cert_id', 'ok')}, diff={diff_report.diff_sha256[:12]}).",
            additional_context=extra_ctx,
        )
        return 0

    except Exception as e:
        try:
            emit_pretool_decision("deny", f"ARU Codex hook internal error (fail-closed): {e}")
            return 0
        except Exception:
            sys.stderr.write(f"ARU Codex hook fatal error (fail-closed): {e}\n")
            return 2


if __name__ == "__main__":
    sys.exit(main())
