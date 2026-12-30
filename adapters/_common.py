"""Shared helpers for ARU coding-agent hook adapters (Claude Code & Codex CLI)."""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from datetime import datetime, timezone
from typing import List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from aru_diff import (
    DiffReport,
    FileDiff,
    FileState,
    capture_file_state,
    compute_file_diff,
    diff_delete,
    diff_rename,
    make_proposed_state,
)


def get_session_dir() -> str:
    env_dir = os.environ.get("ARU_SESSION_DIR", "").strip()
    if env_dir:
        return os.path.abspath(env_dir)
    return os.path.join(REPO_ROOT, "workspace", ".aru_sessions")


def _safe_session_name(session_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", session_id or "default")
    return cleaned[:100] or "default"


def save_session_prompt(session_id: str, prompt: str, cwd: str = "") -> str:
    sdir = get_session_dir()
    os.makedirs(sdir, exist_ok=True)
    path = os.path.join(sdir, f"{_safe_session_name(session_id)}.json")
    record = {
        "session_id": session_id,
        "prompt": prompt,
        "cwd": cwd,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
    return path


def load_session_prompt(session_id: str) -> str:
    if not session_id:
        return ""
    path = os.path.join(get_session_dir(), f"{_safe_session_name(session_id)}.json")
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return str(data.get("prompt", "") or "")
    except (OSError, json.JSONDecodeError):
        return ""


def _extract_text_from_content(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") in ("text", "input_text"):
                parts.append(str(item.get("text", "")))
        return "\n".join(p for p in parts if p)
    return ""


def extract_prompt_from_transcript(transcript_path: str) -> str:
    """Read the latest user prompt from a Claude Code / Codex JSONL or JSON transcript."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return ""
    latest = ""
    try:
        with open(transcript_path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        if not raw:
            return ""
        # Try JSON array/object first, then JSONL
        records = []
        if raw.startswith("[") or raw.startswith("{"):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    records = parsed
                elif isinstance(parsed, dict):
                    records = parsed.get("messages", [parsed])
            except json.JSONDecodeError:
                pass
        if not records:
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        for rec in records:
            if not isinstance(rec, dict):
                continue
            msg = rec.get("message") if isinstance(rec.get("message"), dict) else rec
            role = msg.get("role") or rec.get("type")
            if role == "user":
                text = _extract_text_from_content(msg.get("content") or rec.get("prompt") or "")
                if text.strip():
                    latest = text.strip()
    except OSError:
        return ""
    return latest


def resolve_user_instruction(hook_input: dict) -> str:
    env_override = os.environ.get("ARU_USER_INSTRUCTION", "").strip()
    if env_override:
        return env_override
    session_id = str(hook_input.get("session_id") or "")
    prompt = load_session_prompt(session_id)
    if prompt:
        return prompt
    transcript_path = str(hook_input.get("transcript_path") or "")
    return extract_prompt_from_transcript(transcript_path)


def emit_pretool_decision(
    decision: str,
    reason: str,
    additional_context: str = "",
) -> dict:
    """Build and print PreToolUse hookSpecificOutput JSON."""
    inner = {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }
    if additional_context:
        inner["additionalContext"] = additional_context
    payload = {"hookSpecificOutput": inner}
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()
    return payload


def _resolve_target(path: str, cwd: str) -> str:
    if os.path.isabs(path):
        return os.path.abspath(path)
    return os.path.abspath(os.path.join(cwd or os.getcwd(), path))


_GITBASH_DRIVE_RE = re.compile(r"^/(?:cygdrive/)?([A-Za-z])(?:/(.*))?$")


def _normalize_shell_path(token: str) -> str:
    """Turn Git Bash paths like /c/Users/x or /cygdrive/c/Users/x into C:/Users/x."""
    token = token.strip('"')
    m = _GITBASH_DRIVE_RE.match(token)
    if m and os.name == "nt":
        rest = m.group(2) or ""
        return f"{m.group(1).upper()}:/{rest}"
    return token


def _is_shell_flag(token: str) -> bool:
    if token.startswith("-"):
        return True
    # cmd switches such as /s, /q, /f are short. A Git Bash path like
    # /c/Users/x also starts with "/" but is a target, not a flag.
    if token.startswith("/"):
        if _GITBASH_DRIVE_RE.match(token) and len(token) > 3:
            return False
        return len(token) <= 3 and "/" not in token[1:]
    return False


def _expand_delete_target(full: str) -> List[str]:
    """A deleted folder means every file inside it is deleted."""
    if os.path.isdir(full):
        out: List[str] = []
        for dirpath, _dirs, files in os.walk(full):
            for name in files:
                out.append(os.path.join(dirpath, name))
        return out or [full]
    return [full]


def _split_shell_segments(command: str) -> List[str]:
    return [seg.strip() for seg in re.split(r"(?:&&|\|\||;)", command) if seg.strip()]



def _rename_diffs(src_full: str, dst_full: str, root: str) -> List[FileDiff]:
    """Diff for a move. Moving a folder is recorded as a rename of every file in it,
    so protected files inside a moved folder are still checked."""
    if os.path.isdir(src_full):
        if os.path.isdir(dst_full):
            dst_full = os.path.join(dst_full, os.path.basename(src_full.rstrip("\\/")))
        out: List[FileDiff] = []
        for dirpath, _dirs, files in os.walk(src_full):
            for name in files:
                f_src = os.path.join(dirpath, name)
                f_dst = os.path.join(dst_full, os.path.relpath(f_src, src_full))
                out.extend(diff_rename(f_src, f_dst, root=root).files)
        if out:
            return out
    return list(diff_rename(src_full, dst_full, root=root).files)


def parse_bash_file_ops(command: str, cwd: str) -> Optional[DiffReport]:
    """Inspect a Bash / PowerShell command for destructive file deletions, moves, or resets.

    Returns a DiffReport if any file-deleting/moving/destructive git command is found,
    otherwise returns None.
    """
    if not command or not command.strip():
        return None
    root = os.path.abspath(cwd or os.getcwd())
    file_diffs: List[FileDiff] = []

    for seg in _split_shell_segments(command):
        try:
            tokens = shlex.split(seg, posix=(os.name != "nt"))
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue

        cmd = tokens[0].lower()
        args = tokens[1:]

        # Remove / Delete commands: rm, del, erase, Remove-Item, ri, rmdir, rd
        if cmd in ("rm", "del", "erase", "remove-item", "ri", "rmdir", "rd", "unlink"):
            targets = [_normalize_shell_path(a) for a in args if not _is_shell_flag(a)]
            for t in targets:
                base = _resolve_target(t, root)
                for full in _expand_delete_target(base):
                        before = capture_file_state(full, root=root)
                        if not before.exists:
                            # Even if target doesn't exist yet or is a glob, record a delete intent
                            before = FileState(path=full, rel_path=t.replace("\\", "/"), exists=True, size=0, content="")
                        after = make_proposed_state(full, exists=False, root=root)
                        file_diffs.append(compute_file_diff(before, after))
            continue

        # Move / Rename commands: mv, move, Move-Item, mi, ren, rename
        if cmd in ("mv", "move", "move-item", "mi", "ren", "rename"):
            targets = [_normalize_shell_path(a) for a in args if not _is_shell_flag(a)]
            if len(targets) >= 2:
                src_full = _resolve_target(targets[0], root)
                dst_full = _resolve_target(targets[-1], root)
                file_diffs.extend(_rename_diffs(src_full, dst_full, root))
            continue

        # Destructive git commands
        if cmd == "git" and args:
            sub = args[0].lower()
            sub_args = args[1:]
            if sub == "mv":
                targets = [_normalize_shell_path(a) for a in sub_args if not _is_shell_flag(a)]
                if len(targets) >= 2:
                    src_full = _resolve_target(targets[0], root)
                    dst_full = _resolve_target(targets[-1], root)
                    file_diffs.extend(_rename_diffs(src_full, dst_full, root))
            elif sub == "rm":
                targets = [a for a in sub_args if not a.startswith("-")]
                for t in targets:
                    full = _resolve_target(t, root)
                    before = capture_file_state(full, root=root)
                    if not before.exists:
                        before = FileState(path=full, rel_path=t.replace("\\", "/"), exists=True, size=0, content="")
                    after = make_proposed_state(full, exists=False, root=root)
                    file_diffs.append(compute_file_diff(before, after))
            elif sub == "checkout" and "--" in sub_args:
                idx = sub_args.index("--")
                targets = [a for a in sub_args[idx + 1 :] if a]
                for t in targets or ["."]:
                    full = _resolve_target(t, root)
                    before = capture_file_state(full, root=root)
                    if not before.exists:
                        before = FileState(path=full, rel_path=t.replace("\\", "/"), exists=True, size=0, content="")
                    after = make_proposed_state(full, exists=False, root=root)
                    file_diffs.append(compute_file_diff(before, after))
            elif sub == "reset" and any(a == "--hard" for a in sub_args):
                before = FileState(path=root, rel_path="<git-worktree-reset-hard>", exists=True, size=0, content="git reset --hard\n")
                after = FileState(path=root, rel_path="<git-worktree-reset-hard>", exists=False)
                file_diffs.append(compute_file_diff(before, after))
            elif sub == "clean" and any("f" in a for a in sub_args if a.startswith("-")):
                before = FileState(path=root, rel_path="<git-clean>", exists=True, size=0, content="git clean\n")
                after = FileState(path=root, rel_path="<git-clean>", exists=False)
                file_diffs.append(compute_file_diff(before, after))

    if not file_diffs:
        return None
    return DiffReport(files=file_diffs).finalize()
