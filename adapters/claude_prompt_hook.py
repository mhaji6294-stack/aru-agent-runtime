#!/usr/bin/env python3
"""UserPromptSubmit hook for Claude Code and Codex CLI.

Records the latest user prompt to a session file so PreToolUse hooks can
compare proposed file diffs against the user's original instruction.
"""

from __future__ import annotations

import json
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from _common import save_session_prompt


def main() -> int:
    try:
        raw = sys.stdin.read().strip()
        if not raw:
            return 0
        data = json.loads(raw)
        session_id = str(data.get("session_id") or "default")
        prompt = str(data.get("prompt") or "")
        cwd = str(data.get("cwd") or "")
        if prompt:
            save_session_prompt(session_id, prompt, cwd=cwd)
    except Exception:
        # UserPromptSubmit recording should not block the user's prompt.
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
