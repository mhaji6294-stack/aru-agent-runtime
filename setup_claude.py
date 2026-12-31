"""Enable ARU's local checks for Claude Code in one project."""
import json
import os
import sys

if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
    sys.exit('Usage: python setup_claude.py "<path to your project>"')

project = os.path.abspath(sys.argv[1])
aru = os.path.dirname(os.path.abspath(__file__))
path = os.path.join(project, ".claude", "settings.local.json")
if os.path.exists(path):
    sys.exit(f"{path} already exists. Add the ARU settings to it manually.")


def posix(p):
    return p.replace("\\", "/")


def hook(script, timeout):
    return {
        "type": "command",
        "command": posix(sys.executable),
        "args": ["-B", posix(os.path.join(aru, "adapters", script))],
        "timeout": timeout,
    }


settings = {
    "env": {
        "ARU_SERVER_MODE": "off",
        "ARU_LEDGER_PATH": posix(os.path.join(project, ".aru", "ledger.jsonl")),
    },
    "hooks": {
        "UserPromptSubmit": [{"hooks": [hook("claude_prompt_hook.py", 10)]}],
        "PreToolUse": [{
            "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
            "hooks": [hook("claude_pretool_hook.py", 30)],
        }],
    },
}

os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "x", encoding="utf-8") as f:
    json.dump(settings, f, indent=2)
print(f"Wrote {path}")
