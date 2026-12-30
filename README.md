# ARU Agent Runtime

A minimal deterministic agent runtime where every tool call is certified by [ARU](https://aru-runtime.com) before execution.

Natural language in → certified working code out.

---

## What it does

Every action an AI agent takes — reading a file, writing code, executing a script — is certified by the ARU API before it runs. Every certification is hashed and logged to a tamper-evident ledger you can audit.

```
python cli.py "build a bitcoin price tracker, save and run it"
```

```
=== Steps ===
1. [OK] write_file → btc_price.py       cert_mnsmp0xs
2. [OK] run_code   → btc_price.py       cert_mnsmp5fb
```

---

## Quick start

```bash
git clone https://github.com/mhaji6294-stack/aru-agent-runtime
cd aru-agent-runtime
pip install anthropic requests

export ANTHROPIC_API_KEY=sk-ant-...
export ARU_API_KEY=aru_live_...

python cli.py "write hello world to test.txt" --steps
```

Get your ARU API key at [aru-runtime.com](https://aru-runtime.com) — 100 free certifications/month.

---

## CrewAI integration

Add ARU certification to any CrewAI agent in 2 lines:

```python
from aru_crewai import ARUToolWrapper

certified_tool = ARUToolWrapper(your_existing_tool)
agent = Agent(..., tools=[certified_tool])
```

Every tool call your agent makes is now certified before execution and logged with a SHA256 hash.

---

## Dashboard

Open `aru_dashboard.html` in any browser. Drag and drop your `aru_cert_ledger.jsonl` to view all certifications.

No server. No login. Works offline.

---

## File structure

```
cli.py              — run any task from the command line
agent.py            — Claude-powered loop with memory and retry
tools.py            — read_file / write_file / run_code
aru_hook.py         — certify every tool call via ARU API
aru_crewai.py       — drop-in CrewAI integration
aru_dashboard.html  — local certification viewer
workspace/
  memory.md         — persists context across sessions
  logs/             — YYYY-MM-DD.jsonl run logs
  cert_ledger.jsonl — tamper-evident certification log
```

---

## How certification works

1. Agent decides to call a tool
2. `aru_hook.py` sends the intent + constraints to ARU API
3. ARU certifies or rejects
4. If approved — tool executes, cert ID + SHA256 hash logged
5. If rejected — agent retries with revised approach (max 3 retries)

The cert ledger is append-only. Each entry contains a SHA256 hash of the certification response — any tampering is detectable.

---

## Why

AI agents are taking real actions in production. Without a certification layer, there is no way to prove an action was authorized, no audit trail for compliance, and no mechanism to block unauthorized behavior before it executes.

ARU is the runtime layer that makes agent actions provable.

---

Built on [ARU](https://aru-runtime.com) · [@Mhaji62](https://x.com/Mhaji62)

---

# ARU Agent Runtime

Run a task from this folder with `python cli.py "task"`. Set `ARU_API_KEY` and `ANTHROPIC_API_KEY` in your environment.

## Safety changes

### Approval checks include the payload

Before each action, ARU receives the content being written, the source code about to run, or the path being read. This information is included in the existing `intent` text and in an additional `payload` field. The request keeps its existing fields, and approval still requires `SUCCESS` with certification status `CERTIFIED` or `REFINED`.

Payloads are limited to 20,000 characters. When a payload is cut off, the request marks it as truncated and includes the SHA-256 hash of the full content. ARU does not see the part that was cut off. Both certification ledgers record the payload hash. The CrewAI integration uses the same limit instead of cutting inputs to 200 characters. If a script changes between approval and execution, the agent refuses to run it.

### Sandboxed script execution

`run_code` starts Python with `-I -S`, a minimal environment without API keys, and `workspace/` as its working directory. Audit hooks restrict file access to that folder, with read-only access to the Python installation for standard-library imports. Network access, subprocesses, ctypes, SQLite database connections, and registry writes are blocked. Scripts still stop after 30 seconds, and their output is capped. On Windows, a Job Object also limits memory to 512 MB and the process count to one, when Windows allows it.

Because third-party packages are disabled, scripts can use only the Python standard library and local workspace modules. The CrewAI wrapper still sends inputs for approval; it does not sandbox CrewAI tools.

These audit hooks are a strong guardrail, **not a perfect security boundary**. The script still runs as the same operating-system user. For untrusted code, Docker or Windows Sandbox would provide stronger isolation.

All file tools resolve paths with `os.path.realpath` and check containment with `os.path.commonpath`, rejecting neighboring folders such as `workspace2` and links that lead outside the workspace.

### Tests

The tests run offline, use temporary folders, and mock the ARU API:

```powershell
py -3 -B -m unittest discover -s tests -v
```
## Diff-Checking Safety Layer

To prevent silent edits and unrequested deletions, ARU Runtime now includes a three-part diff-checking safety layer:

1. **Diff engine (`aru_diff.py`)**: Captures before/after file states (existence, SHA-256, text content or binary size), computes structured unified diffs (added, removed, and changed line counts, deletions, renames, binary changes, removed functions/classes, and large or bulk deletions), snapshots pre-change files to `workspace/.aru_snapshots/` with `undo_snapshot()`, and supports whole-directory before/after scanning (`scan_directory()` / `diff_directory_scans()`) to catch changes made by `run_code`.
2. **Intent matcher (`aru_intent.py`) & chained ledger (`aru_hook.py`)**: Compares the diff against the user's original instruction using deterministic offline rules (unmentioned files, unrequested deletions, removed functions/classes, configurable protected paths such as `.env`, CI configs, risk limits, datasets, and tests, plus oversized diffs) and an optional pluggable `llm_judge` hook (off by default). Returns `allow`, `flag`, or `block` with plain-language reasons. `verify_diff()` sends the instruction, diff summary, and matcher verdict to ARU by extending `payload` without breaking the `{intent, payload, constraints}` request shape, and always fails closed on a `block` or ARU outage. Every entry in `workspace/cert_ledger.jsonl` is hash-chained (`prev_hash` -> `chain_hash`) and verifiable via `aru_hook.verify_ledger()`.
3. **Coding-agent hook adapters (`adapters/`)**:
   - **Claude Code**: `adapters/claude_prompt_hook.py` (`UserPromptSubmit`) records the latest prompt per session; `adapters/claude_pretool_hook.py` (`PreToolUse`) checks `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and destructive `Bash` commands (`rm`, `del`, `Remove-Item`, `mv`, `git rm`, `git checkout --`, `git reset --hard`) and fails closed using Claude Code's `hookSpecificOutput.permissionDecision` JSON contract. Example config: `adapters/claude_settings.example.json`.
   - **OpenAI Codex CLI**: `adapters/codex_pretool_hook.py` (`PreToolUse`) checks Codex's native `apply_patch`, destructive `Bash` commands, and matched MCP write/delete tools using Codex's `hooks.json` contract. Example config: `adapters/codex_hooks.example.json`. See `adapters/README.md` for setup instructions and documented Codex hook limits.

### Running all tests

```powershell
python -B -m unittest discover -s tests -v
```
