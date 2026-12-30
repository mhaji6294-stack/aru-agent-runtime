# ARU Coding-Agent Hook Adapters

Thin, fail-closed `PreToolUse` and `UserPromptSubmit` adapters that route file edits, writes, patches, and destructive shell commands from **Claude Code** and **OpenAI Codex CLI** through ARU's diff engine, intent matcher, and approval service.

Nothing is installed automatically into `~/.claude` or `~/.codex`. Copy the example snippet for the tool you want to guard.

## Claude Code Setup

1. Ensure `ARU_API_KEY` is set in your environment (and optionally `ARU_API_URL`).
2. Copy the `hooks` block from `claude_settings.example.json` into either:
   - Project-local: `<your-repo>/.claude/settings.json`
   - User-wide: `~/.claude/settings.json`
3. Adjust the path to `claude_prompt_hook.py` and `claude_pretool_hook.py` if your repo lives somewhere else.

**What it guards:** `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and destructive `Bash` commands (`rm`, `del`, `Remove-Item`, `mv`, `git rm`, `git checkout --`, `git reset --hard`, `git clean`).

**Contract:** Reads Claude Code's hook JSON from `stdin`, records user prompts on `UserPromptSubmit` into `workspace/.aru_sessions/`, and emits `hookSpecificOutput.permissionDecision` (`"allow"` or `"deny"`) on `stdout` with exit code `0`. On any matcher block, ARU rejection, ARU outage, missing key, or crash, it emits `"deny"` (or exit code `2` on fatal stdout failure) so it always fails closed.

## OpenAI Codex CLI Setup

Codex CLI natively supports `UserPromptSubmit` and `PreToolUse` hooks via `hooks.json` (documented at `developers.openai.com/codex/hooks/`).

1. Ensure `ARU_API_KEY` is set in your environment.
2. Copy `codex_hooks.example.json` to either:
   - Trusted project: `<your-repo>/.codex/hooks.json`
   - User-wide: `%USERPROFILE%\.codex\hooks.json` (Windows) or `~/.codex/hooks.json` (macOS/Linux).
3. Codex will ask you to review and trust the hook definition on first run.

**What it guards:** `apply_patch` (Add, Update, Delete, Move), destructive `Bash` commands, and matched MCP write/delete tools.

**Known Codex CLI limitations (per official Codex docs):**
- Direct calls from MCP Apps (UI widget clicks) and hosted tools (e.g. WebSearch) do not pass through `PreToolUse`.
- `write_stdin` follow-ups to an already-approved unified-exec session do not re-trigger `PreToolUse`.
- Codex does not support `permissionDecision: "ask"` yet (returning `"ask"` causes Codex to mark the hook failed and continue), so this adapter only emits `"allow"` or `"deny"`.
- Codex itself notes that specialized tool paths can opt out of hooks; treat hooks as a strong guardrail alongside Codex's sandbox and `approval_policy`, not a standalone OS boundary.
