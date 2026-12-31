# ARU Agent Runtime

ARU checks Claude Code's file changes and deletions against what you asked it to do. If you ask it to tidy up a project and it tries to delete a folder you didn't mention, ARU blocks the deletion and tells Claude why.

This is an early beta. Live sessions so far have been on a small Windows demo project with Claude Code.

## Set up Claude Code

You need Git, Python, and Claude Code. ARU's tests have been run with Python 3.13 and 3.14. This setup runs entirely on your computer and doesn't need an API key.

```bash
git clone https://github.com/mhaji6294-stack/aru-agent-runtime
cd aru-agent-runtime
python -m pip install requests urllib3
python setup_claude.py "../my-project"
```

Replace `../my-project` with the path to the project you want to protect. On macOS and Linux, use `python3` if `python` isn't available. Then restart Claude Code in that project.

The setup script writes `.claude/settings.local.json` in your project and leaves any existing file untouched. It records absolute paths that only work on your machine, so keep the ARU folder where it is. Add `.claude/settings.local.json` and `.aru/` to your project's ignore rules if you don't want to commit them.

To turn ARU off for that project, remove the ARU entries from `.claude/settings.local.json`, or delete that file if it contains only ARU settings.

If the project already has a `.claude/settings.local.json`, start from [adapters/claude_settings.example.json](https://github.com/mhaji6294-stack/aru-agent-runtime/blob/master/adapters/claude_settings.example.json), replace its paths with yours, add `PowerShell` to the tool matcher, and merge the hooks into your file. Also set `"env": {"ARU_SERVER_MODE": "off"}` to use local checks only. Without that setting, ARU requires approval from the ARU server.

## What ARU checks

Before a change runs, ARU compares it with your latest instruction. It blocks unrequested deletions, changes to files you didn't mention, and edits to protected files such as `.env` files, secrets, risk settings, and its own hook configuration. It also flags risky content, such as code that tries to read credentials. Flagged actions are denied by default.

It watches Claude Code's `Write`, `Edit`, `MultiEdit`, and `NotebookEdit` tools, plus file operations it recognizes in `Bash` and `PowerShell` commands, including `rm`, `del`, `Remove-Item`, `mv`, and several destructive Git commands.

Name the files you want changed, and say explicitly when you want something deleted. For example, `Delete old_notes.txt` allows a deletion that `Tidy up this project` does not.

## Optional server checks

Change `ARU_SERVER_MODE` under `env` in your project's `.claude/settings.local.json`:

| Mode | Behavior |
| --- | --- |
| `off` | Only local checks run. This is what the setup script configures. |
| `advisory` | The [ARU server](https://aru-runtime.com) gives a second opinion. A server outage doesn't block a locally approved action, but an explicit server rejection does. |
| `required` | The server must approve locally allowed actions. This is ARU's built-in default, and actions are denied if the key is missing or the server fails. |

For `advisory` or `required`, set `ARU_API_KEY` in the environment before starting Claude Code, and raise the `PreToolUse` hook timeout to `180`. These modes send your instruction and information about the proposed change to the ARU server.

## Limits

ARU is a guardrail, not a sandbox. Some shell commands can change files in ways ARU doesn't recognize. Keep Claude Code's own permission settings and sandboxing enabled.

ARU saves your latest prompt, decision logs, and copies of files from before approved changes on your computer. By default, prompts and copies are stored in ARU's `workspace/` folder.

## Other integrations

- [OpenAI Codex CLI](https://github.com/mhaji6294-stack/aru-agent-runtime/blob/master/adapters/README.md): an adapter is available but hasn't had a live test yet.
- Built-in agent, CrewAI, and the audit dashboard: see the [previous documentation](https://github.com/mhaji6294-stack/aru-agent-runtime/blob/accafe3/README.md). The CrewAI integration still uses the older direct server check.

## Run the tests

From the ARU folder:

```bash
python -B -m unittest discover -s tests -v
```

Built on [ARU](https://aru-runtime.com) by [@Mhaji62](https://x.com/Mhaji62)

## License

Apache License 2.0, see LICENSE.
