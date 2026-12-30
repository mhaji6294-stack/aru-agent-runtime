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
