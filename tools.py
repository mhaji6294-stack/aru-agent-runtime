import os, subprocess, sys
from aru_paths import resolve_workspace, within
from aru_payload import sha256_bytes, sha256_text
from aru_sandbox import run_sandboxed
from aru_diff import (
    scan_directory,
    diff_directory_scans,
    snapshot_files,
    undo_snapshot,
    list_snapshots,
)

TOOLS_SCHEMA = [
    {"name":"read_file","description":"Read a file from workspace.","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},
    {"name":"write_file","description":"Write a file to workspace.","input_schema":{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}},
    {"name":"run_code","description":"Execute a Python file in a sandbox within workspace and return output. Only the Python standard library is available; network and subprocesses are blocked.","input_schema":{"type":"object","properties":{"path":{"type":"string","description":"Path to .py file in workspace to execute"}},"required":["path"]}}
]
WORKSPACE = os.path.join(os.path.dirname(__file__), "workspace")

def safe_path(path):
    return resolve_workspace(WORKSPACE, path)

def read_file(path):
    full = safe_path(path)
    with open(full, "r", encoding="utf-8") as f: return f.read()

def write_file(path, content, snapshot=False):
    full = safe_path(path)
    if full == os.path.normcase(os.path.realpath(os.path.join(WORKSPACE, "cert_ledger.jsonl"))):
        raise PermissionError("The certification ledger cannot be written by agent tools.")
    snap_dir = os.path.join(WORKSPACE, ".aru_snapshots")
    if within(full, snap_dir):
        raise PermissionError("ARU snapshots cannot be written by agent tools.")
    if not isinstance(content, str):
        raise TypeError("File content must be text.")
    if snapshot:
        snapshot_files([full], root=WORKSPACE, label=f"write_file:{path}")
    os.makedirs(os.path.dirname(full), exist_ok=True)
    safe_path(path)
    with open(full, "w", encoding="utf-8") as f: f.write(content)
    return f"Written: {path}"

def undo_last_snapshot():
    snaps = list_snapshots(WORKSPACE)
    if not snaps:
        raise FileNotFoundError("No snapshots available to undo.")
    return undo_snapshot(snaps[-1]["snapshot_id"], root=WORKSPACE)

def read_script(path):
    full = safe_path(path)
    if not os.path.exists(full): raise FileNotFoundError(f"File not found: {path}")
    if not full.lower().endswith(".py"):
        raise PermissionError("Only .py files can be executed.")
    with open(full, "rb") as f:
        return full, f.read()

def run_code(path, expected_sha256=None, return_diff=False):
    full, source = read_script(path)
    if expected_sha256 is not None and sha256_bytes(source) != expected_sha256:
        raise PermissionError("Script changed after ARU approval. Execution denied.")
    before_scan = scan_directory(WORKSPACE) if return_diff else None
    # Execute the same bytes that were read and checked, not a second read from disk.
    output = run_sandboxed(full, WORKSPACE, source=source)
    if return_diff:
        after_scan = scan_directory(WORKSPACE)
        return output, diff_directory_scans(before_scan, after_scan)
    return output

def dispatch(tool_name, tool_input, expected_sha256=None):
    if tool_name == "read_file":
        if expected_sha256 is not None and sha256_text(tool_input["path"]) != expected_sha256:
            raise PermissionError("Input changed after ARU approval.")
        return read_file(tool_input["path"])
    elif tool_name == "write_file":
        if expected_sha256 is not None and sha256_text(tool_input["content"]) != expected_sha256:
            raise PermissionError("Input changed after ARU approval.")
        return write_file(tool_input["path"], tool_input["content"])
    elif tool_name == "run_code": return run_code(tool_input["path"], expected_sha256=expected_sha256)
    else: raise ValueError(f"Unknown tool: {tool_name}")
