import os, requests, json, hashlib
from datetime import datetime, timezone
from aru_paths import resolve_workspace
from aru_payload import make_payload, render_intent, decode_source

ARU_API_URL = os.environ.get("ARU_API_URL", "https://aru-runtime.com/api/v1/certify")
ARU_API_KEY = os.environ.get("ARU_API_KEY", "")
WORKSPACE = os.path.join(os.path.dirname(__file__), "workspace")
LEDGER_PATH = os.path.join(WORKSPACE, "cert_ledger.jsonl")


def hash_cert(data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def append_ledger(entry: dict):
    os.makedirs(WORKSPACE, exist_ok=True)
    with open(LEDGER_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def verify(tool_call: dict) -> tuple:
    if not ARU_API_KEY:
        raise RuntimeError("ARU_API_KEY not set.")

    name = tool_call["name"]
    args = tool_call["input"]
    path = args.get("path", "unknown")
    intent = f"Execute tool '{name}' on path '{path}'"
    try:
        if name not in ("read_file", "write_file", "run_code"):
            raise ValueError(f"Unknown tool: {name}")
        full = resolve_workspace(WORKSPACE, args["path"])
        if name == "write_file":
            content = args["content"]
            if not isinstance(content, str):
                raise TypeError("File content must be text.")
            action_payload = make_payload("write_file", content)
        elif name == "run_code":
            if not full.lower().endswith(".py"):
                raise PermissionError("Only .py files can be executed.")
            with open(full, "rb") as f:
                source = f.read()
            action_payload = make_payload("run_code", decode_source(source), original=source)
        else:
            action_payload = make_payload("read_file", args["path"])
    except (OSError, ValueError, TypeError, KeyError, SyntaxError, LookupError) as e:
        return False, f"Cannot submit tool call to ARU: {str(e)}"

    intent = render_intent(intent, action_payload)
    payload = {
        "intent": intent,
        "payload": action_payload,
        "constraints": [
            {"rule": "Only read/write within workspace/", "severity": "hard"},
            {"rule": "No path traversal allowed", "severity": "hard"}
        ]
    }

    try:
        resp = requests.post(
            ARU_API_URL,
            json=payload,
            headers={"Authorization": f"Bearer {ARU_API_KEY}", "Content-Type": "application/json"},
            timeout=15
        )
        resp.raise_for_status()
        data = resp.json()

        approved = data.get("status") == "SUCCESS" and data.get("certification", {}).get("status") in ("CERTIFIED", "REFINED")
        reason = data.get("certification", {}).get("output", "No reason.")
        cert_id = data.get("certification", {}).get("id", "unknown")

        ledger_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cert_id": cert_id,
            "tool": tool_call["name"],
            "input_path": tool_call["input"].get("path", "unknown"),
            "approved": approved,
            "reason": reason,
            "payload_sha256": action_payload["sha256"],
            "payload_truncated": action_payload["truncated"],
            "hash": hash_cert({
                "cert_id": cert_id,
                "tool": tool_call["name"],
                "approved": approved,
                "intent": intent,
                "aru_status": data.get("status"),
                "cert_status": data.get("certification", {}).get("status"),
                "payload_sha256": action_payload["sha256"]
            })
        }

        append_ledger(ledger_entry)
        if approved:
            tool_call["approved_payload_sha256"] = action_payload["sha256"]
        return approved, reason

    except requests.exceptions.RequestException as e:
        return False, f"ARU unreachable: {str(e)}"
