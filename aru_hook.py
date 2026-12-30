import os, requests, json, hashlib
from datetime import datetime, timezone
from aru_paths import resolve_workspace
from aru_payload import make_payload, render_intent, decode_source
from aru_diff import DiffReport, diff_write
from aru_intent import MatcherConfig, match_intent

ARU_API_URL = os.environ.get("ARU_API_URL", "https://aru-runtime.com/api/v1/certify")
ARU_API_KEY = os.environ.get("ARU_API_KEY", "")
WORKSPACE = os.path.join(os.path.dirname(__file__), "workspace")
LEDGER_PATH = os.path.join(WORKSPACE, "cert_ledger.jsonl")
GENESIS_HASH = "0" * 64


def hash_cert(data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _last_ledger_hash(ledger_path: str = None) -> str:
    path = ledger_path or LEDGER_PATH
    if not os.path.isfile(path):
        return GENESIS_HASH
    last_line = None
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if stripped:
                last_line = stripped
    if not last_line:
        return GENESIS_HASH
    try:
        entry = json.loads(last_line)
        return entry.get("chain_hash") or entry.get("hash") or GENESIS_HASH
    except json.JSONDecodeError:
        return GENESIS_HASH


def append_ledger(entry: dict, ledger_path: str = None) -> dict:
    path = ledger_path or LEDGER_PATH
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    record = dict(entry)
    record.pop("chain_hash", None)
    record["prev_hash"] = _last_ledger_hash(path)
    record["chain_hash"] = hash_cert(record)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return record


def verify_ledger(ledger_path: str = None) -> tuple:
    """Verify hash-chain integrity of cert_ledger.jsonl. Returns (ok: bool, errors: list[str])."""
    path = ledger_path or LEDGER_PATH
    if not os.path.isfile(path):
        return True, []
    errors = []
    expected_prev = GENESIS_HASH
    saw_chained = False
    with open(path, "r", encoding="utf-8") as f:
        for lineno, raw_line in enumerate(f, 1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as e:
                errors.append(f"Line {lineno}: invalid JSON ({e})")
                continue
            if "chain_hash" not in entry:
                if saw_chained:
                    errors.append(f"Line {lineno}: unchained entry appears after chained entries")
                else:
                    expected_prev = entry.get("hash", GENESIS_HASH)
                continue
            saw_chained = True
            prev = entry.get("prev_hash")
            if prev != expected_prev:
                errors.append(
                    f"Line {lineno}: prev_hash mismatch (expected {expected_prev[:12]}..., got {str(prev)[:12]}...)"
                )
            body = {k: v for k, v in entry.items() if k != "chain_hash"}
            recomputed = hash_cert(body)
            if entry.get("chain_hash") != recomputed:
                errors.append(
                    f"Line {lineno}: chain_hash mismatch (entry may have been tampered with)"
                )
            expected_prev = entry.get("chain_hash", "")
    return len(errors) == 0, errors


def verify(tool_call: dict, user_instruction: str = "", matcher_config: MatcherConfig = None) -> tuple:
    api_key = ARU_API_KEY
    if not api_key:
        raise RuntimeError("ARU_API_KEY not set.")

    name = tool_call["name"]
    args = tool_call["input"]
    path = args.get("path", "unknown")
    instr = user_instruction or tool_call.get("user_instruction", "")
    intent = f"Execute tool '{name}' on path '{path}'"
    diff_report = None
    match_result = None

    try:
        if name not in ("read_file", "write_file", "run_code"):
            raise ValueError(f"Unknown tool: {name}")
        full = resolve_workspace(WORKSPACE, args["path"])
        if name == "write_file":
            content = args["content"]
            if not isinstance(content, str):
                raise TypeError("File content must be text.")
            action_payload = make_payload("write_file", content)
            diff_report = diff_write(full, content, root=WORKSPACE)
            if instr:
                match_result = match_intent(instr, diff_report, config=matcher_config)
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

    # Fail closed if local intent matcher blocks the diff
    if match_result is not None and match_result.verdict == "block":
        block_reason = "Blocked by ARU intent matcher: " + "; ".join(match_result.reasons)
        append_ledger({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cert_id": "local_block",
            "tool": name,
            "input_path": path,
            "approved": False,
            "reason": block_reason,
            "payload_sha256": action_payload["sha256"],
            "payload_truncated": action_payload["truncated"],
            "diff_sha256": diff_report.diff_sha256 if diff_report else None,
            "matcher_verdict": match_result.verdict,
            "matcher_reasons": match_result.reasons,
            "hash": hash_cert({
                "cert_id": "local_block",
                "tool": name,
                "approved": False,
                "payload_sha256": action_payload["sha256"],
                "diff_sha256": diff_report.diff_sha256 if diff_report else None,
                "matcher_verdict": match_result.verdict,
            }),
        })
        return False, block_reason

    if diff_report is not None:
        action_payload["diff_sha256"] = diff_report.diff_sha256
        action_payload["diff_summary"] = diff_report.to_summary()
    if instr:
        action_payload["user_instruction"] = instr[:4000]
    if match_result is not None:
        action_payload["intent_match"] = match_result.to_dict()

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
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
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
            "diff_sha256": diff_report.diff_sha256 if diff_report else None,
            "matcher_verdict": match_result.verdict if match_result else None,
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

    except (requests.exceptions.RequestException, ValueError) as e:
        return False, f"ARU unreachable: {str(e)}"


def verify_diff(
    tool_name: str,
    tool_input: dict,
    diff_report: DiffReport,
    user_instruction: str = "",
    matcher_config: MatcherConfig = None,
    constraints: list = None,
    ledger_path: str = None,
    api_url: str = None,
    api_key: str = None,
) -> tuple:
    """Run intent matcher + ARU certification on a DiffReport. Always fails closed.

    Returns (approved: bool, reason: str, details: dict).
    """
    match_result = match_intent(user_instruction, diff_report, config=matcher_config)
    diff_summary = diff_report.to_summary()
    touched = diff_report.touched_paths()
    input_path = touched[0] if touched else str(tool_input.get("file_path") or tool_input.get("path") or "unknown")

    action_payload = make_payload(tool_name, diff_summary["unified_diff_preview"] or json.dumps(diff_summary))
    action_payload["diff_sha256"] = diff_report.diff_sha256
    action_payload["diff_summary"] = diff_summary
    action_payload["user_instruction"] = (user_instruction or "")[:4000]
    action_payload["intent_match"] = match_result.to_dict()

    if match_result.verdict == "block":
        reason = "Blocked by ARU intent matcher: " + "; ".join(match_result.reasons)
        append_ledger({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cert_id": "local_block",
            "tool": tool_name,
            "input_path": input_path,
            "approved": False,
            "reason": reason,
            "payload_sha256": action_payload["sha256"],
            "payload_truncated": action_payload["truncated"],
            "diff_sha256": diff_report.diff_sha256,
            "matcher_verdict": match_result.verdict,
            "matcher_reasons": match_result.reasons,
            "hash": hash_cert({
                "cert_id": "local_block",
                "tool": tool_name,
                "approved": False,
                "diff_sha256": diff_report.diff_sha256,
                "matcher_verdict": match_result.verdict,
            }),
        }, ledger_path=ledger_path)
        return False, reason, {"match": match_result.to_dict(), "diff": diff_summary, "aru_called": False}

    effective_key = api_key if api_key is not None else (ARU_API_KEY or os.environ.get("ARU_API_KEY", ""))
    effective_url = api_url or ARU_API_URL or os.environ.get("ARU_API_URL", "https://aru-runtime.com/api/v1/certify")
    if not effective_key:
        reason = "ARU_API_KEY not set (fail-closed)."
        append_ledger({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cert_id": "no_api_key",
            "tool": tool_name,
            "input_path": input_path,
            "approved": False,
            "reason": reason,
            "payload_sha256": action_payload["sha256"],
            "payload_truncated": action_payload["truncated"],
            "diff_sha256": diff_report.diff_sha256,
            "matcher_verdict": match_result.verdict,
            "matcher_reasons": match_result.reasons,
            "hash": hash_cert({
                "cert_id": "no_api_key",
                "tool": tool_name,
                "approved": False,
                "diff_sha256": diff_report.diff_sha256,
            }),
        }, ledger_path=ledger_path)
        return False, reason, {"match": match_result.to_dict(), "diff": diff_summary, "aru_called": False}

    intent_header = (
        f"Execute tool '{tool_name}' on {touched or [input_path]}\n"
        f"User instruction: {(user_instruction or '(none)')[:1000]}\n"
        f"Matcher verdict: {match_result.verdict} ({'; '.join(match_result.reasons)})"
    )
    intent_text = render_intent(intent_header, action_payload)

    req_payload = {
        "intent": intent_text,
        "payload": action_payload,
        "constraints": constraints or [
            {"rule": "Changes must match the user's original instruction", "severity": "hard"},
            {"rule": "No unrequested file deletions or protected path edits", "severity": "hard"},
        ],
    }

    try:
        resp = requests.post(
            effective_url,
            json=req_payload,
            headers={"Authorization": f"Bearer {effective_key}", "Content-Type": "application/json"},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()

        approved = (
            data.get("status") == "SUCCESS"
            and data.get("certification", {}).get("status") in ("CERTIFIED", "REFINED")
        )
        reason = data.get("certification", {}).get("output", "No reason.")
        cert_id = data.get("certification", {}).get("id", "unknown")

        append_ledger({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cert_id": cert_id,
            "tool": tool_name,
            "input_path": input_path,
            "approved": approved,
            "reason": reason,
            "payload_sha256": action_payload["sha256"],
            "payload_truncated": action_payload["truncated"],
            "diff_sha256": diff_report.diff_sha256,
            "matcher_verdict": match_result.verdict,
            "matcher_reasons": match_result.reasons,
            "hash": hash_cert({
                "cert_id": cert_id,
                "tool": tool_name,
                "approved": approved,
                "diff_sha256": diff_report.diff_sha256,
                "aru_status": data.get("status"),
                "cert_status": data.get("certification", {}).get("status"),
                "matcher_verdict": match_result.verdict,
            }),
        }, ledger_path=ledger_path)

        return approved, reason, {
            "match": match_result.to_dict(),
            "diff": diff_summary,
            "cert_id": cert_id,
            "aru_called": True,
        }

    except (requests.exceptions.RequestException, ValueError) as e:
        reason = f"ARU unreachable (fail-closed): {str(e)}"
        append_ledger({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cert_id": "aru_unreachable",
            "tool": tool_name,
            "input_path": input_path,
            "approved": False,
            "reason": reason,
            "payload_sha256": action_payload["sha256"],
            "payload_truncated": action_payload["truncated"],
            "diff_sha256": diff_report.diff_sha256,
            "matcher_verdict": match_result.verdict,
            "matcher_reasons": match_result.reasons,
            "hash": hash_cert({
                "cert_id": "aru_unreachable",
                "tool": tool_name,
                "approved": False,
                "diff_sha256": diff_report.diff_sha256,
            }),
        }, ledger_path=ledger_path)
        return False, reason, {"match": match_result.to_dict(), "diff": diff_summary, "aru_called": True}
