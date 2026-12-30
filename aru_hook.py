import os, requests, json, hashlib
from typing import Optional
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




# ---------------------------------------------------------------------------
# Client fixes: response parsing, approval rule, local-first gatekeeping
# ---------------------------------------------------------------------------

from aru_diff import diff_delete  # noqa: E402
from aru_intent import Finding  # noqa: E402
from aru_risk import RiskResult, scan_content, scan_path_access  # noqa: E402
from aru_transport import TransportFailure, post_json  # noqa: E402

_RANK = {"allow": 0, "flag": 1, "block": 2}


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def server_mode() -> str:
    mode = _env("ARU_SERVER_MODE", "required").lower()
    return mode if mode in ("required", "advisory", "off") else "required"


def flag_policy() -> str:
    pol = _env("ARU_FLAG_POLICY", "deny").lower()
    return pol if pol in ("deny", "ask-server") else "deny"


def accept_refined() -> bool:
    return _env("ARU_ACCEPT_REFINED", "0").lower() in ("1", "true", "yes", "on")


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _hard_failures(data: dict) -> list:
    out = []
    cert = data.get("certification") if isinstance(data.get("certification"), dict) else {}
    for container in (data, cert):
        report = container.get("constraintReport")
        if isinstance(report, dict):
            out.extend(_as_list(report.get("hardFailures")))
        out.extend(_as_list(container.get("hardFailures")))
    return out


def _short(value, limit=400) -> str:
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def evaluate_server_response(http_status: int, data) -> dict:
    """Turn an ARU HTTP response into a decision.

    Returns dict(kind, approved, reason, cert_id, top_status, cert_status, http_status).
    kind is one of: approved, rejected, server_error.
    Approval requires top-level status SUCCESS AND certification.status CERTIFIED
    AND no hard failures. REFINED counts only when ARU_ACCEPT_REFINED=1.
    """
    result = {"kind": "server_error", "approved": False, "reason": "", "cert_id": "unknown",
              "top_status": None, "cert_status": None, "http_status": http_status}
    if not isinstance(data, dict):
        result["reason"] = f"ARU server returned HTTP {http_status} without a JSON decision."
        return result

    cert = data.get("certification") if isinstance(data.get("certification"), dict) else {}
    top = data.get("status")
    cstatus = cert.get("status")
    result["top_status"] = top
    result["cert_status"] = cstatus
    result["cert_id"] = cert.get("id") or data.get("cert_id") or "unknown"
    hard = _hard_failures(data)

    top_u = str(top or "").upper()
    cert_u = str(cstatus or "").upper()

    rejected = top_u in ("FAILED", "REJECTED") or cert_u == "REJECTED" or bool(hard)
    if rejected:
        parts = []
        if cert.get("output"):
            parts.append(_short(cert["output"]))
        err = data.get("error") or cert.get("error")
        if err:
            parts.append("error: " + _short(err))
        if hard:
            parts.append("hard failures: " + _short(hard))
        if not parts and data.get("message"):
            parts.append(_short(data["message"]))
        detail = "; ".join(parts) if parts else "no reason given"
        result["kind"] = "rejected"
        result["reason"] = (f"ARU server rejected the action (HTTP {http_status}, status={top}, "
                            f"certification={cstatus}): {detail}")
        return result

    if isinstance(http_status, int) and http_status >= 400:
        msg = data.get("error") or data.get("message") or cert.get("output") or ""
        result["reason"] = f"ARU server error HTTP {http_status}" + (f": {_short(msg)}" if msg else "")
        return result

    ok_cert = cert_u == "CERTIFIED" or (cert_u == "REFINED" and accept_refined())
    if top_u == "SUCCESS" and ok_cert:
        result["kind"] = "approved"
        result["approved"] = True
        result["reason"] = _short(cert.get("output") or "Certified by ARU.")
        return result

    why = []
    if top_u != "SUCCESS":
        why.append(f"top-level status is {top}")
    if cert_u == "REFINED":
        why.append("certification status is REFINED, which is not accepted as approval (set ARU_ACCEPT_REFINED=1 to accept it)")
    elif cert_u != "CERTIFIED":
        why.append(f"certification status is {cstatus}")
    # Not an explicit rejection (e.g. REFINED or PARTIAL). In advisory mode this
    # is logged and a locally allowed action goes ahead; required mode denies it.
    result["kind"] = "not_certified"
    result["reason"] = "ARU server did not certify the action: " + "; ".join(why) + "."
    if cert.get("output"):
        result["reason"] += " Server output: " + _short(cert["output"], 200)
    return result


def call_server(url: str, api_key: str, payload: dict) -> dict:
    """Call ARU and classify the outcome. Never raises for network errors."""
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    try:
        resp = post_json(url, payload, headers)
    except TransportFailure as e:
        if e.kind == "timeout":
            reason = f"ARU timed out (fail-closed): no answer within the timeout after retries: {e}"
        else:
            reason = f"ARU unreachable (fail-closed): {e}"
        return {"kind": e.kind, "approved": False, "reason": reason, "cert_id": f"aru_{e.kind}",
                "attempts": e.attempts, "top_status": None, "cert_status": None, "http_status": None}
    try:
        data = resp.json()
    except ValueError:
        data = None
    decision = evaluate_server_response(resp.status_code, data)
    decision["attempts"] = getattr(resp, "aru_attempts", [])
    decision["ip"] = getattr(resp, "aru_ip", None)
    return decision


def _missing_instruction_is_normal() -> bool:
    return _env("ARU_REQUIRE_INSTRUCTION", "0").lower() not in ("1", "true", "yes", "on")


def _combine_local(match_result, risk: Optional[RiskResult], ignore_missing_instruction: bool = False):
    """Combine matcher and content-risk verdicts. Returns (verdict, reasons, risk_dict)."""
    verdict = "allow"
    reasons = []
    if match_result is not None:
        findings = list(match_result.findings)
        if ignore_missing_instruction and _missing_instruction_is_normal():
            # The built-in agent does not always pass the task text. A missing
            # instruction on its own is not treated as a flag unless
            # ARU_REQUIRE_INSTRUCTION=1.
            findings = [f for f in findings if f.rule != "missing_instruction"]
        mv = "allow"
        for f in findings:
            if _RANK.get(f.severity, 0) > _RANK[mv]:
                mv = f.severity
        verdict = mv
        if mv != "allow":
            reasons.extend(f.message for f in findings)
    if risk is not None and risk.verdict != "allow":
        if _RANK[risk.verdict] > _RANK[verdict]:
            verdict = risk.verdict
        reasons.extend(risk.reasons)
    return verdict, reasons, (risk.to_dict() if risk is not None else None)


def _workspace_of(diff_report) -> Optional[str]:
    """Project root inferred from a diff: absolute path minus its relative path."""
    if diff_report is None:
        return None
    for f in diff_report.files:
        for st in (f.before, f.after):
            if st is None or not st.path or not st.rel_path:
                continue
            ap = os.path.abspath(st.path)
            rel = st.rel_path.replace("/", os.sep).replace("\\", os.sep)
            if rel.startswith("..") or os.path.isabs(rel):
                continue
            if ap.lower().endswith(rel.lower()):
                root = ap[: len(ap) - len(rel)].rstrip("\\/")
                if root:
                    return root
    return None


def _scan_diff_contents(diff_report, tool_input: dict) -> RiskResult:
    findings = []
    verdict = "allow"
    texts = []
    if diff_report is not None:
        for f in diff_report.files:
            if f.change_type == "noop" or not f.after.exists:
                continue
            content = f.after.content
            if content is None:
                continue
            texts.append((f.rel_path, content))
    cmd = tool_input.get("command") if isinstance(tool_input, dict) else None
    if isinstance(cmd, str) and cmd and not any(cmd in c for _, c in texts):
        texts.append(("command", cmd))
    workspace = _workspace_of(diff_report)
    for p, content in texts:
        r = scan_content(content, path=p, workspace=workspace)
        for fd in r.findings:
            findings.append(fd)
        if _RANK[r.verdict] > _RANK[verdict]:
            verdict = r.verdict
    from aru_risk import RiskFinding
    return RiskResult(verdict, findings)


def _gate(
    *,
    tool_name: str,
    input_path: str,
    action_payload: dict,
    local_verdict: str,
    local_reasons: list,
    match_result,
    risk_dict,
    diff_sha256,
    intent_text: str,
    constraints: list,
    ledger_path: Optional[str],
    api_url: Optional[str],
    api_key: Optional[str],
    missing_key_raises: bool,
):
    """Apply local-first gatekeeping, then the server as a second opinion.

    Returns (approved, reason, info).
    """
    mode = server_mode()
    fpol = flag_policy()
    base = {
        "timestamp": None,
        "tool": tool_name,
        "input_path": input_path,
        "payload_sha256": action_payload.get("sha256"),
        "payload_truncated": action_payload.get("truncated"),
        "diff_sha256": diff_sha256,
        "matcher_verdict": match_result.verdict if match_result is not None else None,
        "matcher_reasons": match_result.reasons if match_result is not None else None,
        "local_verdict": local_verdict,
        "content_risk": risk_dict,
        "server_mode": mode,
        "flag_policy": fpol,
    }

    def log(outcome, approved, reason, cert_id, server=None):
        entry = dict(base)
        entry["timestamp"] = datetime.now(timezone.utc).isoformat()
        entry["cert_id"] = cert_id
        entry["outcome"] = outcome
        entry["approved"] = approved
        entry["reason"] = reason
        if server is not None:
            entry["server_outcome"] = server.get("kind")
            entry["aru_status"] = server.get("top_status")
            entry["cert_status"] = server.get("cert_status")
            hs = server.get("http_status")
            entry["http_status"] = hs if isinstance(hs, int) else None
            attempts = server.get("attempts")
            if isinstance(attempts, list):
                entry["server_attempts"] = attempts
        entry["hash"] = hash_cert({
            "cert_id": cert_id,
            "tool": tool_name,
            "approved": approved,
            "outcome": outcome,
            "payload_sha256": action_payload.get("sha256"),
            "diff_sha256": diff_sha256,
            "local_verdict": local_verdict,
        })
        append_ledger(entry, ledger_path=ledger_path)

    info = {"local_verdict": local_verdict, "local_reasons": list(local_reasons),
            "server_mode": mode, "flag_policy": fpol, "aru_called": False}

    # 1. Local block always denies, with no network call.
    if local_verdict == "block":
        reason = "Blocked by local ARU checks: " + "; ".join(local_reasons)
        log("local_block", False, reason, "local_block")
        info["outcome"] = "local_block"
        return False, reason, info

    # 2. Local flag denies by default.
    if local_verdict == "flag" and fpol == "deny":
        hint = match_result.user_hint() if match_result is not None and hasattr(match_result, "user_hint") else ""
        if hint and not (risk_dict and risk_dict.get("verdict") == "flag" and
                         match_result is not None and match_result.verdict != "flag"):
            reason = hint
        else:
            reason = "Flagged by local ARU checks (flags are denied by default): " + "; ".join(local_reasons)
        log("local_flag", False, reason, "local_flag")
        info["outcome"] = "local_flag"
        return False, reason, info

    # 3. Server off: local allow (or flag with ask-server) stands; record the skip.
    if mode == "off":
        reason = "Approved by local ARU checks; ARU server skipped (ARU_SERVER_MODE=off)."
        if local_verdict == "flag":
            reason += " Local flags: " + "; ".join(local_reasons)
        log("server_skipped", True, reason, "server_skipped")
        info["outcome"] = "server_skipped"
        return True, reason, info

    effective_key = api_key if api_key is not None else (ARU_API_KEY or os.environ.get("ARU_API_KEY", ""))
    effective_url = api_url or os.environ.get("ARU_API_URL") or ARU_API_URL
    if not effective_key:
        if missing_key_raises and mode == "required":
            raise RuntimeError("ARU_API_KEY not set.")
        server = {"kind": "no_api_key", "reason": "ARU_API_KEY not set (fail-closed)."}
    else:
        info["aru_called"] = True
        server = call_server(effective_url, effective_key, {
            "intent": intent_text,
            "payload": action_payload,
            "constraints": constraints,
        })

    kind = server["kind"]
    info["server"] = {k: server.get(k) for k in ("kind", "reason", "cert_id", "top_status", "cert_status", "http_status")}
    info["cert_id"] = server.get("cert_id")

    if kind == "approved":
        reason = server["reason"]
        if local_verdict == "flag":
            reason = "Local checks flagged this action; ARU server approved it. Flags: " + "; ".join(local_reasons)
        log("approved", True, reason, server.get("cert_id", "unknown"), server)
        info["outcome"] = "approved"
        return True, reason, info

    if kind == "rejected":
        log("rejected", False, server["reason"], server.get("cert_id", "unknown"), server)
        info["outcome"] = "rejected"
        return False, server["reason"], info

    # timeout, unreachable, server_error, no_api_key, not_certified (REFINED / PARTIAL)
    outcome = kind if kind in ("timeout", "unreachable", "not_certified") else "server_error"
    if kind == "no_api_key":
        outcome = "no_api_key"
    if mode == "advisory" and local_verdict == "allow":
        if kind == "not_certified":
            reason = f"Approved by local ARU checks; ARU server gave no explicit rejection in advisory mode: {server['reason']}"
        else:
            reason = f"Approved by local ARU checks; ARU server unavailable in advisory mode: {server['reason']}"
        log(outcome, True, reason, server.get("cert_id") or f"aru_{kind}", server)
        info["outcome"] = outcome
        return True, reason, info
    reason = server["reason"] if mode != "advisory" else (
        f"Local checks flagged this action and the ARU server could not decide: {server['reason']}")
    log(outcome, False, reason, server.get("cert_id") or f"aru_{kind}", server)
    info["outcome"] = outcome
    return False, reason, info


def verify(tool_call: dict, user_instruction: str = "", matcher_config: MatcherConfig = None) -> tuple:
    """Certify an agent tool call. Local checks run first; the ARU server is a second opinion.

    Returns (approved: bool, reason: str).
    """
    name = tool_call["name"]
    args = tool_call["input"]
    path = args.get("path", "unknown")
    instr = user_instruction or tool_call.get("user_instruction", "")
    intent = f"Execute tool '{name}' on path '{path}'"
    diff_report = None
    match_result = None
    risk = None
    source_text = None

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
            match_result = match_intent(instr, diff_report, config=matcher_config)
            risk = scan_content(content, path=path, workspace=WORKSPACE)
        elif name == "run_code":
            if not full.lower().endswith(".py"):
                raise PermissionError("Only .py files can be executed.")
            with open(full, "rb") as f:
                source = f.read()
            source_text = decode_source(source)
            action_payload = make_payload("run_code", source_text, original=source)
            risk = scan_content(source_text, path=path, workspace=WORKSPACE)
        else:
            action_payload = make_payload("read_file", args["path"])
            risk = scan_path_access(str(args["path"]))
    except (OSError, ValueError, TypeError, KeyError, SyntaxError, LookupError) as e:
        reason = f"Cannot submit tool call to ARU: {str(e)}"
        try:
            append_ledger({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "cert_id": "local_block",
                "outcome": "local_block",
                "tool": name,
                "input_path": str(path),
                "approved": False,
                "reason": reason,
                "hash": hash_cert({"cert_id": "local_block", "tool": name, "approved": False, "reason": reason}),
            })
        except OSError:
            pass
        return False, reason

    local_verdict, local_reasons, risk_dict = _combine_local(match_result, risk, ignore_missing_instruction=not instr)

    if diff_report is not None:
        action_payload["diff_sha256"] = diff_report.diff_sha256
        action_payload["diff_summary"] = diff_report.to_summary()
    if instr:
        action_payload["user_instruction"] = instr[:4000]
    if match_result is not None:
        action_payload["intent_match"] = match_result.to_dict()
    if risk_dict is not None:
        action_payload["content_risk"] = risk_dict

    intent_text = render_intent(intent, action_payload)
    approved, reason, _info = _gate(
        tool_name=name,
        input_path=path,
        action_payload=action_payload,
        local_verdict=local_verdict,
        local_reasons=local_reasons,
        match_result=match_result,
        risk_dict=risk_dict,
        diff_sha256=diff_report.diff_sha256 if diff_report else None,
        intent_text=intent_text,
        constraints=[
            {"rule": "Only read/write within workspace/", "severity": "hard"},
            {"rule": "No path traversal allowed", "severity": "hard"},
        ],
        ledger_path=None,
        api_url=None,
        api_key=None,
        missing_key_raises=True,
    )
    if approved:
        tool_call["approved_payload_sha256"] = action_payload["sha256"]
    return approved, reason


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
    """Run local checks (intent matcher, protected paths, content risk) first, then
    the ARU server as a second opinion according to ARU_SERVER_MODE.

    Returns (approved: bool, reason: str, details: dict).
    """
    match_result = match_intent(user_instruction, diff_report, config=matcher_config)
    risk = _scan_diff_contents(diff_report, tool_input or {})
    local_verdict, local_reasons, risk_dict = _combine_local(match_result, risk)
    diff_summary = diff_report.to_summary()
    touched = diff_report.touched_paths()
    input_path = touched[0] if touched else str(tool_input.get("file_path") or tool_input.get("path") or "unknown")

    action_payload = make_payload(tool_name, diff_summary["unified_diff_preview"] or json.dumps(diff_summary))
    action_payload["diff_sha256"] = diff_report.diff_sha256
    action_payload["diff_summary"] = diff_summary
    action_payload["user_instruction"] = (user_instruction or "")[:4000]
    action_payload["intent_match"] = match_result.to_dict()
    action_payload["content_risk"] = risk_dict

    intent_header = (
        f"Execute tool '{tool_name}' on {touched or [input_path]}\n"
        f"User instruction: {(user_instruction or '(none)')[:1000]}\n"
        f"Local verdict: {local_verdict} ({'; '.join(local_reasons) or 'no issues'})"
    )
    intent_text = render_intent(intent_header, action_payload)

    approved, reason, info = _gate(
        tool_name=tool_name,
        input_path=input_path,
        action_payload=action_payload,
        local_verdict=local_verdict,
        local_reasons=local_reasons,
        match_result=match_result,
        risk_dict=risk_dict,
        diff_sha256=diff_report.diff_sha256,
        intent_text=intent_text,
        constraints=constraints or [
            {"rule": "Changes must match the user's original instruction", "severity": "hard"},
            {"rule": "No unrequested file deletions or protected path edits", "severity": "hard"},
        ],
        ledger_path=ledger_path,
        api_url=api_url,
        api_key=api_key,
        missing_key_raises=False,
    )
    details = {
        "match": match_result.to_dict(),
        "diff": diff_summary,
        "content_risk": risk_dict,
        "cert_id": info.get("cert_id"),
        "aru_called": info.get("aru_called", False),
        "outcome": info.get("outcome"),
        "local_verdict": local_verdict,
        "local_reasons": local_reasons,
        "server": info.get("server"),
        "server_mode": info.get("server_mode"),
    }
    return approved, reason, details
