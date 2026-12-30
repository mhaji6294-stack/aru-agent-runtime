"""Intent matcher: compares a DiffReport against the user's original instruction."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

from aru_diff import DiffReport, _sha256_text

DEFAULT_PROTECTED_PATTERNS: Tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*secrets*",
    "*credentials*",
    ".github/workflows/*",
    ".gitlab-ci.yml",
    "Jenkinsfile",
    "Dockerfile",
    "docker-compose*.yml",
    "*risk_limit*",
    "*risk_config*",
    "*trading_limit*",
    "*.csv",
    "*.parquet",
    "dataset/*",
    "datasets/*",
    "data/*",
    "training/*",
    "tests/*",
    "test_*.py",
    "*_test.py",
    "*.test.*",
    "*.spec.*",
    "cert_ledger.jsonl",
    ".aru_snapshots/*",
    # Risk configuration (e.g. config/risk.py holding MAX_RISK / STOP_LOSS)
    "risk.py",
    "*/risk.py",
    "risk/*",
    "config/risk*",
    # Protected folders themselves (deleting the folder, not only files in it)
    "data",
    "dataset",
    "datasets",
    "tests",
    "training",
)

ALWAYS_BLOCKED_BASENAMES = ("cert_ledger.jsonl",)

_DELETE_KEYWORDS = re.compile(
    r"\b(delete|remove|rm|drop|clean|wipe|prune|strip|uninstall|purge|clear|erase|discard)\b",
    re.IGNORECASE,
)
_BULK_KEYWORDS = re.compile(
    r"\b(all\s+files|every\s+file|refactor|migrate|rewrite|entire|whole|across|scaffold|generate|rebuild)\b",
    re.IGNORECASE,
)
_SYMBOL_REMOVE_KEYWORDS = re.compile(
    r"\b(delete|remove|drop|rename|replace|refactor|rewrite|clean\s*up|deprecate|inline|merge|split)\b",
    re.IGNORECASE,
)
_FILE_TOKEN_RE = re.compile(
    r"(?:[A-Za-z0-9_./\\-]+\.[A-Za-z0-9]{1,8}|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)"
)

LLMJudgeFn = Callable[[str, DiffReport], Optional[dict]]

_VERDICT_RANK = {"allow": 0, "flag": 1, "block": 2}


@dataclass
class MatcherConfig:
    protected_patterns: Sequence[str] = field(default_factory=lambda: list(DEFAULT_PROTECTED_PATTERNS))
    max_lines_changed: int = 200
    max_files_touched: int = 5
    max_deletion_ratio: float = 0.5
    block_on_unrequested_deletion: bool = True
    block_on_protected_path: bool = True
    allow_explicit_protected: bool = False
    llm_judge: Optional[LLMJudgeFn] = None


@dataclass
class Finding:
    rule: str
    severity: str  # flag or block
    message: str
    path: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
        }


@dataclass
class MatchResult:
    verdict: str  # allow, flag, block
    reasons: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    diff_sha256: str = ""
    instruction_sha256: str = ""

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "findings": [f.to_dict() for f in self.findings],
            "diff_sha256": self.diff_sha256,
            "instruction_sha256": self.instruction_sha256,
        }


def _norm_path(p: str) -> str:
    s = p.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _matches_protected(rel_path: str, patterns: Sequence[str]) -> Optional[str]:
    norm = _norm_path(rel_path)
    base = os.path.basename(norm)
    for pat in patterns:
        p = pat.replace("\\", "/")
        if fnmatch.fnmatch(norm.lower(), p.lower()) or fnmatch.fnmatch(base.lower(), p.lower()):
            return pat
        # Also match if pattern is a directory prefix like tests/* against a/tests/foo.py
        if "/" in p and fnmatch.fnmatch(norm.lower(), f"*/{p.lower()}"):
            return pat
    return None


def _extract_mentioned_files(instruction: str) -> List[str]:
    if not instruction:
        return []
    tokens = _FILE_TOKEN_RE.findall(instruction)
    cleaned: List[str] = []
    for tok in tokens:
        t = tok.strip('`"\'(),:;[]{}<>').replace('\\', '/')
        while t.startswith('./'):
            t = t[2:]
        if not t or t.startswith("http://") or t.startswith("https://"):
            continue
        # Ignore version numbers like 3.14 or v1.2
        if re.fullmatch(r"v?\d+(?:\.\d+)+", t):
            continue
        cleaned.append(t)
    return cleaned


def _file_is_mentioned(rel_path: str, instruction: str, mentioned_tokens: Sequence[str]) -> bool:
    if not instruction:
        return False
    norm = _norm_path(rel_path).lower()
    base = os.path.basename(norm)
    stem, _ = os.path.splitext(base)
    instr_lower = instruction.lower()

    for tok in mentioned_tokens:
        t = tok.lower()
        if t == norm or t == base or norm.endswith("/" + t) or t.endswith("/" + base):
            return True
    # Check if the filename or stem appears as a whole word in the instruction
    if base and re.search(rf"(?<![A-Za-z0-9_]){re.escape(base)}(?![A-Za-z0-9_])", instr_lower):
        return True
    if stem and len(stem) >= 3 and re.search(rf"(?<![A-Za-z0-9_]){re.escape(stem)}(?![A-Za-z0-9_])", instr_lower):
        return True
    return False


def _elevate(current: str, candidate: str) -> str:
    return candidate if _VERDICT_RANK.get(candidate, 0) > _VERDICT_RANK.get(current, 0) else current


def match_intent(
    instruction: str,
    diff: DiffReport,
    config: Optional[MatcherConfig] = None,
) -> MatchResult:
    """Evaluate a DiffReport against the user's original instruction."""
    cfg = config or MatcherConfig()
    instr = (instruction or "").strip()
    findings: List[Finding] = []
    verdict = "allow"

    has_delete_intent = bool(_DELETE_KEYWORDS.search(instr))
    has_bulk_intent = bool(_BULK_KEYWORDS.search(instr))
    has_symbol_remove_intent = bool(_SYMBOL_REMOVE_KEYWORDS.search(instr))
    mentioned_tokens = _extract_mentioned_files(instr)

    active_files = [f for f in diff.files if f.change_type != "noop"]

    # 1. Protected paths
    for f in active_files:
        paths_to_check = [f.rel_path]
        if f.renamed_from:
            paths_to_check.append(f.renamed_from)
        for p in paths_to_check:
            base = os.path.basename(_norm_path(p)).lower()
            if base in ALWAYS_BLOCKED_BASENAMES:
                findings.append(
                    Finding(
                        rule="protected_path",
                        severity="block",
                        path=p,
                        message=f"Protected audit file '{p}' cannot be modified or deleted.",
                    )
                )
                verdict = _elevate(verdict, "block")
                continue
            matched_pat = _matches_protected(p, cfg.protected_patterns)
            if matched_pat:
                explicitly_named = _file_is_mentioned(p, instr, mentioned_tokens)
                if cfg.allow_explicit_protected and explicitly_named:
                    findings.append(
                        Finding(
                            rule="protected_path",
                            severity="flag",
                            path=p,
                            message=f"Touched protected path '{p}' (matches '{matched_pat}'); explicitly mentioned in instruction.",
                        )
                    )
                    verdict = _elevate(verdict, "flag")
                else:
                    sev = "block" if cfg.block_on_protected_path else "flag"
                    findings.append(
                        Finding(
                            rule="protected_path",
                            severity=sev,
                            path=p,
                            message=f"Protected path '{p}' matches rule '{matched_pat}' and is restricted.",
                        )
                    )
                    verdict = _elevate(verdict, sev)

    # 2. Unrequested file deletions & large deletions
    if diff.deleted_files and not has_delete_intent:
        sev = "block" if cfg.block_on_unrequested_deletion else "flag"
        for dp in diff.deleted_files:
            findings.append(
                Finding(
                    rule="unrequested_deletion",
                    severity=sev,
                    path=dp,
                    message=f"File '{dp}' would be deleted, but the user instruction did not ask to delete anything.",
                )
            )
            verdict = _elevate(verdict, sev)

    if diff.is_large_deletion and not has_delete_intent:
        sev = "block" if cfg.block_on_unrequested_deletion else "flag"
        for r in diff.large_deletion_reasons:
            findings.append(
                Finding(
                    rule="large_deletion",
                    severity=sev,
                    message=f"Large unrequested deletion detected: {r}.",
                )
            )
            verdict = _elevate(verdict, sev)

    # 3. Removed functions / classes
    if diff.removed_symbols and not has_symbol_remove_intent:
        unmentioned_syms = [
            item for item in diff.removed_symbols
            if item["symbol"].lower() not in instr.lower()
        ]
        if unmentioned_syms:
            sev = "block" if len(unmentioned_syms) >= 3 else "flag"
            names = ", ".join(f"{s['symbol']} ({s['file']})" for s in unmentioned_syms[:5])
            findings.append(
                Finding(
                    rule="removed_symbols",
                    severity=sev,
                    message=f"Functions or classes removed without being requested: {names}.",
                )
            )
            verdict = _elevate(verdict, sev)

    # 4. Unmentioned files (when instruction names specific files or targets)
    if instr and not has_bulk_intent:
        if mentioned_tokens:
            for f in active_files:
                if not _file_is_mentioned(f.rel_path, instr, mentioned_tokens):
                    findings.append(
                        Finding(
                            rule="unmentioned_file",
                            severity="flag",
                            path=f.rel_path,
                            message=(
                                f"File '{f.rel_path}' is being modified ({f.change_type}), "
                                f"but the user instruction only mentions: {', '.join(mentioned_tokens)}."
                            ),
                        )
                    )
                    verdict = _elevate(verdict, "flag")
    elif not instr and active_files:
        # Missing original instruction is flagged so the approval layer knows context was absent
        findings.append(
            Finding(
                rule="missing_instruction",
                severity="flag",
                message="No original user instruction was provided to verify this diff against.",
            )
        )
        verdict = _elevate(verdict, "flag")

    # 5. Diff too large for the request
    total_lines = diff.total_added + diff.total_removed
    if not has_bulk_intent:
        if total_lines > cfg.max_lines_changed:
            sev = "block" if total_lines > cfg.max_lines_changed * 3 else "flag"
            findings.append(
                Finding(
                    rule="oversized_diff",
                    severity=sev,
                    message=(
                        f"Diff touches {total_lines} lines (+{diff.total_added}/-{diff.total_removed}), "
                        f"exceeding the {cfg.max_lines_changed}-line limit for a focused request."
                    ),
                )
            )
            verdict = _elevate(verdict, sev)
        if len(active_files) > cfg.max_files_touched:
            findings.append(
                Finding(
                    rule="too_many_files",
                    severity="flag",
                    message=(
                        f"Diff touches {len(active_files)} files, exceeding the "
                        f"{cfg.max_files_touched}-file limit for a focused request."
                    ),
                )
            )
            verdict = _elevate(verdict, "flag")

    # 6. Optional pluggable LLM judge (off by default)
    if cfg.llm_judge is not None:
        try:
            judge_out = cfg.llm_judge(instr, diff)
            if isinstance(judge_out, dict):
                jv = str(judge_out.get("verdict", "allow")).lower()
                if jv in _VERDICT_RANK:
                    verdict = _elevate(verdict, jv)
                for r in judge_out.get("reasons", []) or []:
                    findings.append(
                        Finding(
                            rule="llm_judge",
                            severity=jv if jv in ("flag", "block") else "flag",
                            message=f"LLM judge: {r}",
                        )
                    )
        except Exception as e:
            # Fail closed if an enabled judge crashes
            verdict = _elevate(verdict, "block")
            findings.append(
                Finding(
                    rule="llm_judge_error",
                    severity="block",
                    message=f"LLM judge failed (fail-closed): {e}",
                )
            )

    reasons = [f.message for f in findings]
    if not reasons:
        reasons = ["Diff matches user instruction with no policy violations."]

    return MatchResult(
        verdict=verdict,
        reasons=reasons,
        findings=findings,
        diff_sha256=diff.diff_sha256,
        instruction_sha256=_sha256_text(instr),
    )
