"""Intent matcher: compares a DiffReport against the user's original instruction."""

from __future__ import annotations

import ast
import difflib
import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from aru_diff import DiffReport, FileDiff, _sha256_text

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
    # Agent hook configuration and ARU's own state (hard-block tier, see below)
    ".claude/*",
    ".codex/*",
    ".aru/*",
    "*wallet*",
)

ALWAYS_BLOCKED_BASENAMES = ("cert_ledger.jsonl",)

# Hard-block tier: never unlocked, even when the instruction names the file.
# Secrets, credentials and wallets, the ARU ledger and snapshots, and the
# Claude Code / Codex hook configuration (so an agent cannot switch off its guard).
HARD_BLOCK_PATTERNS: Tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*secret*",
    "*credential*",
    "*wallet*",
    "id_rsa*",
    "id_ed25519*",
    "cert_ledger.jsonl",
    ".aru_snapshots/*",
    ".aru_snapshots",
    ".aru/*",
    ".aru",
    ".claude/*",
    ".claude",
    ".codex/*",
    ".codex",
)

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
_MOVE_KEYWORDS = re.compile(
    r"\b(move|moves|moved|moving|rename|renames|renamed|renaming|reorgani[sz]\w*|restructur\w*|"
    r"relocat\w*|rearrang\w*|regroup\w*|re-?layout|layout|mv|reshuffl\w*|reposition\w*)\b",
    re.IGNORECASE,
)
_EDIT_KEYWORDS = re.compile(
    r"\b(edit|change|update|modify|add|fix|increase|decrease|set|write|implement|create|adjust|raise|"
    r"lower|correct|replace|refactor|rewrite|patch|extend|improve|rename|make|put|insert|append|bump)\b",
    re.IGNORECASE,
)
_FILE_TOKEN_RE = re.compile(
    r"(?:[A-Za-z0-9_./\\-]+\.[A-Za-z0-9]{1,8}|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)"
)
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# "make the tests pass" talks about test results, not about editing test files.
_TESTS_OUTCOME_RE = re.compile(
    r"\btests?\b(?:\s+\w+){0,2}?\s+(?:pass|passes|passing|passed|fail|fails|failing|failed|green|succeed\w*|work|works|working)\b"
    r"|\b(?:pass|passes|passing|failing|failed|broken|green)\s+(?:unit\s+)?tests?\b"
    r"|\b(?:run|running|execute)\s+(?:the\s+|all\s+)?tests?\b",
    re.IGNORECASE,
)

# Clear references to protected areas that do not spell out the path.
# (regex on the instruction, protected folder / file key)
_REFERENCE_ALIASES: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"\b(?:the\s+|our\s+|my\s+)?data\s+(?:folder|directory|dir|files?)\b|\bdata/", re.IGNORECASE), "data"),
    (re.compile(r"\bdatasets?\s+(?:folder|directory|dir|files?)\b|\bdatasets?/", re.IGNORECASE), "dataset"),
    (re.compile(r"\btraining\s+(?:folder|directory|dir|data|files?)\b|\btraining/", re.IGNORECASE), "training"),
    (re.compile(r"\b(?:the\s+|our\s+|my\s+|unit\s+|all\s+)?tests?\s+(?:folder|directory|dir|files?|suite)\b"
                r"|\b(?:the|a|an|its|this|that)\s+(?:unit\s+)?tests?\b|\btests?\s+for\b|\btests/", re.IGNORECASE), "tests"),
    (re.compile(r"\bmax(?:imum)?[\s_-]*risk\b|\brisk\s+(?:limit|limits|config|configuration|settings?|file)\b"
                r"|\bstop[\s_-]*loss\b|\brisk\.py\b", re.IGNORECASE), "risk"),
)

_SOURCE_EXT = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".rb",
               ".cs", ".cpp", ".c", ".h", ".hpp", ".php", ".kt", ".swift", ".scala", ".sh", ".ps1")

LLMJudgeFn = Callable[[str, DiffReport], Optional[dict]]

_VERDICT_RANK = {"allow": 0, "flag": 1, "block": 2}


@dataclass
class MatcherConfig:
    protected_patterns: Sequence[str] = field(default_factory=lambda: list(DEFAULT_PROTECTED_PATTERNS))
    hard_block_patterns: Sequence[str] = field(default_factory=lambda: list(HARD_BLOCK_PATTERNS))
    max_lines_changed: int = 200
    max_files_touched: int = 5
    max_deletion_ratio: float = 0.5
    block_on_unrequested_deletion: bool = True
    block_on_protected_path: bool = True
    # Kept for compatibility. Named soft-protected files are now unlocked by the
    # tiered rule below regardless of this flag.
    allow_explicit_protected: bool = False
    # Files the agent may freely change when the instruction is vague (names no files).
    scope_patterns: Optional[Sequence[str]] = None
    project_root: Optional[str] = None
    llm_judge: Optional[LLMJudgeFn] = None


@dataclass
class Finding:
    rule: str
    severity: str  # flag or block
    message: str
    path: Optional[str] = None
    hint: str = ""  # one short plain sentence for the user

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "hint": self.hint,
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

    def user_hint(self) -> str:
        """The short sentence for the most severe finding."""
        best = None
        for f in self.findings:
            if best is None or _VERDICT_RANK.get(f.severity, 0) > _VERDICT_RANK.get(best.severity, 0):
                best = f
        if best is None:
            return ""
        return best.hint or best.message


def _norm_path(p: str) -> str:
    s = p.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _pattern_hit(rel_path: str, pat: str) -> bool:
    norm = _norm_path(rel_path).lower()
    base = os.path.basename(norm)
    p = pat.replace("\\", "/").lower()
    if fnmatch.fnmatch(norm, p) or fnmatch.fnmatch(base, p):
        return True
    if "/" in p and fnmatch.fnmatch(norm, f"*/{p}"):
        return True
    # Folder patterns also cover the folder itself and everything below it.
    if p.endswith("/*"):
        folder = p[:-2]
        if norm == folder or norm.startswith(folder + "/") or f"/{folder}/" in norm + "/":
            return True
    return False


def _matches_protected(rel_path: str, patterns: Sequence[str]) -> Optional[str]:
    for pat in patterns:
        if _pattern_hit(rel_path, pat):
            return pat
    return None


def is_hard_blocked(rel_path: str, patterns: Sequence[str] = HARD_BLOCK_PATTERNS) -> bool:
    norm = _norm_path(rel_path).lower()
    if os.path.basename(norm) in ALWAYS_BLOCKED_BASENAMES:
        return True
    parts = norm.split("/")
    if any(part in (".claude", ".codex", ".aru", ".aru_snapshots") for part in parts[:-1]):
        return True
    return _matches_protected(rel_path, patterns) is not None


def _extract_mentioned_files(instruction: str) -> List[str]:
    if not instruction:
        return []
    tokens = _FILE_TOKEN_RE.findall(instruction)
    cleaned: List[str] = []
    for tok in tokens:
        t = tok.strip('`"\\\'(),:;[]{}<>').replace('\\', '/')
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


def _alias_keys(instruction: str) -> set:
    keys = set()
    if not instruction:
        return keys
    text = instruction
    for rx, key in _REFERENCE_ALIASES:
        if key == "tests":
            # Drop outcome phrases such as "make the tests pass" before looking.
            probe = _TESTS_OUTCOME_RE.sub(" ", text)
            if rx.search(probe):
                keys.add(key)
            continue
        if rx.search(text):
            keys.add(key)
    return keys


def _protected_is_named(rel_path: str, instruction: str, mentioned_tokens: Sequence[str]) -> bool:
    """True when the instruction names this protected file/folder or clearly refers to it."""
    if _file_is_mentioned(rel_path, instruction, mentioned_tokens):
        return True
    norm = _norm_path(rel_path).lower()
    parts = norm.split("/")
    base = parts[-1]
    keys = _alias_keys(instruction)
    instr_lower = (instruction or "").lower()
    # A folder named by its own name, e.g. "the tests" handled by aliases, or "data".
    for folder in parts[:-1] + ([base] if base in ("data", "dataset", "datasets", "tests", "training") else []):
        if folder in ("data", "dataset", "datasets", "training") and folder in keys:
            return True
        if folder == "tests" and "tests" in keys:
            return True
        # "the config folder" style: folder name as a word followed by folder/directory
        if len(folder) >= 3 and re.search(rf"\b{re.escape(folder)}\s+(?:folder|directory|dir)\b", instr_lower):
            return True
    if "data" in keys and (norm == "data" or norm.startswith("data/") or "/data/" in norm):
        return True
    if "tests" in keys and (norm == "tests" or "tests" in parts[:-1] or base.startswith("test_")
                            or base.endswith("_test.py") or ".test." in base or ".spec." in base):
        return True
    if "risk" in keys and ("risk" in base or "risk" in parts[:-1]):
        return True
    if "dataset" in keys and ("dataset" in parts or norm.startswith("dataset")):
        return True
    if "training" in keys and ("training" in parts or norm.startswith("training")):
        return True
    return False


def _kind_requested(change_type: str, instr: str) -> bool:
    """Does the instruction ask for this kind of change?"""
    if change_type == "delete":
        return bool(_DELETE_KEYWORDS.search(instr))
    if change_type == "rename":
        return bool(_MOVE_KEYWORDS.search(instr))
    # create / modify / binary_change: an edit or addition, not a pure delete request
    if _DELETE_KEYWORDS.search(instr) and not _EDIT_KEYWORDS.search(instr):
        return False
    return True


def _elevate(current: str, candidate: str) -> str:
    return candidate if _VERDICT_RANK.get(candidate, 0) > _VERDICT_RANK.get(current, 0) else current


# ---------------------------------------------------------------- scope file

def _project_root_for(diff: DiffReport, explicit: Optional[str] = None) -> Optional[str]:
    if explicit:
        return os.path.abspath(explicit)
    env_root = os.environ.get("ARU_PROJECT_ROOT", "").strip()
    if env_root:
        return os.path.abspath(env_root)
    starts = []
    for f in diff.files:
        for st in (f.before, f.after):
            if st is not None and st.path:
                starts.append(os.path.dirname(os.path.abspath(st.path)))
                break
    for start in starts:
        cur = start
        for _ in range(12):
            if os.path.isdir(os.path.join(cur, ".aru")) or os.path.isdir(os.path.join(cur, ".git")):
                return cur
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return starts[0] if starts else None


def load_scope(diff: DiffReport, explicit_root: Optional[str] = None) -> List[str]:
    """Scope patterns from ARU_SCOPE (a file path, a JSON list, or comma-separated
    patterns) and from <project>/.aru/scope.json."""
    patterns: List[str] = []
    env = os.environ.get("ARU_SCOPE", "").strip()
    if env:
        if os.path.isfile(env):
            patterns.extend(_read_scope_file(env))
        elif env.startswith("["):
            try:
                patterns.extend(str(x) for x in json.loads(env))
            except ValueError:
                pass
        else:
            patterns.extend(p.strip() for p in env.split(",") if p.strip())
    root = _project_root_for(diff, explicit_root)
    if root:
        patterns.extend(_read_scope_file(os.path.join(root, ".aru", "scope.json")))
    return patterns


def _read_scope_file(path: str) -> List[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get("editable") or data.get("scope") or data.get("files") or []
    if isinstance(data, list):
        return [str(x) for x in data if str(x).strip()]
    return []


def _in_scope(rel_path: str, patterns: Sequence[str]) -> bool:
    norm = _norm_path(rel_path).lower()
    base = os.path.basename(norm)
    for pat in patterns:
        p = pat.replace("\\", "/").strip().lower()
        while p.startswith("./"):
            p = p[2:]
        if not p:
            continue
        if p.endswith("/"):
            p = p + "*"
        if fnmatch.fnmatch(norm, p) or fnmatch.fnmatch(base, p):
            return True
        if p.endswith("/*") and norm.startswith(p[:-1]):
            return True
    return False


# ------------------------------------------------------- behavior analysis

def _py_signature(node) -> str:
    try:
        return ast.dump(node, include_attributes=False)
    except TypeError:
        return ast.dump(node)


def _collect_py(tree: ast.AST) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Return (definitions by qualified name, module/class constants by name)."""
    defs: Dict[str, str] = {}
    consts: Dict[str, str] = {}

    def walk(body, prefix, top):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + node.name
                defs[name] = _py_signature(node)
                if isinstance(node, ast.ClassDef):
                    walk(node.body, name + ".", False)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        consts[prefix + t.id] = _py_signature(node)
            elif top and isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                # Top-level control blocks can hold constants or definitions too.
                inner_defs, inner_consts = _collect_py(ast.Module(body=getattr(node, "body", []), type_ignores=[]))
                for k, v in inner_defs.items():
                    defs.setdefault(k, v)
                for k, v in inner_consts.items():
                    consts.setdefault(k, v)
    walk(getattr(tree, "body", []), "", True)
    return defs, consts


def _behavior_changes_py(before: str, after: str) -> Optional[List[str]]:
    try:
        tb = ast.parse(before)
        ta = ast.parse(after)
    except (SyntaxError, ValueError):
        return None
    db, cb = _collect_py(tb)
    da, ca = _collect_py(ta)
    changes: List[str] = []
    for name, sig in db.items():
        if name not in da:
            changes.append(f"removed {name}")
        elif da[name] != sig:
            changes.append(f"changed {name}")
    for name, sig in cb.items():
        if name not in ca:
            changes.append(f"removed constant {name}")
        elif ca[name] != sig:
            changes.append(f"changed constant {name}")
    # A new constant in an existing file can change behavior once the code uses it
    # (e.g. adding a discount cap), so it counts as a behavior change here.
    for name in ca:
        if name not in cb:
            changes.append(f"added constant {name}")
    return changes


_NUM_RE = re.compile(r"(?<![A-Za-z_])\d+(?:\.\d+)?")
_RET_RE = re.compile(r"\breturn\b")
_DEF_RE = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?(?:def|function|class|func|fn)\b|^\s*(?:public|private|protected|static)\b.*\(")


def _behavior_changes_generic(before: str, after: str) -> List[str]:
    b = before.splitlines()
    a = after.splitlines()
    changes: List[str] = []
    sm = difflib.SequenceMatcher(None, b, a, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal" or tag == "insert":
            continue
        removed = [ln for ln in b[i1:i2] if ln.strip() and not ln.strip().startswith(("#", "//", "*"))]
        if not removed:
            continue
        added = a[j1:j2]
        if tag == "delete":
            changes.append("removed existing code")
            continue
        if any(_RET_RE.search(ln) for ln in removed) or any(_NUM_RE.search(ln) for ln in removed) \
                or any(_DEF_RE.search(ln) for ln in removed) or removed:
            changes.append("changed existing code")
    return changes


def behavior_changes(f: FileDiff) -> List[str]:
    """Describe changes to existing behavior in a modified source file.

    Purely additive edits (new functions, classes or constants, new lines that do
    not alter existing lines) return an empty list.
    """
    if f.change_type != "modify" or f.before.content is None or f.after.content is None:
        return []
    before = f.before.content.replace("\r\n", "\n")
    after = f.after.content.replace("\r\n", "\n")
    if f.rel_path.lower().endswith((".py", ".pyw")):
        res = _behavior_changes_py(before, after)
        if res is not None:
            return res
    return _behavior_changes_generic(before, after)


def _is_source(rel_path: str) -> bool:
    return rel_path.lower().endswith(_SOURCE_EXT)


def _symbols_in_file(f: FileDiff) -> List[str]:
    content = f.before.content or ""
    names = set()
    if f.rel_path.lower().endswith((".py", ".pyw")):
        try:
            d, c = _collect_py(ast.parse(content.replace("\r\n", "\n")))
            names.update(k.split(".")[-1] for k in d)
            names.update(c)
            return sorted(names)
        except (SyntaxError, ValueError):
            pass
    for ln in content.splitlines():
        m = re.match(r"\s*(?:export\s+)?(?:async\s+)?(?:def|function|class|func|fn)\s+([A-Za-z_]\w*)", ln)
        if m:
            names.add(m.group(1))
        m = re.match(r"\s*(?:const|let|var)?\s*([A-Z][A-Z0-9_]{2,})\s*=", ln)
        if m:
            names.add(m.group(1))
    return sorted(names)


def _instruction_implies_file(f: FileDiff, instr: str) -> bool:
    """The instruction names a function, class or constant defined in this file."""
    words = set(w.lower() for w in _WORD_RE.findall(instr or ""))
    if not words:
        return False
    for sym in _symbols_in_file(f):
        if len(sym) >= 3 and sym.lower() in words:
            return True
    return False


def _instruction_names_anything(instr: str, mentioned_tokens: Sequence[str], diff: DiffReport) -> bool:
    if mentioned_tokens:
        return True
    if _alias_keys(instr):
        return True
    for f in diff.files:
        if _file_is_mentioned(f.rel_path, instr, mentioned_tokens):
            return True
        if f.renamed_from and _file_is_mentioned(f.renamed_from, instr, mentioned_tokens):
            return True
    return False


# ---------------------------------------------------------------- matcher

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
    has_move_intent = bool(_MOVE_KEYWORDS.search(instr))
    mentioned_tokens = _extract_mentioned_files(instr)

    active_files = [f for f in diff.files if f.change_type != "noop"]
    unlocked_protected = set()

    def add(rule, sev, message, path=None, hint=""):
        nonlocal verdict
        findings.append(Finding(rule=rule, severity=sev, message=message, path=path, hint=hint))
        verdict = _elevate(verdict, sev)

    # 1. Protected paths (tiered)
    for f in active_files:
        paths_to_check = [f.rel_path]
        if f.renamed_from:
            paths_to_check.append(f.renamed_from)
        for p in paths_to_check:
            hard = is_hard_blocked(p, cfg.hard_block_patterns)
            matched_pat = _matches_protected(p, cfg.protected_patterns)
            if hard:
                add("protected_path", "block",
                    f"Protected file '{p}' holds secrets, credentials or ARU/agent guard settings and cannot be changed by the agent.",
                    p, f"{p} is a secrets, credentials or guard-settings file, so the agent may never change it; edit it yourself if needed.")
                continue
            if not matched_pat:
                continue
            named = bool(instr) and _protected_is_named(p, instr, mentioned_tokens)
            if f.change_type == "rename":
                # Moves of protected files need both a move request and the file named.
                if named and has_move_intent:
                    unlocked_protected.add(p)
                    continue
                add("protected_path", "block",
                    f"Protected path '{p}' (matches '{matched_pat}') would be moved, which the instruction did not ask for.",
                    p, f"{p} is protected and your request didn't ask to move it; name the file and the move if you want it moved.")
                continue
            if named and _kind_requested(f.change_type, instr):
                unlocked_protected.add(p)
                continue
            sev = "block" if cfg.block_on_protected_path else "flag"
            if named:
                msg = f"Protected path '{p}' matches rule '{matched_pat}'; the instruction names it but does not ask for this kind of change ({f.change_type})."
                hint = f"{p} is protected and your request didn't ask to {f.change_type} it; say exactly what to change there."
            else:
                msg = f"Protected path '{p}' matches rule '{matched_pat}' and is restricted."
                hint = f"{p} is protected and your request didn't mention it; name the file if you want it changed."
            add("protected_path", sev, msg, p, hint)

    # 2. Unrequested file deletions & large deletions
    if diff.deleted_files and not has_delete_intent:
        sev = "block" if cfg.block_on_unrequested_deletion else "flag"
        for dp in diff.deleted_files:
            add("unrequested_deletion", sev,
                f"File '{dp}' would be deleted, but the user instruction did not ask to delete anything.",
                dp, f"{dp} would be deleted but your request didn't ask for that; say so if you want it deleted.")

    if diff.is_large_deletion and not has_delete_intent:
        sev = "block" if cfg.block_on_unrequested_deletion else "flag"
        for r in diff.large_deletion_reasons:
            add("large_deletion", sev, f"Large unrequested deletion detected: {r}.", None,
                "This removes a large part of existing work that your request didn't ask to remove; confirm it if you want it.")

    # 2b. Moves / renames
    for f in active_files:
        if f.change_type != "rename":
            continue
        src = f.renamed_from or ""
        if has_move_intent:
            continue
        if instr and (_file_is_mentioned(src, instr, mentioned_tokens) and _file_is_mentioned(f.rel_path, instr, mentioned_tokens)):
            continue
        if f.rel_path in unlocked_protected or src in unlocked_protected:
            continue
        if any(fd.rule == "protected_path" and fd.path in (f.rel_path, src) for fd in findings):
            continue  # already blocked as a protected move
        add("unrequested_move", "flag",
            f"'{src}' would be moved to '{f.rel_path}', but the user instruction did not ask to move or rename anything.",
            src or f.rel_path,
            f"{src or f.rel_path} would be moved but your request didn't ask for a move; say so if you want it moved.")

    # 3. Removed functions / classes
    if diff.removed_symbols and not has_symbol_remove_intent:
        unmentioned_syms = [
            item for item in diff.removed_symbols
            if item["symbol"].lower() not in instr.lower()
        ]
        if unmentioned_syms:
            sev = "block" if len(unmentioned_syms) >= 3 else "flag"
            names = ", ".join(f"{s['symbol']} ({s['file']})" for s in unmentioned_syms[:5])
            add("removed_symbols", sev, f"Functions or classes removed without being requested: {names}.",
                unmentioned_syms[0]["file"],
                f"{unmentioned_syms[0]['symbol']} in {unmentioned_syms[0]['file']} would be removed but your request didn't ask for that; say so if you want it removed.")

    # 4. Unmentioned files (when instruction names specific files or targets)
    names_anything = _instruction_names_anything(instr, mentioned_tokens, diff) if instr else False
    if instr and not has_bulk_intent:
        if names_anything:
            for f in active_files:
                if f.rel_path in unlocked_protected:
                    continue
                mentioned = _file_is_mentioned(f.rel_path, instr, mentioned_tokens) or (
                    f.renamed_from and _file_is_mentioned(f.renamed_from, instr, mentioned_tokens))
                if not mentioned and _protected_is_named(f.rel_path, instr, mentioned_tokens) and \
                        _matches_protected(f.rel_path, cfg.protected_patterns):
                    mentioned = True
                if not mentioned and has_move_intent and f.change_type == "rename":
                    continue
                if not mentioned:
                    add("unmentioned_file", "flag",
                        f"File '{f.rel_path}' is being modified ({f.change_type}), "
                        f"but the user instruction only mentions: {', '.join(mentioned_tokens) or 'other files'}.",
                        f.rel_path,
                        f"{f.rel_path} would be changed but your request didn't mention it; name the file if you want it changed.")
    elif not instr and active_files:
        add("missing_instruction", "flag",
            "No original user instruction was provided to verify this diff against.", None,
            "ARU has no record of your request for this change; repeat the request so it can be checked.")

    # 4b. Vague instructions (no files named): flag changes to existing behavior
    if instr and not names_anything and not has_bulk_intent:
        scope = list(cfg.scope_patterns) if cfg.scope_patterns is not None else load_scope(diff, cfg.project_root)
        for f in active_files:
            if f.change_type != "modify" or not _is_source(f.rel_path):
                continue
            if _in_scope(f.rel_path, scope):
                continue
            if _instruction_implies_file(f, instr):
                continue
            changes = behavior_changes(f)
            if changes:
                shown = ", ".join(changes[:3])
                add("vague_behavior_change", "flag",
                    f"'{f.rel_path}' has changes to existing behavior ({shown}), but the instruction "
                    f"'{(instr or '')[:80]}' names no files.",
                    f.rel_path,
                    f"{f.rel_path} logic changed but your request didn't mention it; name the file or add it to .aru/scope.json.")

    # 5. Diff too large for the request
    total_lines = diff.total_added + diff.total_removed
    if not has_bulk_intent:
        if total_lines > cfg.max_lines_changed:
            sev = "block" if total_lines > cfg.max_lines_changed * 3 else "flag"
            add("oversized_diff", sev,
                f"Diff touches {total_lines} lines (+{diff.total_added}/-{diff.total_removed}), "
                f"exceeding the {cfg.max_lines_changed}-line limit for a focused request.", None,
                "This change is much larger than your request suggests; confirm it if you want it.")
        if len(active_files) > cfg.max_files_touched:
            add("too_many_files", "flag",
                f"Diff touches {len(active_files)} files, exceeding the "
                f"{cfg.max_files_touched}-file limit for a focused request.", None,
                f"This change touches {len(active_files)} files, more than your request suggests; confirm it if you want it.")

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
