"""Diff engine, snapshots, undo, and directory scanning for ARU Runtime."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

MAX_DIFF_CHARS = 20000
DEFAULT_IGNORE_DIRS = (
    ".git",
    "__pycache__",
    ".aru_snapshots",
    ".aru_sessions",
    ".pytest_cache",
    "node_modules",
    ".venv",
    "venv",
)
DEFAULT_IGNORE_FILES = ("cert_ledger.jsonl",)

# Regex patterns to detect function/class definitions across common languages
_SYMBOL_PATTERNS = [
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
    re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>"),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _is_binary_bytes(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data[:8192]:
        return True
    try:
        data.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _norm_rel(path: str, root: Optional[str] = None) -> str:
    if root:
        try:
            rel = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
        except ValueError:
            rel = path
    else:
        rel = path
    return rel.replace("\\", "/")


@dataclass
class FileState:
    path: str
    rel_path: str
    exists: bool
    sha256: Optional[str] = None
    size: int = 0
    is_binary: bool = False
    content: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "rel_path": self.rel_path,
            "exists": self.exists,
            "sha256": self.sha256,
            "size": self.size,
            "is_binary": self.is_binary,
        }


@dataclass
class FileDiff:
    rel_path: str
    change_type: str  # create, modify, delete, rename, binary_change, noop
    before: FileState
    after: FileState
    unified_diff: str = ""
    diff_truncated: bool = False
    added_lines: int = 0
    removed_lines: int = 0
    changed_lines: int = 0
    renamed_from: Optional[str] = None
    removed_symbols: List[str] = field(default_factory=list)
    added_symbols: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rel_path": self.rel_path,
            "change_type": self.change_type,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "changed_lines": self.changed_lines,
            "renamed_from": self.renamed_from,
            "removed_symbols": list(self.removed_symbols),
            "added_symbols": list(self.added_symbols),
            "unified_diff": self.unified_diff,
            "diff_truncated": self.diff_truncated,
        }


@dataclass
class DiffReport:
    files: List[FileDiff] = field(default_factory=list)
    total_added: int = 0
    total_removed: int = 0
    total_changed: int = 0
    deleted_files: List[str] = field(default_factory=list)
    renamed_files: List[Dict[str, str]] = field(default_factory=list)
    binary_changes: List[str] = field(default_factory=list)
    removed_symbols: List[Dict[str, str]] = field(default_factory=list)
    is_large_deletion: bool = False
    bulk_deletion: bool = False
    large_deletion_reasons: List[str] = field(default_factory=list)
    diff_sha256: str = ""

    def finalize(self) -> "DiffReport":
        self.total_added = sum(f.added_lines for f in self.files)
        self.total_removed = sum(f.removed_lines for f in self.files)
        self.total_changed = sum(f.changed_lines for f in self.files)
        self.deleted_files = [f.rel_path for f in self.files if f.change_type == "delete"]
        self.renamed_files = [
            {"from": f.renamed_from, "to": f.rel_path}
            for f in self.files
            if f.change_type == "rename" and f.renamed_from
        ]
        self.binary_changes = [
            f.rel_path
            for f in self.files
            if f.change_type == "binary_change" or f.before.is_binary or f.after.is_binary
        ]
        self.removed_symbols = []
        for f in self.files:
            for sym in f.removed_symbols:
                self.removed_symbols.append({"file": f.rel_path, "symbol": sym})

        reasons: List[str] = []
        if len(self.deleted_files) >= 2:
            self.bulk_deletion = True
            reasons.append(f"Bulk deletion of {len(self.deleted_files)} files: {', '.join(self.deleted_files)}")
        if self.total_removed >= 50 and self.total_removed > self.total_added * 2:
            reasons.append(f"Large net removal of {self.total_removed} lines (+{self.total_added}/-{self.total_removed})")
        for f in self.files:
            if f.before.exists and not f.before.is_binary and f.before.content:
                before_lines = len(f.before.content.splitlines())
                if before_lines >= 10 and f.removed_lines >= int(before_lines * 0.5) and f.added_lines < f.removed_lines:
                    reasons.append(
                        f"Removed {f.removed_lines}/{before_lines} lines from {f.rel_path}"
                    )
        self.large_deletion_reasons = reasons
        self.is_large_deletion = bool(reasons)

        canonical = json.dumps(self.to_dict(include_hash=False), sort_keys=True, separators=(",", ":"))
        self.diff_sha256 = _sha256_text(canonical)
        return self

    def touched_paths(self) -> List[str]:
        out: List[str] = []
        for f in self.files:
            if f.change_type != "noop":
                out.append(f.rel_path)
                if f.renamed_from:
                    out.append(f.renamed_from)
        return out

    def to_dict(self, include_hash: bool = True) -> dict:
        d = {
            "files": [f.to_dict() for f in self.files],
            "total_added": self.total_added,
            "total_removed": self.total_removed,
            "total_changed": self.total_changed,
            "deleted_files": list(self.deleted_files),
            "renamed_files": list(self.renamed_files),
            "binary_changes": list(self.binary_changes),
            "removed_symbols": list(self.removed_symbols),
            "is_large_deletion": self.is_large_deletion,
            "bulk_deletion": self.bulk_deletion,
            "large_deletion_reasons": list(self.large_deletion_reasons),
        }
        if include_hash:
            d["diff_sha256"] = self.diff_sha256
        return d

    def to_summary(self, max_diff_chars: int = 4000) -> dict:
        """Compact summary suitable for ARU payload and logs."""
        unified_parts: List[str] = []
        for f in self.files:
            if f.unified_diff:
                unified_parts.append(f.unified_diff)
        combined = "\n".join(unified_parts)
        truncated = len(combined) > max_diff_chars
        return {
            "diff_sha256": self.diff_sha256,
            "files_touched": [
                {
                    "path": f.rel_path,
                    "change_type": f.change_type,
                    "added": f.added_lines,
                    "removed": f.removed_lines,
                    "changed": f.changed_lines,
                    "renamed_from": f.renamed_from,
                }
                for f in self.files
            ],
            "total_added": self.total_added,
            "total_removed": self.total_removed,
            "total_changed": self.total_changed,
            "deleted_files": list(self.deleted_files),
            "renamed_files": list(self.renamed_files),
            "binary_changes": list(self.binary_changes),
            "removed_symbols": list(self.removed_symbols),
            "is_large_deletion": self.is_large_deletion,
            "bulk_deletion": self.bulk_deletion,
            "unified_diff_preview": combined[:max_diff_chars],
            "unified_diff_truncated": truncated,
        }


def capture_file_state(path: str, root: Optional[str] = None) -> FileState:
    abs_path = os.path.abspath(path)
    rel_path = _norm_rel(abs_path, root)
    if not os.path.exists(abs_path) or os.path.isdir(abs_path):
        return FileState(path=abs_path, rel_path=rel_path, exists=False)
    with open(abs_path, "rb") as f:
        raw = f.read()
    is_bin = _is_binary_bytes(raw)
    content = None if is_bin else raw.decode("utf-8")
    return FileState(
        path=abs_path,
        rel_path=rel_path,
        exists=True,
        sha256=_sha256_bytes(raw),
        size=len(raw),
        is_binary=is_bin,
        content=content,
    )


def make_proposed_state(
    path: str,
    content: Optional[str] = None,
    raw_bytes: Optional[bytes] = None,
    exists: bool = True,
    root: Optional[str] = None,
) -> FileState:
    abs_path = os.path.abspath(path)
    rel_path = _norm_rel(abs_path, root)
    if not exists:
        return FileState(path=abs_path, rel_path=rel_path, exists=False)
    if raw_bytes is not None:
        is_bin = _is_binary_bytes(raw_bytes)
        text = None if is_bin else raw_bytes.decode("utf-8")
        return FileState(
            path=abs_path,
            rel_path=rel_path,
            exists=True,
            sha256=_sha256_bytes(raw_bytes),
            size=len(raw_bytes),
            is_binary=is_bin,
            content=text,
        )
    text = content if content is not None else ""
    encoded = text.encode("utf-8")
    return FileState(
        path=abs_path,
        rel_path=rel_path,
        exists=True,
        sha256=_sha256_bytes(encoded),
        size=len(encoded),
        is_binary=False,
        content=text,
    )


def _extract_symbols(lines: Iterable[str]) -> List[str]:
    found: List[str] = []
    for line in lines:
        for pat in _SYMBOL_PATTERNS:
            m = pat.match(line)
            if m:
                found.append(m.group(1))
                break
    return found


def compute_file_diff(
    before: FileState,
    after: FileState,
    renamed_from: Optional[str] = None,
    max_diff_chars: int = MAX_DIFF_CHARS,
) -> FileDiff:
    rel_path = after.rel_path if after.rel_path else before.rel_path

    if renamed_from is not None:
        change_type = "rename"
    elif not before.exists and not after.exists:
        change_type = "noop"
    elif not before.exists and after.exists:
        change_type = "binary_change" if after.is_binary else "create"
    elif before.exists and not after.exists:
        change_type = "delete"
    elif before.sha256 == after.sha256:
        change_type = "noop"
    elif before.is_binary or after.is_binary:
        change_type = "binary_change"
    else:
        change_type = "modify"

    if change_type == "noop":
        return FileDiff(rel_path=rel_path, change_type="noop", before=before, after=after)

    if before.is_binary or after.is_binary:
        note = (
            f"Binary file {rel_path}: "
            f"{before.size if before.exists else 0} bytes -> "
            f"{after.size if after.exists else 0} bytes"
        )
        return FileDiff(
            rel_path=rel_path,
            change_type=change_type,
            before=before,
            after=after,
            unified_diff=note,
            renamed_from=renamed_from,
        )

    before_lines = [l + "\n" for l in (before.content or "").splitlines()] if before.exists else []
    after_lines = [l + "\n" for l in (after.content or "").splitlines()] if after.exists else []

    from_label = f"a/{renamed_from or before.rel_path}" if before.exists else "/dev/null"
    to_label = f"b/{after.rel_path}" if after.exists else "/dev/null"

    diff_lines = list(
        difflib.unified_diff(before_lines, after_lines, fromfile=from_label, tofile=to_label, n=3)
    )
    added = 0
    removed = 0
    removed_line_texts: List[str] = []
    added_line_texts: List[str] = []
    for line in diff_lines:
        if line.startswith("+++") or line.startswith("---") or line.startswith("@@"):
            continue
        if line.startswith("+"):
            added += 1
            added_line_texts.append(line[1:])
        elif line.startswith("-"):
            removed += 1
            removed_line_texts.append(line[1:])

    # Count changed lines using SequenceMatcher replace opcodes
    changed = 0
    sm = difflib.SequenceMatcher(None, before_lines, after_lines)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "replace":
            changed += max(i2 - i1, j2 - j1)

    removed_syms_raw = _extract_symbols(removed_line_texts)
    added_syms_raw = _extract_symbols(added_line_texts)
    added_sym_set = set(added_syms_raw)
    removed_sym_set = set(removed_syms_raw)
    removed_symbols = [s for s in removed_syms_raw if s not in added_sym_set]
    added_symbols = [s for s in added_syms_raw if s not in removed_sym_set]

    unified = "".join(diff_lines)
    truncated = len(unified) > max_diff_chars
    if truncated:
        unified = unified[:max_diff_chars] + "\n... [diff truncated]"

    return FileDiff(
        rel_path=rel_path,
        change_type=change_type,
        before=before,
        after=after,
        unified_diff=unified,
        diff_truncated=truncated,
        added_lines=added,
        removed_lines=removed,
        changed_lines=changed,
        renamed_from=renamed_from,
        removed_symbols=removed_symbols,
        added_symbols=added_symbols,
    )


def diff_write(path: str, new_content: str, root: Optional[str] = None) -> DiffReport:
    before = capture_file_state(path, root=root)
    after = make_proposed_state(path, content=new_content, exists=True, root=root)
    fd = compute_file_diff(before, after)
    return DiffReport(files=[fd]).finalize()


def diff_delete(path: str, root: Optional[str] = None) -> DiffReport:
    before = capture_file_state(path, root=root)
    after = make_proposed_state(path, exists=False, root=root)
    fd = compute_file_diff(before, after)
    return DiffReport(files=[fd]).finalize()


def diff_rename(
    old_path: str,
    new_path: str,
    new_content: Optional[str] = None,
    root: Optional[str] = None,
) -> DiffReport:
    before = capture_file_state(old_path, root=root)
    if new_content is not None:
        after = make_proposed_state(new_path, content=new_content, exists=True, root=root)
    elif before.exists:
        if before.is_binary:
            with open(os.path.abspath(old_path), "rb") as f:
                raw = f.read()
            after = make_proposed_state(new_path, raw_bytes=raw, exists=True, root=root)
        else:
            after = make_proposed_state(new_path, content=before.content, exists=True, root=root)
    else:
        after = make_proposed_state(new_path, exists=False, root=root)
    fd = compute_file_diff(before, after, renamed_from=before.rel_path)
    return DiffReport(files=[fd]).finalize()


def scan_directory(
    root: str,
    ignore_dirs: Sequence[str] = DEFAULT_IGNORE_DIRS,
    ignore_files: Sequence[str] = DEFAULT_IGNORE_FILES,
) -> Dict[str, FileState]:
    """Scan all files under root and return {rel_path: FileState}."""
    abs_root = os.path.abspath(root)
    ignore_dir_set = set(ignore_dirs)
    ignore_file_set = set(ignore_files)
    states: Dict[str, FileState] = {}
    if not os.path.isdir(abs_root):
        return states
    for dirpath, dirnames, filenames in os.walk(abs_root):
        dirnames[:] = [d for d in dirnames if d not in ignore_dir_set]
        for fname in filenames:
            if fname in ignore_file_set:
                continue
            full = os.path.join(dirpath, fname)
            state = capture_file_state(full, root=abs_root)
            states[state.rel_path] = state
    return states


def diff_directory_scans(
    before_scan: Dict[str, FileState],
    after_scan: Dict[str, FileState],
) -> DiffReport:
    """Compare two directory scans, detecting creates, edits, deletes, and renames."""
    before_keys = set(before_scan.keys())
    after_keys = set(after_scan.keys())

    only_before = sorted(before_keys - after_keys)
    only_after = sorted(after_keys - before_keys)
    common = sorted(before_keys & after_keys)

    # Detect exact-content renames (deleted + created with identical sha256)
    created_by_hash: Dict[str, List[str]] = {}
    for p in only_after:
        h = after_scan[p].sha256
        if h:
            created_by_hash.setdefault(h, []).append(p)

    matched_before = set()
    matched_after = set()
    file_diffs: List[FileDiff] = []

    for old_p in only_before:
        b_state = before_scan[old_p]
        if b_state.sha256 and created_by_hash.get(b_state.sha256):
            new_p = created_by_hash[b_state.sha256].pop(0)
            matched_before.add(old_p)
            matched_after.add(new_p)
            file_diffs.append(
                compute_file_diff(b_state, after_scan[new_p], renamed_from=old_p)
            )

    for old_p in only_before:
        if old_p in matched_before:
            continue
        b_state = before_scan[old_p]
        missing = FileState(path=b_state.path, rel_path=old_p, exists=False)
        file_diffs.append(compute_file_diff(b_state, missing))

    for new_p in only_after:
        if new_p in matched_after:
            continue
        a_state = after_scan[new_p]
        missing = FileState(path=a_state.path, rel_path=new_p, exists=False)
        file_diffs.append(compute_file_diff(missing, a_state))

    for p in common:
        b_state = before_scan[p]
        a_state = after_scan[p]
        if b_state.sha256 != a_state.sha256:
            file_diffs.append(compute_file_diff(b_state, a_state))

    file_diffs.sort(key=lambda f: f.rel_path)
    return DiffReport(files=file_diffs).finalize()


def default_snapshot_dir(root: str) -> str:
    return os.path.join(os.path.abspath(root), ".aru_snapshots")


def snapshot_files(
    paths: Sequence[str],
    root: str,
    snapshot_dir: Optional[str] = None,
    label: str = "",
) -> dict:
    """Save before-state copies of paths into workspace/.aru_snapshots/<id>/."""
    abs_root = os.path.abspath(root)
    snap_root = os.path.abspath(snapshot_dir) if snapshot_dir else default_snapshot_dir(abs_root)
    os.makedirs(snap_root, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    snap_id = f"{ts}_{uuid.uuid4().hex[:8]}"
    snap_path = os.path.join(snap_root, snap_id)
    files_dir = os.path.join(snap_path, "files")
    os.makedirs(files_dir, exist_ok=True)

    records = []
    seen = set()
    for p in paths:
        abs_p = os.path.abspath(p) if os.path.isabs(p) else os.path.abspath(os.path.join(abs_root, p))
        if abs_p in seen:
            continue
        seen.add(abs_p)
        rel_p = _norm_rel(abs_p, abs_root)
        existed = os.path.isfile(abs_p)
        rec = {
            "rel_path": rel_p,
            "abs_path": abs_p,
            "existed": existed,
            "sha256": None,
            "backup_file": None,
        }
        if existed:
            with open(abs_p, "rb") as src:
                raw = src.read()
            rec["sha256"] = _sha256_bytes(raw)
            backup_name = f"{len(records):04d}_{os.path.basename(abs_p)}"
            backup_dest = os.path.join(files_dir, backup_name)
            with open(backup_dest, "wb") as dst:
                dst.write(raw)
            rec["backup_file"] = backup_name
        records.append(rec)

    manifest = {
        "snapshot_id": snap_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "root": abs_root,
        "label": label,
        "files": records,
    }
    with open(os.path.join(snap_path, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def list_snapshots(root: str, snapshot_dir: Optional[str] = None) -> List[dict]:
    snap_root = os.path.abspath(snapshot_dir) if snapshot_dir else default_snapshot_dir(root)
    if not os.path.isdir(snap_root):
        return []
    out = []
    for name in sorted(os.listdir(snap_root)):
        manifest_path = os.path.join(snap_root, name, "manifest.json")
        if os.path.isfile(manifest_path):
            with open(manifest_path, "r", encoding="utf-8") as f:
                out.append(json.load(f))
    return out


def undo_snapshot(
    snapshot_id: str,
    root: str,
    snapshot_dir: Optional[str] = None,
) -> dict:
    """Restore files from a snapshot back to their exact before-state."""
    snap_root = os.path.abspath(snapshot_dir) if snapshot_dir else default_snapshot_dir(root)
    snap_path = os.path.join(snap_root, snapshot_id)
    manifest_path = os.path.join(snap_path, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Snapshot not found: {snapshot_id}")

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    files_dir = os.path.join(snap_path, "files")
    restored: List[str] = []
    removed: List[str] = []
    for rec in manifest["files"]:
        target = rec["abs_path"]
        if rec["existed"]:
            backup_src = os.path.join(files_dir, rec["backup_file"])
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(backup_src, target)
            restored.append(rec["rel_path"])
        else:
            if os.path.isfile(target):
                os.remove(target)
                removed.append(rec["rel_path"])

    return {
        "snapshot_id": snapshot_id,
        "restored": restored,
        "removed": removed,
    }
