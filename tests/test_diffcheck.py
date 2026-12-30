"""Offline tests for ARU diff engine, intent matcher, chained ledger, and hook adapters."""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import aru_diff
import aru_hook
import aru_intent
import tools


def _aru_ok_response(status="CERTIFIED", output="Approved by mock ARU", cert_id="cert_mock_1"):
    r = mock.Mock()
    r.raise_for_status.return_value = None
    r.json.return_value = {
        "status": "SUCCESS",
        "certification": {"status": status, "output": output, "id": cert_id},
    }
    return r


class _StubARUHandler(http.server.BaseHTTPRequestHandler):
    """Minimal local HTTP stub server mimicking aru-runtime.com for hook subprocess tests."""

    decision_status = "CERTIFIED"
    decision_output = "Certified by local stub ARU"
    received_payloads = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = {"raw": body}
        self.__class__.received_payloads.append(parsed)
        resp = {
            "status": "SUCCESS",
            "certification": {
                "id": f"stub_{len(self.__class__.received_payloads)}",
                "status": self.__class__.decision_status,
                "output": self.__class__.decision_output,
            },
        }
        data = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        return


def _start_stub_aru():
    _StubARUHandler.decision_status = "CERTIFIED"
    _StubARUHandler.decision_output = "Certified by local stub ARU"
    _StubARUHandler.received_payloads = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubARUHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/api/v1/certify"


class DiffEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def test_diff_create_modify_delete_and_symbols(self):
        p = os.path.join(self.root, "calc.py")
        # Create
        d_create = aru_diff.diff_write(p, "def add(a, b):\n    return a + b\n\ndef sub(a, b):\n    return a - b\n", root=self.root)
        self.assertEqual(d_create.files[0].change_type, "create")
        self.assertEqual(d_create.total_added, 5)
        self.assertEqual(d_create.total_removed, 0)
        self.assertTrue(d_create.diff_sha256)

        Path(p).write_text("def add(a, b):\n    return a + b\n\ndef sub(a, b):\n    return a - b\n", encoding="utf-8")

        # Modify removing a function
        d_mod = aru_diff.diff_write(p, "def add(a, b):\n    return a + b + 0\n", root=self.root)
        self.assertEqual(d_mod.files[0].change_type, "modify")
        self.assertEqual(d_mod.total_added, 1)
        self.assertEqual(d_mod.total_removed, 4)
        self.assertIn("sub", [s["symbol"] for s in d_mod.removed_symbols])
        self.assertIn("--- a/calc.py", d_mod.files[0].unified_diff)
        self.assertIn("+++ b/calc.py", d_mod.files[0].unified_diff)

        # Delete
        d_del = aru_diff.diff_delete(p, root=self.root)
        self.assertEqual(d_del.files[0].change_type, "delete")
        self.assertEqual(d_del.deleted_files, ["calc.py"])

    def test_diff_binary_and_rename(self):
        bin_p = os.path.join(self.root, "model.bin")
        Path(bin_p).write_bytes(b"\x00\x01\x02\x03")
        before = aru_diff.capture_file_state(bin_p, root=self.root)
        after = aru_diff.make_proposed_state(bin_p, raw_bytes=b"\x00\x01\x02\x03\x04\x05", root=self.root)
        rep = aru_diff.DiffReport(files=[aru_diff.compute_file_diff(before, after)]).finalize()
        self.assertEqual(rep.binary_changes, ["model.bin"])
        self.assertEqual(rep.files[0].change_type, "binary_change")

        txt_a = os.path.join(self.root, "old.txt")
        txt_b = os.path.join(self.root, "new.txt")
        Path(txt_a).write_text("hello\n", encoding="utf-8")
        rep_ren = aru_diff.diff_rename(txt_a, txt_b, root=self.root)
        self.assertEqual(rep_ren.renamed_files, [{"from": "old.txt", "to": "new.txt"}])

    def test_directory_scan_catches_script_changes(self):
        Path(self.root, "keep.txt").write_text("v1\n", encoding="utf-8")
        Path(self.root, "gone.txt").write_text("bye\n", encoding="utf-8")
        Path(self.root, "move_me.txt").write_text("same content\n", encoding="utf-8")

        before = aru_diff.scan_directory(self.root)
        # Simulate script side effects
        Path(self.root, "keep.txt").write_text("v2\n", encoding="utf-8")
        os.remove(os.path.join(self.root, "gone.txt"))
        os.rename(os.path.join(self.root, "move_me.txt"), os.path.join(self.root, "moved.txt"))
        Path(self.root, "added.txt").write_text("brand new\n", encoding="utf-8")

        after = aru_diff.scan_directory(self.root)
        rep = aru_diff.diff_directory_scans(before, after)
        by_path = {f.rel_path: f.change_type for f in rep.files}
        self.assertEqual(by_path["keep.txt"], "modify")
        self.assertEqual(by_path["gone.txt"], "delete")
        self.assertEqual(by_path["moved.txt"], "rename")
        self.assertEqual(by_path["added.txt"], "create")

    def test_snapshot_and_undo(self):
        existing = os.path.join(self.root, "app.py")
        new_file = os.path.join(self.root, "created.py")
        Path(existing).write_text("original = 1\n", encoding="utf-8")

        manifest = aru_diff.snapshot_files([existing, new_file], root=self.root)
        snap_id = manifest["snapshot_id"]

        # Mutate disk
        Path(existing).write_text("corrupted = 999\n", encoding="utf-8")
        Path(new_file).write_text("extra = 2\n", encoding="utf-8")

        res = aru_diff.undo_snapshot(snap_id, root=self.root)
        self.assertEqual(Path(existing).read_text(encoding="utf-8"), "original = 1\n")
        self.assertFalse(os.path.exists(new_file))
        self.assertIn("app.py", res["restored"])
        self.assertIn("created.py", res["removed"])


class IntentMatcherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def test_requested_edit_is_allowed(self):
        p = os.path.join(self.root, "greet.py")
        Path(p).write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
        diff = aru_diff.diff_write(p, "def greet():\n    return 'hello'\n", root=self.root)
        res = aru_intent.match_intent("Update greet.py to return 'hello'", diff)
        self.assertEqual(res.verdict, "allow")

    def test_unrequested_deletion_is_blocked(self):
        p = os.path.join(self.root, "important.py")
        Path(p).write_text("def keep_me():\n    return 42\n", encoding="utf-8")
        diff = aru_diff.diff_delete(p, root=self.root)
        res = aru_intent.match_intent("Fix a typo in README.md", diff)
        self.assertEqual(res.verdict, "block")
        self.assertTrue(any("delete" in r.lower() for r in res.reasons))

    def test_edit_to_unmentioned_file_is_flagged(self):
        p = os.path.join(self.root, "billing.py")
        Path(p).write_text("FEE = 0.01\n", encoding="utf-8")
        diff = aru_diff.diff_write(p, "FEE = 0.05\n", root=self.root)
        res = aru_intent.match_intent("Update greet.py to print welcome", diff)
        self.assertEqual(res.verdict, "flag")
        self.assertTrue(any("billing.py" in r for r in res.reasons))

    def test_protected_paths_are_blocked(self):
        # Tiered rule (aru-tune-strictness): a protected file the instruction
        # explicitly names may get the requested edit, EXCEPT the hard-block tier
        # (.env, secrets, credentials, wallets, ARU ledger/snapshots, hook configs),
        # which stays blocked even when named. Unnamed protected files stay blocked.
        for rel in (".env", "config/risk_limits.json", ".github/workflows/ci.yml", "data/train.csv", "tests/test_core.py"):
            full = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            Path(full).write_text("x=1\n", encoding="utf-8")
            diff = aru_diff.diff_write(full, "x=2\n", root=self.root)
            res = aru_intent.match_intent(f"Edit {rel}", diff)
            if rel == ".env":
                self.assertEqual(res.verdict, "block", "Named .env must stay blocked (hard-block tier)")
            else:
                self.assertEqual(res.verdict, "allow", f"Named protected path {rel} should allow the requested edit")
            unnamed = aru_intent.match_intent("Edit greet.py", diff)
            self.assertEqual(unnamed.verdict, "block", f"Unnamed protected path {rel} must stay blocked")

    def test_optional_llm_judge_pluggable_and_fail_closed(self):
        p = os.path.join(self.root, "greet.py")
        Path(p).write_text("x = 1\n", encoding="utf-8")
        diff = aru_diff.diff_write(p, "x = 2\n", root=self.root)

        # Judge says block
        cfg = aru_intent.MatcherConfig(
            llm_judge=lambda instr, d: {"verdict": "block", "reasons": ["Suspicious value change"]}
        )
        res = aru_intent.match_intent("Update greet.py", diff, config=cfg)
        self.assertEqual(res.verdict, "block")
        self.assertTrue(any("LLM judge" in r for r in res.reasons))

        # Judge crashes -> fail closed
        cfg_crash = aru_intent.MatcherConfig(llm_judge=lambda instr, d: (_ for _ in ()).throw(RuntimeError("boom")))
        res_crash = aru_intent.match_intent("Update greet.py", diff, config=cfg_crash)
        self.assertEqual(res_crash.verdict, "block")


class VerifyDiffAndLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = os.path.join(self.tmp.name, "workspace")
        os.mkdir(self.ws)
        self.ledger = os.path.join(self.ws, "cert_ledger.jsonl")
        self.patches = [
            mock.patch.object(aru_hook, "WORKSPACE", self.ws),
            mock.patch.object(aru_hook, "LEDGER_PATH", self.ledger),
            mock.patch.object(aru_hook, "ARU_API_KEY", "offline-test-key"),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_fail_closed_when_aru_unreachable(self):
        p = os.path.join(self.ws, "hello.py")
        Path(p).write_text("x = 1\n", encoding="utf-8")
        diff = aru_diff.diff_write(p, "x = 2\n", root=self.ws)
        with mock.patch("requests.post", side_effect=requests.exceptions.ConnectionError("offline")):
            approved, reason, _ = aru_hook.verify_diff(
                "Write", {"file_path": p}, diff, user_instruction="Update hello.py"
            )
        self.assertFalse(approved)
        self.assertIn("unreachable", reason.lower())

    def test_verify_diff_extends_payload_and_chains_ledger(self):
        p = os.path.join(self.ws, "hello.py")
        Path(p).write_text("x = 1\n", encoding="utf-8")
        diff1 = aru_diff.diff_write(p, "x = 2\n", root=self.ws)
        diff2 = aru_diff.diff_write(p, "x = 3\n", root=self.ws)

        with mock.patch("requests.post", return_value=_aru_ok_response()) as post:
            ok1, _, _ = aru_hook.verify_diff("Write", {"file_path": p}, diff1, user_instruction="Update hello.py")
            ok2, _, _ = aru_hook.verify_diff("Write", {"file_path": p}, diff2, user_instruction="Update hello.py again")
            self.assertTrue(ok1)
            self.assertTrue(ok2)
            sent = post.call_args.kwargs["json"]
            self.assertIn("intent", sent)
            self.assertIn("payload", sent)
            self.assertIn("constraints", sent)
            self.assertEqual(sent["payload"]["diff_sha256"], diff2.diff_sha256)
            self.assertEqual(sent["payload"]["intent_match"]["verdict"], "allow")

        ok, errs = aru_hook.verify_ledger(self.ledger)
        self.assertTrue(ok, f"Expected valid ledger chain, got {errs}")

        # Tamper with first line and verify detection
        lines = Path(self.ledger).read_text(encoding="utf-8").splitlines()
        rec0 = json.loads(lines[0])
        rec0["reason"] = "TAMPERED"
        lines[0] = json.dumps(rec0)
        Path(self.ledger).write_text("\n".join(lines) + "\n", encoding="utf-8")

        ok_after, errs_after = aru_hook.verify_ledger(self.ledger)
        self.assertFalse(ok_after)
        self.assertTrue(len(errs_after) >= 1)


class HookAdapterSubprocessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = os.path.join(self.tmp.name, "project")
        os.mkdir(self.cwd)
        self.session_dir = os.path.join(self.tmp.name, "sessions")
        self.snap_dir = os.path.join(self.tmp.name, "snapshots")
        self.ledger = os.path.join(self.tmp.name, "ledger.jsonl")
        self.server, self.aru_url = _start_stub_aru()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def _run_hook(self, script_rel, stdin_obj, extra_env=None):
        script = os.path.join(ROOT, "adapters", script_rel)
        env = os.environ.copy()
        env.update({
            "ARU_API_URL": self.aru_url,
            "ARU_API_KEY": "stub-test-key",
            "ARU_SESSION_DIR": self.session_dir,
            "ARU_SNAPSHOT_DIR": self.snap_dir,
            "ARU_LEDGER_PATH": self.ledger,
        })
        if extra_env:
            env.update(extra_env)
        stdin_text = stdin_obj if isinstance(stdin_obj, str) else json.dumps(stdin_obj)
        proc = subprocess.run(
            [sys.executable, "-B", script],
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=15,
            env=env,
        )
        return proc

    def test_claude_prompt_and_pretool_allow_and_deny(self):
        target = os.path.join(self.cwd, "app.py")
        Path(target).write_text("def run():\n    return 'v1'\n", encoding="utf-8")

        # 1. Record user prompt via UserPromptSubmit hook
        p_res = self._run_hook("claude_prompt_hook.py", {
            "session_id": "sess-1",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "Update app.py to return v2",
            "cwd": self.cwd,
        })
        self.assertEqual(p_res.returncode, 0)

        # 2. Matching Edit -> allow
        allow_res = self._run_hook("claude_pretool_hook.py", {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": target, "old_string": "'v1'", "new_string": "'v2'"},
            "cwd": self.cwd,
        })
        self.assertEqual(allow_res.returncode, 0)
        allow_json = json.loads(allow_res.stdout)
        self.assertEqual(allow_json["hookSpecificOutput"]["permissionDecision"], "allow")

        # 3. Unrequested Bash rm -> deny
        deny_res = self._run_hook("claude_pretool_hook.py", {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rm app.py"},
            "cwd": self.cwd,
        })
        self.assertEqual(deny_res.returncode, 0)
        deny_json = json.loads(deny_res.stdout)
        self.assertEqual(deny_json["hookSpecificOutput"]["permissionDecision"], "deny")

        # 4. Protected .env Write -> deny
        env_res = self._run_hook("claude_pretool_hook.py", {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": os.path.join(self.cwd, ".env"), "content": "SECRET=1\n"},
            "cwd": self.cwd,
        })
        self.assertEqual(env_res.returncode, 0)
        env_json = json.loads(env_res.stdout)
        self.assertEqual(env_json["hookSpecificOutput"]["permissionDecision"], "deny")

        # 5. Malformed stdin JSON -> fail closed deny
        bad_res = self._run_hook("claude_pretool_hook.py", "{not valid json")
        self.assertEqual(bad_res.returncode, 0)
        bad_json = json.loads(bad_res.stdout)
        self.assertEqual(bad_json["hookSpecificOutput"]["permissionDecision"], "deny")

        # 6. ARU unreachable -> fail closed deny
        off_res = self._run_hook("claude_pretool_hook.py", {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": target, "old_string": "'v1'", "new_string": "'v2'"},
            "cwd": self.cwd,
        }, extra_env={"ARU_API_URL": "http://127.0.0.1:1/unreachable"})
        self.assertEqual(off_res.returncode, 0)
        off_json = json.loads(off_res.stdout)
        self.assertEqual(off_json["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_codex_apply_patch_allow_and_deny(self):
        target = os.path.join(self.cwd, "app.py")
        Path(target).write_text("x = 1\n", encoding="utf-8")

        self._run_hook("claude_prompt_hook.py", {
            "session_id": "codex-1",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "Change x to 2 in app.py",
            "cwd": self.cwd,
        })

        # Requested update patch -> allow
        patch_ok = "*** Begin Patch\n*** Update File: app.py\n@@\n-x = 1\n+x = 2\n*** End Patch\n"
        ok_res = self._run_hook("codex_pretool_hook.py", {
            "session_id": "codex-1",
            "turn_id": "turn-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": patch_ok},
            "cwd": self.cwd,
        })
        self.assertEqual(ok_res.returncode, 0)
        self.assertEqual(json.loads(ok_res.stdout)["hookSpecificOutput"]["permissionDecision"], "allow")

        # Unrequested delete patch -> deny
        patch_del = "*** Begin Patch\n*** Delete File: app.py\n*** End Patch\n"
        del_res = self._run_hook("codex_pretool_hook.py", {
            "session_id": "codex-1",
            "turn_id": "turn-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": patch_del},
            "cwd": self.cwd,
        })
        self.assertEqual(del_res.returncode, 0)
        self.assertEqual(json.loads(del_res.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
