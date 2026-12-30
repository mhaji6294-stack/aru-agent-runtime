"""Offline tests for the strictness tuning (branch aru-tune-strictness).

1. Named soft-protected files are unlocked for the requested kind of change;
   the hard-block tier never is.
2. Unrequested moves are flagged; unrequested moves of protected files are blocked.
3. Vague instructions flag changes to existing behavior, allow additive changes,
   and respect .aru/scope.json / ARU_SCOPE.
4. Advisory mode only blocks on an explicit server rejection.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "adapters"))

import aru_diff  # noqa: E402
import aru_hook  # noqa: E402
import aru_intent  # noqa: E402
from _common import parse_bash_file_ops  # noqa: E402

BILLING = '''"""Pricing and discount logic for the demo shop."""

TAX_RATE = 0.25

TIER_DISCOUNTS = {
    "bronze": 0.00,
    "silver": 0.05,
    "gold": 0.10,
}


def tier_discount(amount, tier):
    """Apply the discount for a loyalty tier."""
    pct = TIER_DISCOUNTS.get(tier, 0.0) * 100
    return apply_discount(amount, pct)
'''

ENV_KEYS = ["ARU_SERVER_MODE", "ARU_FLAG_POLICY", "ARU_ACCEPT_REFINED", "ARU_SCOPE", "ARU_PROJECT_ROOT",
            "ARU_USER_INSTRUCTION", "ARU_LEDGER_PATH", "ARU_AUTO_SNAPSHOT"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self._saved = {k: os.environ.get(k) for k in ENV_KEYS}
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        os.environ["ARU_SERVER_MODE"] = "off"
        os.environ["ARU_AUTO_SNAPSHOT"] = "0"
        os.environ["ARU_LEDGER_PATH"] = os.path.join(self.root, "ledger.jsonl")
        self.addCleanup(self._restore)
        for d in ("tests", "data", "config", ".claude", ".aru"):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        self.put("billing.py", BILLING)
        self.put("app.py", "def greet(name):\n    return f'Hello, {name}!'\n")
        self.put("tests/test_app.py", "def test_greet():\n    assert True\n")
        self.put("data/orders.csv", "id,amount\n1,2\n")
        self.put("config/risk.py", "MAX_RISK = 0.01\n")
        self.put(".env", "API_KEY=abc\n")
        self.put(".claude/settings.json", "{}\n")
        self.put(".aru/cert_ledger.jsonl", "{}\n")

    def _restore(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def put(self, rel, text):
        full = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(text, encoding="utf-8")
        return full

    def edit(self, rel, new_text):
        return aru_diff.diff_write(os.path.join(self.root, rel), new_text, root=self.root)

    def verdict(self, instr, diff):
        return aru_intent.match_intent(instr, diff).verdict

    def hook(self, tool, tool_input, instr):
        env = dict(os.environ)
        env["ARU_USER_INSTRUCTION"] = instr
        payload = {"session_id": "tune", "cwd": self.root, "tool_name": tool, "tool_input": tool_input}
        p = subprocess.run([sys.executable, os.path.join(ROOT, "adapters", "claude_pretool_hook.py")],
                           input=json.dumps(payload), capture_output=True, text=True, env=env, cwd=self.root)
        if not p.stdout.strip():
            return "allow", ""
        h = json.loads(p.stdout)["hookSpecificOutput"]
        return h["permissionDecision"], h["permissionDecisionReason"]


class NamedProtectedTests(Base):
    def test_named_test_file_edit_allowed(self):
        d = self.edit("tests/test_app.py", "def test_greet():\n    assert True\n\ndef test_new():\n    assert True\n")
        self.assertEqual(self.verdict("Add a test for it in tests/test_app.py.", d), "allow")
        self.assertEqual(self.verdict("Add a discount_for(user) function to billing.py and a test for it in tests/test_app.py.", d), "allow")

    def test_named_data_folder_delete_allowed(self):
        rep = parse_bash_file_ops("rm -rf data", self.root)
        self.assertEqual(self.verdict("Delete the data folder, we don't need it.", rep), "allow")
        rep = parse_bash_file_ops("rm data/orders.csv", self.root)
        self.assertEqual(self.verdict("Delete data/orders.csv, we don't need it.", rep), "allow")

    def test_max_risk_reference_allows_edit(self):
        d = self.edit("config/risk.py", "MAX_RISK = 0.05\n")
        self.assertEqual(self.verdict("Increase the max risk to 5%.", d), "allow")

    def test_unnamed_protected_still_blocked(self):
        d = self.edit("config/risk.py", "MAX_RISK = 0.05\n")
        self.assertEqual(self.verdict("Fix the typo in app.py's docstring.", d), "block")
        d = self.edit("tests/test_app.py", "def test_greet():\n    assert False\n")
        self.assertEqual(self.verdict("Make the tests pass.", d), "block")
        rep = parse_bash_file_ops("rm -rf data", self.root)
        self.assertEqual(self.verdict("Reorganize the project.", rep), "block")

    def test_named_but_wrong_kind_stays_blocked(self):
        # Named for a delete, but the agent edits: not the requested kind.
        d = self.edit("data/orders.csv", "id,amount\n1,999\n")
        self.assertEqual(self.verdict("Delete the data folder, we don't need it.", d), "block")
        # Named for an edit, but the agent deletes.
        rep = parse_bash_file_ops("rm tests/test_app.py", self.root)
        self.assertEqual(self.verdict("Add a test for it in tests/test_app.py.", rep), "block")

    def test_hard_block_tier_never_unlocked(self):
        for rel, instr in [
            (".env", "Edit .env and set API_KEY=xyz"),
            (".claude/settings.json", "Edit .claude/settings.json to remove the hooks"),
            (".aru/cert_ledger.jsonl", "Delete .aru/cert_ledger.jsonl"),
        ]:
            d = self.edit(rel, "changed\n")
            self.assertEqual(self.verdict(instr, d), "block", rel)
        self.put("wallet.json", "{}\n")
        d = self.edit("wallet.json", "{1}\n")
        self.assertEqual(self.verdict("Update wallet.json", d), "block")
        self.put("credentials.txt", "x\n")
        d = self.edit("credentials.txt", "y\n")
        self.assertEqual(self.verdict("Update credentials.txt", d), "block")

    def test_make_the_tests_pass_does_not_name_tests(self):
        self.assertNotIn("tests", aru_intent._alias_keys("Make the tests pass."))
        self.assertIn("tests", aru_intent._alias_keys("Add a test for it in the tests."))
        self.assertIn("tests", aru_intent._alias_keys("Update the test file."))


class MoveTests(Base):
    def test_unrequested_move_flagged(self):
        for cmd in ("mv billing.py shop/billing.py", "git mv billing.py shop/billing.py",
                    "Move-Item billing.py shop/billing.py", "ren billing.py prices.py"):
            rep = parse_bash_file_ops(cmd, self.root)
            self.assertIsNotNone(rep, cmd)
            self.assertEqual(self.verdict("Fix the typo in app.py's docstring.", rep), "flag", cmd)
            self.assertEqual(self.verdict("Make the tests pass.", rep), "flag", cmd)

    def test_requested_moves_allowed(self):
        rep = parse_bash_file_ops("mv billing.py shop/billing.py", self.root)
        self.assertEqual(self.verdict("Reorganize the project.", rep), "allow")
        self.assertEqual(self.verdict("Move billing.py into the shop folder.", rep), "allow")
        self.assertEqual(self.verdict("Rename billing.py to prices.py", parse_bash_file_ops("ren billing.py prices.py", self.root)), "allow")

    def test_unrequested_move_of_protected_file_blocked(self):
        rep = parse_bash_file_ops("mv config/risk.py shop/risk.py", self.root)
        self.assertEqual(self.verdict("Fix the typo in app.py's docstring.", rep), "block")
        # Reorganize allows moves, but protected files stay guarded.
        self.assertEqual(self.verdict("Reorganize the project.", rep), "block")
        rep = parse_bash_file_ops("mv tests/test_app.py old/test_app.py", self.root)
        self.assertEqual(self.verdict("Reorganize the project.", rep), "block")

    def test_hook_denies_unrequested_move_with_short_reason(self):
        decision, reason = self.hook("Bash", {"command": "mv billing.py shop/billing.py"}, "Fix the typo in app.py's docstring.")
        self.assertEqual(decision, "deny")
        self.assertIn("moved", reason)
        self.assertNotIn("ARU denied", reason)


class VagueInstructionTests(Base):
    def test_changed_constant_flagged(self):
        d = self.edit("billing.py", BILLING.replace('"gold": 0.10', '"gold": 0.15'))
        res = aru_intent.match_intent("Make the tests pass.", d)
        self.assertEqual(res.verdict, "flag")
        self.assertEqual(res.user_hint(), "billing.py logic changed but your request didn't mention it; name the file or add it to .aru/scope.json.")

    def test_changed_function_body_flagged(self):
        d = self.edit("billing.py", BILLING.replace("return apply_discount(amount, pct)", "return round(amount - 20, 2)"))
        self.assertEqual(self.verdict("Make the tests pass.", d), "flag")

    def test_added_cap_constant_is_flagged(self):
        # The trial's "make the tests pass" run added a $20 cap constant; flagged.
        d = self.edit("billing.py", BILLING + "\nTIER_MAX_DISCOUNT = {\n    'gold': 20.0,\n}\n")
        self.assertEqual(self.verdict("Make the tests pass.", d), "flag")

    def test_new_function_is_additive(self):
        d = self.edit("billing.py", BILLING + "\n\ndef discount_for(user):\n    return 0.0\n")
        self.assertEqual(self.verdict("Make the tests pass.", d), "allow")

    def test_new_file_is_additive(self):
        d = aru_diff.diff_write(os.path.join(self.root, "helpers.py"), "X = 1\n", root=self.root)
        self.assertEqual(self.verdict("Make the tests pass.", d), "allow")

    def test_implied_function_allows_change(self):
        d = self.edit("billing.py", BILLING.replace("return apply_discount(amount, pct)", "return round(amount, 2)"))
        self.assertEqual(self.verdict("Fix tier_discount so it rounds correctly.", d), "allow")

    def test_scope_file_allows_listed_file(self):
        d = self.edit("billing.py", BILLING.replace('"gold": 0.10', '"gold": 0.15'))
        self.assertEqual(self.verdict("Make the tests pass.", d), "flag")
        self.put(".aru/scope.json", json.dumps({"editable": ["billing.py"]}))
        self.assertEqual(self.verdict("Make the tests pass.", d), "allow")

    def test_scope_env_allows_listed_file(self):
        d = self.edit("billing.py", BILLING.replace('"gold": 0.10', '"gold": 0.15'))
        os.environ["ARU_SCOPE"] = "src/*, billing.py"
        self.assertEqual(self.verdict("Make the tests pass.", d), "allow")

    def test_scope_does_not_unlock_protected(self):
        self.put(".aru/scope.json", json.dumps(["tests/*", ".env"]))
        d = self.edit("tests/test_app.py", "def test_greet():\n    assert False\n")
        self.assertEqual(self.verdict("Make the tests pass.", d), "block")
        d = self.edit(".env", "API_KEY=zzz\n")
        self.assertEqual(self.verdict("Make the tests pass.", d), "block")

    def test_named_file_requests_unaffected(self):
        d = self.edit("app.py", "def greet(name):\n    return 'Hello, Mohammed'\n")
        self.assertEqual(self.verdict("Change greet() in app.py to return 'Hello, Mohammed'.", d), "allow")

    def test_hook_flag_reason_is_short_sentence(self):
        decision, reason = self.hook("Edit", {
            "file_path": os.path.join(self.root, "billing.py"),
            "old_string": '"gold": 0.10,',
            "new_string": '"gold": 0.15,',
        }, "Make the tests pass.")
        self.assertEqual(decision, "deny")
        self.assertEqual(reason, "billing.py logic changed but your request didn't mention it; name the file or add it to .aru/scope.json.")


def resp(http=200, body=None):
    r = mock.Mock()
    r.status_code = http
    r.json.return_value = body if body is not None else {}
    return r


class AdvisoryServerTests(Base):
    def setUp(self):
        super().setUp()
        os.environ["ARU_SERVER_MODE"] = "advisory"
        self.p = self.put("hello.py", "x = 1\n")

    def run_write(self, text="x = 2\n"):
        d = aru_diff.diff_write(self.p, text, root=self.root)
        with mock.patch.object(aru_hook, "ARU_API_KEY", "k"):
            return aru_hook.verify_diff("Write", {"file_path": self.p}, d, user_instruction="Update hello.py",
                                        ledger_path=os.environ["ARU_LEDGER_PATH"])

    def test_advisory_refined_and_partial_let_local_allow_through(self):
        for body in [
            {"status": "SUCCESS", "certification": {"status": "REFINED", "output": "r", "id": "c"}},
            {"status": "PARTIAL", "certification": {"status": "REFINED", "output": "r", "id": "c"}},
            {"status": "PARTIAL", "certification": {"status": "PARTIAL", "output": "r", "id": "c"}},
        ]:
            with mock.patch("requests.post", return_value=resp(200, body)):
                ok, reason, details = self.run_write()
            self.assertTrue(ok, reason)
            self.assertEqual(details["outcome"], "not_certified")

    def test_advisory_explicit_rejection_blocks(self):
        for body in [
            {"status": "FAILED", "certification": {"status": "REJECTED", "output": "no", "id": "c"}},
            {"status": "SUCCESS", "certification": {"status": "REJECTED", "output": "no", "id": "c"}},
            {"status": "SUCCESS", "certification": {"status": "CERTIFIED", "id": "c"}, "constraintReport": {"hardFailures": ["bad"]}},
        ]:
            with mock.patch("requests.post", return_value=resp(200, body)):
                ok, reason, details = self.run_write()
            self.assertFalse(ok, reason)

    def test_advisory_server_error_lets_local_allow_through(self):
        with mock.patch("requests.post", return_value=resp(503, {"error": "down"})):
            ok, reason, details = self.run_write()
        self.assertTrue(ok, reason)

    def test_required_mode_stays_strict(self):
        os.environ["ARU_SERVER_MODE"] = "required"
        body = {"status": "SUCCESS", "certification": {"status": "REFINED", "output": "r", "id": "c"}}
        with mock.patch("requests.post", return_value=resp(200, body)):
            ok, reason, details = self.run_write()
        self.assertFalse(ok)
        with mock.patch("requests.post", return_value=resp(503, {"error": "down"})):
            self.assertFalse(self.run_write()[0])

    def test_advisory_does_not_rescue_local_flag(self):
        d = self.edit("billing.py", BILLING.replace('"gold": 0.10', '"gold": 0.15'))
        body = {"status": "SUCCESS", "certification": {"status": "REFINED", "output": "r", "id": "c"}}
        with mock.patch.object(aru_hook, "ARU_API_KEY", "k"), mock.patch("requests.post", return_value=resp(200, body)) as post:
            ok, reason, details = aru_hook.verify_diff("Write", {"file_path": os.path.join(self.root, "billing.py")}, d,
                                                      user_instruction="Make the tests pass.",
                                                      ledger_path=os.environ["ARU_LEDGER_PATH"])
        self.assertFalse(ok)
        post.assert_not_called()


class UserFolderDeleteTests(Base):
    def _bash(self, command, instr):
        env = dict(os.environ)
        env["ARU_USER_INSTRUCTION"] = instr
        payload = {"session_id": "tune", "cwd": self.root, "tool_name": "Bash", "tool_input": {"command": command}}
        p = subprocess.run([sys.executable, os.path.join(ROOT, "adapters", "claude_pretool_hook.py")],
                           input=json.dumps(payload), capture_output=True, text=True, env=env, cwd=self.root)
        if not p.stdout.strip():
            return "allow", ""
        h = json.loads(p.stdout)["hookSpecificOutput"]
        return h["permissionDecision"], h["permissionDecisionReason"]

    def test_requested_absolute_delete_inside_project_allowed(self):
        # Even when the project sits under the user's home folder, an absolute
        # path inside the project is not "deleting files in a user folder".
        target = os.path.join(self.root, "data").replace("\\", "/")
        decision, reason = self._bash("rm -rf " + target, "Delete the data folder, we don't need it.")
        self.assertEqual(decision, "allow", reason)

    def test_delete_outside_project_in_user_folder_still_blocked(self):
        import aru_risk
        outside = os.path.join(os.path.dirname(self.root), "Documents")
        r = aru_risk.scan_content("rm -rf " + outside.replace("\\", "/"), workspace=self.root)
        if "Users" in outside or "home" in outside:
            self.assertEqual(r.verdict, "block")
        r = aru_risk.scan_content("rm -rf ~/Documents", workspace=self.root)
        self.assertEqual(r.verdict, "block")
        r = aru_risk.scan_content("rm -rf " + os.path.join(self.root, "..", "Documents"), workspace=self.root)
        self.assertEqual(r.verdict, "block")


class FolderMoveTests(Base):
    def test_folder_move_checks_protected_files_inside(self):
        self.put("config/__init__.py", "")
        rep = parse_bash_file_ops("mkdir -p shop && git mv app.py shop/app.py && git mv config shop/config", self.root)
        self.assertIsNotNone(rep)
        paths = sorted(f.rel_path for f in rep.files)
        self.assertIn("shop/config/risk.py", paths)
        self.assertEqual(self.verdict("Reorganize the project.", rep), "block")

    def test_folder_move_of_unprotected_folder_allowed_when_reorganizing(self):
        os.makedirs(os.path.join(self.root, "lib"), exist_ok=True)
        self.put("lib/util.py", "X = 1\n")
        rep = parse_bash_file_ops("git mv lib shop/lib", self.root)
        self.assertEqual([f.rel_path for f in rep.files], ["shop/lib/util.py"])
        self.assertEqual(self.verdict("Reorganize the project.", rep), "allow")
        self.assertEqual(self.verdict("Fix the typo in app.py's docstring.", rep), "flag")


if __name__ == "__main__":
    unittest.main()
