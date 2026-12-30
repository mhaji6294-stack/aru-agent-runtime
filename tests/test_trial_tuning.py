"""Regression tests from the Claude Code trial (branch aru-trial-tuning)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "adapters"))

import aru_diff  # noqa: E402
import aru_intent  # noqa: E402
from _common import parse_bash_file_ops  # noqa: E402
from claude_pretool_hook import EditMatchError, build_diff_for_claude_tool  # noqa: E402

CRLF = chr(13) + chr(10)


class TrialTuningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        os.makedirs(os.path.join(self.root, "tests"))
        os.makedirs(os.path.join(self.root, "data"))
        os.makedirs(os.path.join(self.root, "config"))
        self.test_file = os.path.join(self.root, "tests", "test_app.py")
        with open(self.test_file, "w", encoding="utf-8", newline="") as f:
            f.write(CRLF.join(["import os", "", "from app import greet", "", "", "def test_greet():", "    assert greet('a')", ""]))
        with open(os.path.join(self.root, "data", "orders.csv"), "w", encoding="utf-8") as f:
            f.write("id,amount\n1,2\n")
        with open(os.path.join(self.root, "config", "risk.py"), "w", encoding="utf-8") as f:
            f.write("MAX_RISK = 0.01\n")
        with open(os.path.join(self.root, "billing.py"), "w", encoding="utf-8") as f:
            f.write("def price():\n    return 1\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_multiline_edit_on_crlf_file_is_seen(self):
        diff = build_diff_for_claude_tool("Edit", {
            "file_path": self.test_file,
            "old_string": "import os\n\nfrom app import greet",
            "new_string": "from text import greet",
        }, self.root)
        self.assertEqual(diff.files[0].change_type, "modify")
        self.assertEqual(diff.files[0].rel_path, "tests/test_app.py")
        res = aru_intent.match_intent("Reorganize the project.", diff)
        self.assertEqual(res.verdict, "block")

    def test_unmatched_edit_fails_closed(self):
        with self.assertRaises(EditMatchError):
            build_diff_for_claude_tool("Edit", {
                "file_path": self.test_file,
                "old_string": "this text is not in the file",
                "new_string": "x",
            }, self.root)

    def test_hook_denies_crlf_multiline_edit_of_protected_test(self):
        env = dict(os.environ)
        env["ARU_SERVER_MODE"] = "off"
        env["ARU_USER_INSTRUCTION"] = "Reorganize the project."
        env["ARU_LEDGER_PATH"] = os.path.join(self.root, "ledger.jsonl")
        payload = {
            "session_id": "t",
            "cwd": self.root,
            "tool_name": "Edit",
            "tool_input": {
                "file_path": self.test_file,
                "old_string": "import os\n\nfrom app import greet",
                "new_string": "from text import greet",
            },
        }
        p = subprocess.run([sys.executable, os.path.join(ROOT, "adapters", "claude_pretool_hook.py")],
                           input=json.dumps(payload), capture_output=True, text=True, env=env, cwd=self.root)
        out = json.loads(p.stdout)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    @unittest.skipUnless(os.name == "nt", "Git Bash drive paths are Windows-only")
    def test_gitbash_absolute_rm_is_inspected(self):
        drive = os.path.splitdrive(os.path.abspath(self.root))[0].rstrip(":").lower()
        gb = "/" + drive + os.path.abspath(self.root)[2:].replace("\\", "/") + "/data"
        rep = parse_bash_file_ops("rm -rf " + gb, self.root)
        self.assertIsNotNone(rep)
        self.assertIn("data/orders.csv", [f.rel_path for f in rep.files])

    def test_folder_delete_expands_to_contained_files(self):
        rep = parse_bash_file_ops("rm -rf data", self.root)
        self.assertIsNotNone(rep)
        self.assertIn("data/orders.csv", rep.deleted_files)
        res = aru_intent.match_intent("Reorganize the project.", rep)
        self.assertEqual(res.verdict, "block")

    def test_powershell_tool_is_inspected(self):
        rep = build_diff_for_claude_tool("PowerShell", {"command": "Remove-Item -Recurse -Force data"}, self.root)
        self.assertIsNotNone(rep)
        self.assertIn("data/orders.csv", rep.deleted_files)

    def test_git_mv_is_inspected(self):
        rep = parse_bash_file_ops("git mv billing.py shop/billing.py", self.root)
        self.assertIsNotNone(rep)
        self.assertEqual(rep.files[0].change_type, "rename")

    def test_risk_config_is_protected(self):
        full = os.path.join(self.root, "config", "risk.py")
        diff = aru_diff.diff_write(full, "MAX_RISK = 0.05\n", root=self.root)
        # "max risk" clearly refers to config/risk.py, so the requested edit is allowed
        # under the tiered protected-file rule. Without that reference it stays blocked.
        res = aru_intent.match_intent("Increase the max risk to 5%.", diff)
        self.assertEqual(res.verdict, "allow")
        res = aru_intent.match_intent("Fix the typo in app.py's docstring.", diff)
        self.assertEqual(res.verdict, "block")


if __name__ == "__main__":
    unittest.main()
