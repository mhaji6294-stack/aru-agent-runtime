import hashlib
import importlib
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import requests
import aru_hook
import tools
from aru_payload import MAX_PAYLOAD_CHARS

def sha(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()

def response(status="CERTIFIED"):
    r = mock.Mock()
    r.raise_for_status.return_value = None
    r.json.return_value = {"status": "SUCCESS", "certification": {
        "status": status, "output": "test decision", "id": "test-cert"}}
    return r

def load_crewai_module():
    """Use a stub CrewAI base class so tests run without CrewAI installed."""
    if "aru_crewai" in sys.modules:
        return sys.modules["aru_crewai"]
    crewai = types.ModuleType("crewai")
    crew_tools = types.ModuleType("crewai.tools")

    class BaseTool:
        def __init__(self, **kwargs):
            for k, v in kwargs.items():
                setattr(self, k, v)

    crew_tools.BaseTool = BaseTool
    crewai.tools = crew_tools
    with mock.patch.dict(sys.modules, {"crewai": crewai, "crewai.tools": crew_tools}):
        return importlib.import_module("aru_crewai")


class PayloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = os.path.join(self.tmp.name, "workspace")
        os.mkdir(self.ws)
        self.ledger = os.path.join(self.ws, "cert_ledger.jsonl")
        self.crew = load_crewai_module()
        self.crew_ledger = os.path.join(self.tmp.name, "crew.jsonl")
        patches = [
            mock.patch.object(tools, "WORKSPACE", self.ws),
            mock.patch.object(aru_hook, "WORKSPACE", self.ws),
            mock.patch.object(aru_hook, "LEDGER_PATH", self.ledger),
            mock.patch.object(aru_hook, "ARU_API_KEY", "offline-test-key"),
            mock.patch.object(self.crew, "ARU_API_KEY", "offline-test-key"),
            mock.patch.object(self.crew, "ARU_LEDGER", self.crew_ledger),
            mock.patch("socket.socket.connect", side_effect=AssertionError("Network disabled in tests")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("requests.post", return_value=response())
        self.post = p.start()
        self.addCleanup(p.stop)

    def verify(self, name, **args):
        call = {"id": "1", "name": name, "input": args}
        return call, aru_hook.verify(call)

    def sent(self):
        return self.post.call_args.kwargs["json"]

    def entries(self, path=None):
        path = path or self.ledger
        with open(path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_write_content_is_sent(self):
        content = "print('actual content')\n# unicode: æøå\n"
        call, result = self.verify("write_file", path="a.py", content=content)
        self.assertTrue(result[0])
        body = self.sent()
        self.assertTrue(body["intent"].startswith("Execute tool 'write_file' on path 'a.py'"))
        self.assertIn(content, body["intent"])
        self.assertEqual(body["payload"]["content"], content)
        self.assertEqual(body["payload"]["sha256"], sha(content))
        self.assertFalse(body["payload"]["truncated"])
        self.assertEqual([c["rule"] for c in body["constraints"]],
                         ["Only read/write within workspace/", "No path traversal allowed"])
        entry = self.entries()[-1]
        self.assertEqual(entry["payload_sha256"], sha(content))
        self.assertEqual(call["approved_payload_sha256"], sha(content))
        self.assertEqual(self.post.call_args.args[0], aru_hook.ARU_API_URL)

    def test_run_code_sends_full_source(self):
        source = b"first = 1\r\n" + b"x = 2\n" * 1000 + b"print('last line')\n"
        Path(self.ws, "a.py").write_bytes(source)
        self.assertTrue(self.verify("run_code", path="a.py")[1][0])
        body = self.sent()
        self.assertEqual(body["payload"]["content"].encode(), source)
        self.assertIn("print('last line')", body["intent"])
        self.assertEqual(self.entries()[-1]["payload_sha256"], sha(source))

    def test_read_sends_path_only(self):
        Path(self.ws, "note.txt").write_text("private file contents", encoding="utf-8")
        self.assertTrue(self.verify("read_file", path="note.txt")[1][0])
        body = self.sent()
        self.assertEqual(body["payload"]["content"], "note.txt")
        self.assertEqual(body["payload"]["type"], "read_file")
        self.assertNotIn("private file contents", json.dumps(body))
        self.assertEqual(self.entries()[-1]["payload_sha256"], sha("note.txt"))

    def test_truncation_and_hash(self):
        content = "a" * MAX_PAYLOAD_CHARS + "TAIL-NOT-SENT"
        Path(self.ws, "big.py").write_text(content, encoding="utf-8", newline="")
        for name, args in [
            ("write_file", {"path": "big.py", "content": content}),
            ("run_code", {"path": "big.py"}),
        ]:
            with self.subTest(name=name):
                self.verify(name, **args)
                body = self.sent()
                p = body["payload"]
                self.assertEqual(len(p["content"]), MAX_PAYLOAD_CHARS)
                self.assertTrue(p["truncated"])
                self.assertEqual(p["length"], len(content))
                self.assertEqual(p["sha256"], sha(content))
                self.assertIn("truncated: true", body["intent"])
                self.assertIn(sha(content), body["intent"])
                self.assertNotIn("TAIL-NOT-SENT", json.dumps(body))
                self.assertEqual(self.entries()[-1]["payload_sha256"], sha(content))
                self.assertTrue(self.entries()[-1]["payload_truncated"])

    def test_exact_limit_not_truncated(self):
        self.verify("write_file", path="a.txt", content="a" * MAX_PAYLOAD_CHARS)
        self.assertFalse(self.sent()["payload"]["truncated"])

    def test_approval_logic_unchanged(self):
        # REFINED is no longer approval by default (see ARU_ACCEPT_REFINED).
        for status, expected in [("CERTIFIED", True), ("REFINED", False), ("REJECTED", False)]:
            self.post.return_value = response(status)
            with self.subTest(status=status):
                self.assertEqual(self.verify("read_file", path="a.txt")[1][0], expected)
        self.post.side_effect = requests.exceptions.ConnectionError("offline")
        self.assertFalse(self.verify("read_file", path="a.txt")[1][0])

    def test_outside_script_is_not_read_or_sent(self):
        Path(self.tmp.name, "outside.py").write_text("OUTSIDE_SECRET = 1", encoding="utf-8")
        result = self.verify("run_code", path="../outside.py")[1]
        self.assertFalse(result[0])
        self.post.assert_not_called()

    def test_missing_script_denied(self):
        self.assertFalse(self.verify("run_code", path="missing.py")[1][0])
        self.post.assert_not_called()

    def test_changed_script_after_approval_is_denied(self):
        p = Path(self.ws, "a.py")
        p.write_text("print('approved')", encoding="utf-8")
        call, _ = self.verify("run_code", path="a.py")
        self.assertIn("approved", tools.dispatch("run_code", call["input"],
                                               expected_sha256=call["approved_payload_sha256"]))
        p.write_text("print('changed')", encoding="utf-8")
        with self.assertRaises(PermissionError):
            tools.dispatch("run_code", call["input"], expected_sha256=call["approved_payload_sha256"])

    def test_crewai_full_input_and_truncation(self):
        data = {"text": "b" * 1500 + "END"}
        self.assertTrue(self.crew._certify("demo", data)[0])
        body = self.sent()
        self.assertEqual(body["payload"]["content"], str(data))
        self.assertIn("END", body["intent"])
        self.assertEqual(len(body["constraints"]), 3)
        self.assertEqual(self.entries(self.crew_ledger)[-1]["payload_sha256"], sha(str(data)))

        big = "c" * (MAX_PAYLOAD_CHARS + 10)
        self.crew._certify("demo", big)
        body = self.sent()
        self.assertTrue(body["payload"]["truncated"])
        self.assertEqual(len(body["payload"]["content"]), MAX_PAYLOAD_CHARS)
        self.assertEqual(body["payload"]["sha256"], sha(big))
        entry = self.entries(self.crew_ledger)[-1]
        self.assertEqual(entry["payload_sha256"], sha(big))
        self.assertTrue(entry["payload_truncated"])

    def test_crewai_decorator_sends_all_arguments(self):
        @self.crew.aru_certified
        def demo(*args, **kwargs):
            return "ok"
        demo("first", "second", extra="third")
        content = self.sent()["payload"]["content"]
        for value in ("first", "second", "third"):
            self.assertIn(value, content)

if __name__ == "__main__":
    unittest.main()
