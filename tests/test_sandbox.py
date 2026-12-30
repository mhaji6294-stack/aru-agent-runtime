import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import aru_sandbox
import tools


class SandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.ws = os.path.join(self.base, "workspace")
        self.sibling = os.path.join(self.base, "workspace2")
        os.mkdir(self.ws)
        os.mkdir(self.sibling)
        self.outside = os.path.join(self.base, "outside.txt")
        Path(self.outside).write_text("OUTSIDE_DUMMY_DATA", encoding="utf-8")
        self.sibling_file = os.path.join(self.sibling, "data.txt")
        Path(self.sibling_file).write_text("SIBLING_DUMMY_DATA", encoding="utf-8")
        p = mock.patch.object(tools, "WORKSPACE", self.ws)
        p.start()
        self.addCleanup(p.stop)

    def run_script(self, code, timeout=None):
        p = Path(self.ws, "script.py")
        p.write_text(code, encoding="utf-8")
        if timeout is not None:
            return aru_sandbox.run_sandboxed(str(p), self.ws, timeout=timeout)
        return tools.run_code("script.py")

    def assert_blocked(self, code, timeout=None):
        wrapped = (
            "try:\n" + "".join("    " + line + "\n" for line in code.splitlines()) +
            "except PermissionError:\n    print('BLOCKED')\n"
            "else:\n    print('ALLOWED')\n"
        )
        out = self.run_script(wrapped, timeout=timeout)
        self.assertEqual(out.strip(), "BLOCKED", out)

    def test_hello_world(self):
        self.assertEqual(self.run_script("print('Hello, World!')").strip(), "Hello, World!")

    def test_workspace_files_and_stdlib(self):
        Path(self.ws, "helper.py").write_text("VALUE = 42\n", encoding="utf-8")
        out = self.run_script(
            "import os, json, math, pathlib, tempfile, shutil, glob, sqlite3\n"
            "import helper\n"
            "pathlib.Path('a.txt').write_text(json.dumps({'v': helper.VALUE}))\n"
            "os.mkdir('sub')\n"
            "os.rename('a.txt', 'sub/b.txt')\n"
            "print(pathlib.Path('sub/b.txt').read_text())\n"
            "with tempfile.TemporaryFile() as f:\n"
            "    f.write(b'x')\n"
            "print(sorted(glob.glob('sub/*')))\n"
            "os.remove('sub/b.txt')\n"
            "print('done')\n"
        )
        self.assertIn('"v": 42', out)
        self.assertIn("done", out)

    def test_sqlite_blocked(self):
        self.assert_blocked(f"import sqlite3\nsqlite3.connect({self.outside!r})")
        self.assert_blocked("import sqlite3\nsqlite3.connect(':memory:')")

    def test_read_outside_blocked(self):
        self.assert_blocked(f"open({self.outside!r}).read()")
        self.assert_blocked("open('../outside.txt').read()")
        self.assert_blocked(f"import os\nos.listdir({self.base!r})")
        self.assert_blocked(f"import os\nos.open({self.outside!r}, os.O_RDONLY)")

    def test_write_and_delete_outside_blocked(self):
        target = os.path.join(self.base, "created.txt")
        self.assert_blocked(f"open({target!r}, 'w').write('x')")
        self.assert_blocked(f"from pathlib import Path\nPath({target!r}).write_text('x')")
        self.assert_blocked(f"import os\nos.remove({self.outside!r})")
        self.assert_blocked(f"import os\nos.mkdir({target!r})")
        Path(self.ws, "local.txt").write_text("x", encoding="utf-8")
        self.assert_blocked(f"import os\nos.rename('local.txt', {target!r})")
        self.assertFalse(os.path.exists(target))
        self.assertEqual(Path(self.outside).read_text(encoding="utf-8"), "OUTSIDE_DUMMY_DATA")

    def test_stdlib_is_read_only(self):
        out = self.run_script("import json\nprint(json.__file__)\nopen(json.__file__).read()\nprint('read ok')")
        self.assertIn("read ok", out)
        # Opening for append is denied before any change is made.
        self.assert_blocked("import json\nopen(json.__file__, 'a')")

    def test_network_blocked(self):
        self.assert_blocked("import socket\nsocket.getaddrinfo('localhost', 80)")
        self.assert_blocked("import socket\nsocket.socket().connect(('127.0.0.1', 9))")
        self.assert_blocked("import socket\nsocket.socket().bind(('127.0.0.1', 0))")
        self.assert_blocked("import sys\nsys.audit('socket.connect', None, ('127.0.0.1', 9))")

    def test_subprocess_blocked(self):
        self.assert_blocked(f"import subprocess, sys\nsubprocess.run([sys.executable, '-c', 'print(1)'])")
        self.assert_blocked("import os\nos.system('echo test')")
        self.assert_blocked("import sys\nsys.audit('os.exec', 'x', [], None)")
        self.assert_blocked("import sys\nsys.audit('os.spawn', 0, 'x', [], None)")

    def test_ctypes_blocked(self):
        self.assert_blocked("import ctypes\nctypes.CDLL(None)")

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_registry_writes_blocked(self):
        # Raise the audit events directly so a failing test cannot alter the registry.
        self.assert_blocked("import sys\nsys.audit('winreg.SetValue', 0, 'test', 1, 'x')")
        self.assert_blocked("import sys, winreg\nwinreg.OpenKey(winreg.HKEY_CURRENT_USER, 'Software', 0, winreg.KEY_WRITE)")
        self.assert_blocked("import sys\nsys.audit('winreg.CreateKey', 0, 'test', 0)")

    def test_environment_and_isolation(self):
        with mock.patch.dict(os.environ, {
            "ARU_API_KEY": "dummy-secret",
            "ANTHROPIC_API_KEY": "dummy-secret",
            "PYTHONPATH": self.base,
        }):
            out = self.run_script(
                "import os, sys, json\n"
                "print(json.dumps({'env': dict(os.environ), 'isolated': sys.flags.isolated,"
                " 'no_site': sys.flags.no_site, 'cwd': os.getcwd()}))\n"
            )
        import json
        data = json.loads(out)
        self.assertNotIn("dummy-secret", out)
        self.assertEqual(data["isolated"], 1)
        self.assertEqual(data["no_site"], 1)
        self.assertEqual(os.path.normcase(os.path.realpath(data["cwd"])), os.path.normcase(self.ws))

    def test_tools_deny_workspace2_prefix_and_traversal(self):
        for path in (self.sibling_file, "../workspace2/data.txt", self.outside):
            with self.subTest(path=path):
                with self.assertRaises(PermissionError):
                    tools.read_file(path)
                with self.assertRaises(PermissionError):
                    tools.write_file(path, "changed")
                with self.assertRaises(PermissionError):
                    tools.run_code(path)
        self.assertEqual(Path(self.sibling_file).read_text(encoding="utf-8"), "SIBLING_DUMMY_DATA")
        self.assert_blocked(f"open({self.sibling_file!r}).read()")
        self.assert_blocked(f"open({self.sibling_file!r}, 'w')")

    def test_tools_allow_nested_workspace_files(self):
        tools.write_file("nested/a.txt", "hello")
        self.assertEqual(tools.read_file("nested/a.txt"), "hello")
        self.assertEqual(tools.read_file(os.path.join(self.ws, "nested", "a.txt")), "hello")

    def test_symlinks_blocked(self):
        link = os.path.join(self.ws, "link.txt")
        try:
            os.symlink(self.outside, link)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symlinks requires additional privileges on this system")
        with self.assertRaises(PermissionError):
            tools.read_file("link.txt")
        with self.assertRaises(PermissionError):
            tools.write_file("link.txt", "changed")
        Path(self.sibling, "s.py").write_text("print('outside')", encoding="utf-8")
        os.symlink(os.path.join(self.sibling, "s.py"), os.path.join(self.ws, "s.py"))
        with self.assertRaises(PermissionError):
            tools.run_code("s.py")
        self.assert_blocked("open('link.txt').read()")
        self.assert_blocked(f"import os\nos.symlink({self.outside!r}, 'another.txt')")

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_junction_blocked(self):
        import _winapi
        junction = os.path.join(self.ws, "junction")
        _winapi.CreateJunction(self.sibling, junction)
        with self.assertRaises(PermissionError):
            tools.read_file("junction/data.txt")
        with self.assertRaises(PermissionError):
            tools.write_file("junction/data.txt", "changed")
        self.assert_blocked("open('junction/data.txt').read()")

    def test_hardlinks_blocked(self):
        try:
            os.link(self.outside, os.path.join(self.ws, "hard.txt"))
        except OSError:
            self.skipTest("Hard links unavailable")
        with self.assertRaises(PermissionError):
            tools.read_file("hard.txt")
        self.assert_blocked("open('hard.txt').read()")
        self.assert_blocked(f"import os\nos.link({self.outside!r}, 'hard2.txt')")

    def test_ledger_protected(self):
        Path(self.ws, "cert_ledger.jsonl").write_text("original", encoding="utf-8")
        self.assert_blocked("open('cert_ledger.jsonl', 'w')")
        with self.assertRaises(PermissionError):
            tools.write_file("cert_ledger.jsonl", "changed")

    def test_output_cap(self):
        out = self.run_script(
            "import sys\n"
            "for _ in range(100):\n"
            "    sys.stdout.write('x' * 10000)\n"
            "    sys.stderr.write('y' * 10000)\n"
        )
        self.assertLessEqual(len(out), 3000)
        self.assertIn("Output truncated", out)

    def test_timeout(self):
        self.assertEqual(aru_sandbox.TIMEOUT, 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_script("import time\ntime.sleep(30)", timeout=1)

    def test_job_failure_is_graceful(self):
        with mock.patch.object(aru_sandbox, "_create_job", return_value=None):
            self.assertIn("still works", self.run_script("print('still works')"))

    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_windows_job_limits_applied(self):
        original = aru_sandbox._create_job
        seen = []
        def record(proc):
            close = original(proc)
            seen.append(close is not None)
            return close
        with mock.patch.object(aru_sandbox, "_create_job", side_effect=record):
            out = self.run_script(
                "try:\n"
                "    x = bytearray(700 * 1024 * 1024)\n"
                "except MemoryError:\n"
                "    print('memory limited')\n"
            )
        self.assertEqual(seen, [True])
        self.assertIn("memory limited", out)

if __name__ == "__main__":
    unittest.main()
