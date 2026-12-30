"""Pure-Python sandbox for ARU run_code.

Audit hooks are a strong guardrail, not a perfect security boundary. The child
still runs under the same OS user. Docker or Windows Sandbox would provide
stronger isolation for untrusted code.
"""
import os, sys, json, base64, stat

MEMORY_LIMIT = 512 * 1024 * 1024
CAPTURE_LIMIT = 64 * 1024
TIMEOUT = 30


def _install(workspace):
    """Install restrictions. State lives in a closure; audit hooks cannot be removed."""
    realpath, abspath, normcase = os.path.realpath, os.path.abspath, os.path.normcase
    commonpath, join, split = os.path.commonpath, os.path.join, os.path.split
    fspath, fsdecode, getcwd = os.fspath, os.fsdecode, os.getcwd
    getstat = os.stat
    is_windows = os.name == "nt"
    splitdrive = os.path.splitdrive

    def norm(path):
        if not isinstance(path, (str, bytes, os.PathLike)):
            raise PermissionError("ARU sandbox: unsupported file path.")
        raw = fsdecode(fspath(path))
        if "\x00" in raw:
            raise PermissionError("ARU sandbox: invalid file path.")
        if is_windows:
            portable = raw.replace("/", "\\")
            drive, rest = splitdrive(portable)
            if portable.startswith("\\\\") or ":" in rest:
                raise PermissionError("ARU sandbox: network, device and alternate stream paths are blocked.")
        return normcase(realpath(abspath(raw)))

    def inside(path, root):
        try:
            return commonpath([path, root]) == root
        except (ValueError, TypeError):
            return False

    root = norm(workspace)
    import sysconfig
    readonly = set()
    for p in [sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix,
              sysconfig.get_path("stdlib"), sysconfig.get_path("platstdlib")]:
        if p:
            readonly.add(norm(p))
    for p in sys.path:
        if p and (p.endswith(".zip")):
            readonly.add(norm(p))
    readonly = tuple(readonly)
    null_device = normcase(os.devnull)
    ledger = norm(join(root, "cert_ledger.jsonl"))

    write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    write_flags |= getattr(os, "O_TMPFILE", 0)

    def deny(event):
        raise PermissionError(f"ARU sandbox blocked: {event}")

    def check(path, write=False, event="file access", entry=False):
        if path is None:
            path = getcwd()
        if isinstance(path, (str, bytes)):
            raw = fsdecode(path)
            if normcase(raw) == normcase(os.devnull):
                return
        p = norm(path)
        if inside(p, root):
            if write and p == ledger:
                deny("writing the certification ledger")
            if entry:
                raw = fsdecode(fspath(path)) if path is not None else getcwd()
                parent = split(abspath(raw))[0]
                if not inside(norm(parent), root):
                    deny(event)
                if p == root:
                    deny(event + " on workspace root")
            try:
                st = getstat(p)
            except (FileNotFoundError, NotADirectoryError):
                st = None
            if st is not None and stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                deny("hard-linked file access")
            return
        if not write:
            for r in readonly:
                if inside(p, r):
                    return
        deny(f"{event} outside the workspace")

    def check_fd_dir(path, dir_fd, event):
        if dir_fd is not None and dir_fd != -1:
            if not isinstance(path, int) and not os.path.isabs(fspath(path)):
                deny(event + " relative to a directory descriptor")

    reads = {
        "os.listdir", "os.scandir", "os.walk", "os.fwalk",
        "os.getxattr", "os.listxattr",
    }
    writes = {
        "os.chmod": 2, "os.chown": 3, "os.chflags": None,
        "os.mkdir": 2, "os.remove": 1, "os.rmdir": 1,
        "os.truncate": None, "os.utime": 3, "os.removexattr": None,
        "os.setxattr": None, "shutil.rmtree": 1,
    }
    blocked = {
        "os.system", "os.exec", "os.fork", "os.forkpty", "os.posix_spawn",
        "os.spawn", "os.startfile", "os.startfile/2", "os.kill", "os.killpg",
        "os.link", "os.symlink", "os.add_dll_directory", "os.putenv",
        "os.unsetenv", "os._clearenv",
        "subprocess.Popen", "_posixsubprocess.fork_exec", "pty.spawn",
        "msvcrt.open_osfhandle", "msvcrt.get_osfhandle",
        "webbrowser.open", "ensurepip.bootstrap",
        "sys.remote_exec", "cpython.remote_debugger_script",
        "cpython._PySys_ClearAuditHooks", "cpython.PyInterpreterState_New",
        "cpython.PyConfig_Set", "setopencodehook",
        "sqlite3.load_extension", "sqlite3.enable_load_extension",
        "signal.pthread_kill", "syslog.openlog", "syslog.syslog",
        "gc.get_objects", "gc.get_referents", "gc.get_referrers",
        "sys.settrace", "sys.setprofile", "sys.monitoring.register_callback",
    }
    blocked_prefixes = (
        "ctypes.", "subprocess.", "_winapi.", "socket.", "ftplib.",
        "http.client.", "imaplib.", "poplib.", "smtplib.", "urllib.",
    )
    reg_read = {
        "winreg.OpenKey", "winreg.OpenKey/result", "winreg.EnumKey",
        "winreg.EnumValue", "winreg.ExpandEnvironmentStrings",
        "winreg.QueryInfoKey", "winreg.QueryReflectionKey", "winreg.QueryValue",
    }
    reg_write_access = (0x0002 | 0x0004 | 0x0020 | 0x10000 | 0x40000 |
                        0x80000 | 0x10000000 | 0x40000000 | 0x02000000)

    def hook(event, args):
        if event == "open":
            path, mode, flags = args
            if isinstance(path, int):
                # No extra descriptors are inherited; all others came from checked opens.
                return
            writing = False
            if isinstance(mode, str):
                writing = any(c in mode for c in "wax+")
            if isinstance(flags, int):
                writing = writing or bool(flags & write_flags)
            if mode is None and flags is None:
                writing = True
            check(path, writing, event)
            return

        if event in blocked or event.startswith(blocked_prefixes):
            deny(event)
        if event.startswith("os.exec") or event.startswith("os.spawn"):
            deny(event)

        if event.startswith("winreg."):
            if event not in reg_read:
                deny(event)
            if event == "winreg.OpenKey":
                access = args[2]
                if isinstance(access, int) and access & reg_write_access:
                    deny("winreg open for writing")
            return

        if event in reads:
            if event == "os.fwalk":
                deny(event)
            check(args[0], False, event)
            return

        if event in writes:
            path = args[0]
            idx = writes[event]
            if idx is not None and len(args) > idx:
                check_fd_dir(path, args[idx], event)
            if event in ("os.truncate", "os.chmod", "os.chown", "os.utime", "os.chflags") and isinstance(path, int):
                return  # descriptor from a previously checked open; see comment above
            if isinstance(path, int):
                deny(event)
            check(path, True, event, entry=event in ("os.remove", "os.rmdir", "shutil.rmtree"))
            return

        if event == "os.rename":
            src, dst, src_fd, dst_fd = args
            check_fd_dir(src, src_fd, event)
            check_fd_dir(dst, dst_fd, event)
            check(src, True, event, entry=True)
            check(dst, True, event, entry=True)
            return

        if event == "os.chdir":
            if isinstance(args[0], int) or not inside(norm(args[0]), root):
                deny(event)
            return

        if event in ("shutil.copyfile", "shutil.copymode", "shutil.copystat", "shutil.copytree", "shutil.move"):
            check(args[0], event == "shutil.move", event)
            check(args[1], True, event)
            return
        if event == "shutil.chown":
            check(args[0], True, event)
            return
        if event == "shutil.make_archive":
            check(args[0], True, event)
            if args[2] is not None:
                check(args[2], False, event)
            return
        if event == "shutil.unpack_archive":
            check(args[0], False, event)
            check(args[1], True, event)
            return

        if event in ("tempfile.mkstemp", "tempfile.mkdtemp"):
            check(args[0], True, event)
            return

        if event == "glob.glob" or event == "glob.glob/2":
            pattern = fsdecode(fspath(args[0]))
            base = args[2] if event == "glob.glob/2" and len(args) > 2 else None
            if event == "glob.glob/2" and len(args) > 3:
                check_fd_dir(pattern, args[3], event)
            if base is not None:
                check(base, False, event)
                pattern = join(fsdecode(fspath(base)), pattern)
            # Check the literal prefix before the first wildcard.
            parts = []
            import_path = pattern.replace("\\", "/") if is_windows else pattern
            for part in import_path.split("/"):
                if any(c in part for c in "*?["):
                    break
                parts.append(part)
            if len(parts) == len(import_path.split("/")):
                check(pattern, False, event)
            else:
                prefix = "/".join(parts)
                if import_path.startswith("/") and prefix == "":
                    prefix = "/"
                check(prefix or ".", False, event)
            return

        if event in ("pathlib.Path.glob", "pathlib.Path.rglob"):
            check(args[0], False, event)
            pattern = fsdecode(fspath(args[1]))
            if os.path.isabs(pattern) or ".." in pattern.replace("\\", "/").split("/"):
                deny(event)
            return

        if event == "sqlite3.connect":
            # SQLite can attach other databases without raising a further audit event.
            deny(event)

        if event == "import":
            module, filename = args[0], args[1]
            if module in ("ctypes", "_ctypes") or (isinstance(module, str) and module.startswith("ctypes.")):
                deny("import " + module)
            if filename:
                fn = fsdecode(fspath(filename))
                if fn.lower().endswith((".pyd", ".dll", ".so", ".dylib")) or ".so." in os.path.basename(fn).lower():
                    p = norm(fn)
                    if not any(inside(p, r) for r in readonly):
                        deny("loading native code from outside the Python installation")
            return

    sys.addaudithook(hook)


def _child_main():
    config = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    workspace = os.path.realpath(config["workspace"])
    script = config["script"]
    source = base64.b64decode(config["source"])
    # User scripts get an empty stdin, as the original configuration was already consumed.
    sys.stdin = open(os.devnull, "r")
    sys.dont_write_bytecode = True
    os.chdir(workspace)
    script_dir = os.path.dirname(script)
    sys.path[:] = [script_dir] + ([workspace] if script_dir != workspace else []) + [
        p for p in sys.path if p and os.path.realpath(p) != os.path.dirname(os.path.realpath(__file__))
    ]
    sys.argv = [script]
    import linecache
    _install(workspace)
    import __main__
    __main__.__dict__["__file__"] = script
    __main__.__dict__["__name__"] = "__main__"
    code = compile(source, script, "exec", dont_inherit=True)
    exec(code, __main__.__dict__)


def minimal_env(workspace):
    env = {}
    for key, value in os.environ.items():
        if key.upper() in ("SYSTEMROOT", "WINDIR"):
            env[key.upper()] = value
    env.update({"TEMP": workspace, "TMP": workspace, "TMPDIR": workspace})
    return env


def _create_job(proc):
    """Attach Windows resource limits. Return a cleanup function, or None if unavailable."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class BasicLimits(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimits),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k.SetInformationJobObject.restype = wintypes.BOOL
        k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k.AssignProcessToJobObject.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CloseHandle.restype = wintypes.BOOL

        job = k.CreateJobObjectW(None, None)
        if not job:
            return None
        try:
            info = ExtendedLimits()
            # Active process limit, process memory limit, kill on job close.
            info.BasicLimitInformation.LimitFlags = 0x0008 | 0x0100 | 0x2000
            info.BasicLimitInformation.ActiveProcessLimit = 1
            info.ProcessMemoryLimit = MEMORY_LIMIT
            ok = k.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
            if not ok or not k.AssignProcessToJobObject(job, int(proc._handle)):
                k.CloseHandle(job)
                return None
        except Exception:
            k.CloseHandle(job)
            return None

        def close():
            k.CloseHandle(job)
        return close
    except Exception:
        return None


def run_sandboxed(script, workspace, source=None, timeout=None):
    import subprocess, threading, time

    workspace = os.path.realpath(os.path.abspath(workspace))
    if source is None:
        with open(script, "rb") as f:
            source = f.read()
    if timeout is None:
        timeout = TIMEOUT
    bootstrap = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aru_sandbox.py")
    cmd = [sys.executable, "-I", "-S", "-B", "-X", "utf8", bootstrap]
    data = json.dumps({
        "workspace": workspace,
        "script": script,
        "source": base64.b64encode(source).decode("ascii"),
    }).encode("utf-8")

    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=workspace, env=minimal_env(workspace), close_fds=True, **kwargs
    )
    close_job = None
    out = [bytearray(), bytearray()]
    truncated = [False, False]

    def drain(pipe, index):
        try:
            fd = pipe.fileno()
            while True:
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                remaining = CAPTURE_LIMIT - len(out[index])
                if remaining > 0:
                    out[index].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    truncated[index] = True
        except (OSError, ValueError):
            pass

    def feed():
        try:
            proc.stdin.write(data)
            proc.stdin.close()
        except (OSError, ValueError):
            pass

    threads = [
        threading.Thread(target=drain, args=(proc.stdout, 0), daemon=True),
        threading.Thread(target=drain, args=(proc.stderr, 1), daemon=True),
        threading.Thread(target=feed, daemon=True),
    ]
    try:
        # The child waits for stdin, so limits are in place before user code runs.
        close_job = _create_job(proc)
        for t in threads:
            t.start()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        for t in threads:
            t.join(timeout=2)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if close_job:
            close_job()
        for t in threads:
            if t.ident is not None:
                t.join(timeout=0.2)
        for pipe, t in ((proc.stdout, threads[0]), (proc.stderr, threads[1]), (proc.stdin, threads[2])):
            if not t.is_alive():
                try:
                    pipe.close()
                except OSError:
                    pass

    output = bytes(out[0]).decode("utf-8", errors="replace") + bytes(out[1]).decode("utf-8", errors="replace")
    if len(output) > 3000 or any(truncated):
        marker = "\n[Output truncated by ARU sandbox]"
        return output[:3000 - len(marker)] + marker
    return output if output else "No output."


if __name__ == "__main__":
    _child_main()
