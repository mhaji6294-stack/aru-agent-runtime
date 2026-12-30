import os

def normalize(path):
    raw = os.fsdecode(os.fspath(path))
    if "\x00" in raw:
        raise PermissionError("Path traversal denied.")
    if os.name == "nt":
        # Reject UNC/device paths and alternate data streams.
        portable = raw.replace("/", "\\")
        drive, rest = os.path.splitdrive(portable)
        if portable.startswith("\\\\") or ":" in rest:
            raise PermissionError("Path traversal denied.")
    return os.path.normcase(os.path.realpath(os.path.abspath(raw)))

def within(path, root):
    try:
        p = normalize(path)
        r = normalize(root)
        return os.path.commonpath([p, r]) == r
    except (OSError, ValueError, TypeError, PermissionError):
        return False

def resolve_workspace(workspace, path):
    root = normalize(workspace)
    if not isinstance(path, (str, os.PathLike)):
        raise PermissionError("Path traversal denied.")
    raw = os.fsdecode(os.fspath(path))
    try:
        normalize(raw) if os.path.isabs(raw) else None
        if os.name == "nt":
            portable = raw.replace("/", "\\")
            drive, rest = os.path.splitdrive(portable)
            if portable.startswith("\\\\") or ":" in rest:
                raise PermissionError("Path traversal denied.")
        full = normalize(os.path.join(root, raw))
        if os.path.commonpath([full, root]) != root:
            raise PermissionError("Path traversal denied.")
    except (ValueError, TypeError, OSError):
        raise PermissionError("Path traversal denied.")
    # A hard link can point to a file outside the workspace without showing it in the path.
    try:
        st = os.stat(full)
    except FileNotFoundError:
        st = None
    except OSError:
        raise PermissionError("Path traversal denied.")
    if st is not None:
        import stat
        if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
            raise PermissionError("Hard-linked files are not allowed in the workspace.")
    return full
