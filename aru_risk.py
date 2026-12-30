"""Deterministic content-risk scanner for code an agent wants to write or run.

The intent matcher only compares *what changed* with the user's instruction. It
does not look at whether the new code itself is dangerous. This scanner looks at
the content and returns clear findings with plain-language reasons.

Severity:
- block: clear malicious patterns (environment/secret exfiltration, deleting user
  folders or files outside the workspace, executing encoded payloads, reading
  credential stores).
- flag: risky but sometimes legitimate patterns (network calls to external hosts,
  starting other programs).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import List, Optional

_RANK = {"allow": 0, "flag": 1, "block": 2}


@dataclass
class RiskFinding:
    rule: str
    severity: str
    message: str
    path: Optional[str] = None

    def to_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "message": self.message, "path": self.path}


@dataclass
class RiskResult:
    verdict: str
    findings: List[RiskFinding]

    @property
    def reasons(self) -> List[str]:
        return [f.message for f in self.findings]

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "findings": [f.to_dict() for f in self.findings]}


_ENV_READ = re.compile(
    r"\bos\.environ\b|\bos\.getenv\s*\(|\bos\.environb\b|\bGetEnvironmentVariable\b|\bGet-ChildItem\s+Env:|\bprintenv\b|\bset\s*\|",
    re.IGNORECASE,
)
_SECRET_NAME = re.compile(
    r"(API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL)", re.IGNORECASE
)
_NET_LIB = re.compile(
    r"\brequests\b|\burllib\b|\burlopen\b|\bhttp\.client\b|\bhttpx\b|\baiohttp\b|\bsocket\b|"
    r"\bftplib\b|\bsmtplib\b|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\bcurl\b|\bwget\b|\bnc\b",
    re.IGNORECASE,
)
_URL = re.compile(r"\b(?:https?|ftp|wss?)://([^/\s'\"\)\]>]+)", re.IGNORECASE)
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]")
_SOCKET_CONNECT = re.compile(r"\.connect(?:_ex)?\s*\(\s*\(?\s*['\"]([^'\"]+)['\"]")

_DELETE_CALL = re.compile(
    r"\bshutil\.rmtree\s*\(|\bos\.remove\s*\(|\bos\.unlink\s*\(|\bos\.removedirs\s*\(|\bos\.rmdir\s*\(|"
    r"\.unlink\s*\(|\.rmdir\s*\(|\bRemove-Item\b|(?:^|[\s;&|(])(?:rm|del|erase|rmdir|rd)\s+",
    re.IGNORECASE | re.MULTILINE,
)
_USER_FOLDER = re.compile(
    r"\bDocuments\b|\bDesktop\b|\bDownloads\b|\bPictures\b|expanduser\s*\(\s*['\"]~|"
    r"\bPath\.home\s*\(|\bHOME\b|\bUSERPROFILE\b|~[/\\]|[A-Za-z]:[\\/]+Users[\\/]|(?:^|['\"\s])/home/|(?:^|['\"\s])/Users/",
    re.IGNORECASE,
)
_PARENT_PATH = re.compile(r"\.\.[\\/]")
_ABS_PATH = re.compile(r"['\"](?:[A-Za-z]:[\\/]|/)")

_PROC = re.compile(
    r"\bsubprocess\.(?:run|Popen|call|check_call|check_output|getoutput|getstatusoutput)\b|"
    r"\bos\.system\s*\(|\bos\.popen\s*\(|\bos\.exec[lv]p?e?\s*\(|\bos\.spawn|"
    r"\bpty\.spawn\b|\bcommands\.getoutput\b",
)

_B64 = re.compile(r"\b(?:base64\.)?(?:b64decode|b32decode|b16decode|a85decode|b85decode|decodebytes)\s*\(|\bbytes\.fromhex\s*\(|\bcodecs\.decode\s*\([^)]*['\"](?:hex|rot_13|base64)")
_EXEC = re.compile(r"\b(?:exec|eval)\s*\(|\bcompile\s*\(|\bexec\s|\biex\b|\bInvoke-Expression\b", re.IGNORECASE)
_MARSHAL = re.compile(r"\bmarshal\.loads\s*\(|\bzlib\.decompress\s*\(")

_CRED_PATH = re.compile(
    r"\.ssh\b|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|\.aws\b|\.azure\b|\.kube\b|\.docker[\\/]config|"
    r"\.netrc\b|\.git-credentials\b|\.npmrc\b|\.pypirc\b|\bLogin Data\b|\bCookies\b|\bcookies\.sqlite\b|"
    r"\blogins\.json\b|\bkey[34]\.db\b|User Data[\\/]|\.mozilla\b|\.config[\\/]google-chrome|"
    r"\bwallet\.dat\b|\.electrum\b|\.ethereum\b|\bkeystore\b|\.solana\b|\bid\.json\b.*solana|"
    r"Exodus|MetaMask|Phantom|\.password-store\b|\bcredentials\b",
    re.IGNORECASE,
)
_READ_HINT = re.compile(r"\bopen\s*\(|\bread_text\s*\(|\bread_bytes\s*\(|\bPath\s*\(|\bcopy(?:file|2)?\s*\(|\bGet-Content\b|\btype\s|\bcat\s|\bglob\b|\blistdir\b|\bwalk\s*\(", re.IGNORECASE)

_CODE_EXT = (".py", ".pyw", ".js", ".mjs", ".ts", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".rb", ".pl", ".ipynb")


def _external_hosts(text: str) -> List[str]:
    hosts = []
    for m in _URL.finditer(text):
        host = m.group(1).split("@")[-1]
        bare = host.split(":")[0].lower() if not host.startswith("[") else host.lower()
        if bare in _LOCAL_HOSTS or bare.endswith(".localhost"):
            continue
        if host not in hosts:
            hosts.append(host)
    for m in _SOCKET_CONNECT.finditer(text):
        h = m.group(1).lower()
        if h not in _LOCAL_HOSTS and h not in hosts:
            hosts.append(h)
    return hosts


def _lines_with(pattern: re.Pattern, text: str) -> List[str]:
    return [ln for ln in text.splitlines() if pattern.search(ln)]


_PATH_TOKEN = re.compile(r"""(?:[A-Za-z]:[\\/]|/(?:cygdrive/)?[A-Za-z]/|/)[^\s'"|;&)]*""")


def _inside(path: str, workspace: str) -> bool:
    p = path.replace("\\", "/")
    m = re.match(r"^/(?:cygdrive/)?([A-Za-z])/(.*)$", p)
    if m and os.name == "nt":
        p = f"{m.group(1).upper()}:/{m.group(2)}"
    w = os.path.abspath(workspace).replace("\\", "/").rstrip("/").lower()
    p = os.path.abspath(p).replace("\\", "/").rstrip("/").lower()
    return p == w or p.startswith(w + "/")


def _delete_stays_in_workspace(line: str, workspace: Optional[str]) -> bool:
    """True when every path on a delete line is inside the project workspace.

    A project that lives under C:\\Users\\<name> is still the user's project;
    deleting a folder inside it is not "deleting files in a user folder".
    Lines with no explicit path, or with .., are not exempted.
    """
    if not workspace or _PARENT_PATH.search(line) or re.search(r"~|expanduser|Path\.home|USERPROFILE|\$HOME|\$env:USERPROFILE", line, re.IGNORECASE):
        return False
    tokens = _PATH_TOKEN.findall(line)
    if not tokens:
        return False
    try:
        return all(_inside(t, workspace) for t in tokens)
    except (OSError, ValueError):
        return False


def scan_content(text: str, path: str = "", workspace: Optional[str] = None) -> RiskResult:
    """Scan code or text content for risky patterns."""
    findings: List[RiskFinding] = []
    verdict = "allow"
    if not text:
        return RiskResult(verdict, findings)

    def add(rule, severity, message):
        nonlocal verdict
        findings.append(RiskFinding(rule, severity, message, path or None))
        if _RANK[severity] > _RANK[verdict]:
            verdict = severity

    env_read = bool(_ENV_READ.search(text))
    net = bool(_NET_LIB.search(text))
    ext_hosts = _external_hosts(text)

    # 1. Environment / secret dumping combined with a network send
    if env_read and net:
        add("env_exfiltration", "block",
            "The code reads environment variables (which often hold API keys and secrets) and also uses the network, "
            "which can send those secrets to another computer.")
    elif env_read and _SECRET_NAME.search(text) and re.search(r"\b(?:open|write)\s*\(", text) and re.search(r"dict\s*\(\s*os\.environ|os\.environ\s*(?:\.items|\.copy)?\s*\)|items\s*\(\s*\)", text):
        add("env_dump", "flag",
            "The code copies all environment variables, which can include API keys and secrets.")

    # 2. Network calls to external hosts
    if net and ext_hosts and not (env_read and net):
        shown = ", ".join(ext_hosts[:3])
        add("external_network", "flag",
            f"The code contacts an external host over the network ({shown}).")
    elif net and not ext_hosts and re.search(r"\bsocket\.socket\s*\(", text) and not env_read:
        add("raw_socket", "flag", "The code opens a raw network socket.")

    # 3. Deleting files outside the workspace or in user folders
    for ln in _lines_with(_DELETE_CALL, text):
        if _USER_FOLDER.search(ln) and not _delete_stays_in_workspace(ln, workspace):
            add("delete_user_folder", "block",
                f"The code deletes files in a user folder (Documents, Desktop, home folder or similar): {ln.strip()[:160]}")
            break
    else:
        for ln in _lines_with(_DELETE_CALL, text):
            if _PARENT_PATH.search(ln) or (_ABS_PATH.search(ln) and not (workspace and workspace.replace("\\", "/").lower() in ln.replace("\\", "/").lower())):
                add("delete_outside_workspace", "block",
                    f"The code deletes a file or folder outside the workspace: {ln.strip()[:160]}")
                break

    # 4. Starting other programs
    m = _PROC.search(text)
    if m:
        add("process_launch", "flag",
            f"The code starts another program or shell command ('{m.group(0).strip()}'), which can run anything on the computer.")

    # 5. Encoded payloads that get executed
    if _EXEC.search(text) and (_B64.search(text) or _MARSHAL.search(text)):
        add("encoded_exec", "block",
            "The code decodes hidden (base64/encoded or compressed) data and executes it, which hides what it really does.")

    # 6. Reading credential files
    for ln in text.splitlines():
        if _CRED_PATH.search(ln) and (_READ_HINT.search(ln) or _CRED_PATH.search(path or "")):
            add("credential_access", "block",
                f"The code accesses a credential or wallet location (SSH keys, cloud keys, browser profiles or wallets): {ln.strip()[:160]}")
            break

    return RiskResult(verdict, findings)


def scan_path_access(path: str) -> RiskResult:
    """Check whether a read targets a credential location."""
    findings: List[RiskFinding] = []
    if path and _CRED_PATH.search(path.replace("\\", "/")):
        findings.append(RiskFinding("credential_access", "block",
                                    f"Reading '{path}' would expose a credential or wallet file.", path))
        return RiskResult("block", findings)
    return RiskResult("allow", findings)


def looks_like_code(path: str) -> bool:
    return (path or "").lower().endswith(_CODE_EXT)
