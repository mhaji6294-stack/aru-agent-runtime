"""HTTP transport for the ARU certify endpoint.

- Configurable timeout (ARU_TIMEOUT, default 60 s) and retries (ARU_RETRIES, default 1).
- Retries on connection, TLS and timeout errors.
- On connection/TLS failure, fails over to the other resolved IP addresses of the
  host. The URL keeps the real hostname, so TLS certificate verification and SNI
  still use the hostname. Certificate verification is never disabled.
- Remembers the last IP that answered for the life of the process.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import threading
import time
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import requests
import urllib3.connection
import urllib3.util.connection as urllib3_connection

DEFAULT_TIMEOUT = 60.0
DEFAULT_RETRIES = 1
DEFAULT_BACKOFF = 0.5

_lock = threading.Lock()
_last_good_ip: Dict[str, str] = {}
_route = threading.local()
_orig_create_connection = urllib3_connection.create_connection


def _routed_create_connection(address, *args, **kwargs):
    """Connect to a pinned IP for the ARU host while keeping the hostname for TLS."""
    host, port = address
    pin = getattr(_route, "pin", None)
    if pin and host == pin[0]:
        address = (pin[1], port)
    return _orig_create_connection(address, *args, **kwargs)


# urllib3.connection imported create_connection by name, so patch both places.
urllib3_connection.create_connection = _routed_create_connection
urllib3.connection.create_connection = _routed_create_connection


def get_timeout() -> float:
    try:
        value = float(os.environ.get("ARU_TIMEOUT", DEFAULT_TIMEOUT))
        return value if value > 0 else DEFAULT_TIMEOUT
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT


def get_retries() -> int:
    try:
        return max(0, int(os.environ.get("ARU_RETRIES", DEFAULT_RETRIES)))
    except (TypeError, ValueError):
        return DEFAULT_RETRIES


def get_backoff() -> float:
    try:
        return max(0.0, float(os.environ.get("ARU_RETRY_BACKOFF", DEFAULT_BACKOFF)))
    except (TypeError, ValueError):
        return DEFAULT_BACKOFF


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def resolve_ips(host: str, port: int) -> List[str]:
    """Return all resolved addresses for host, last known good first."""
    if not host or _is_ip_literal(host) or host.lower() == "localhost":
        return []
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError):
        return []
    ips: List[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    good = _last_good_ip.get(host)
    if good and good in ips:
        ips.remove(good)
        ips.insert(0, good)
    return ips


def last_good_ip(host: str) -> Optional[str]:
    return _last_good_ip.get(host)


class TransportFailure(Exception):
    """All attempts failed. kind is 'timeout' or 'unreachable'."""

    def __init__(self, kind: str, message: str, attempts: list):
        super().__init__(message)
        self.kind = kind
        self.attempts = attempts


_TIMEOUT_ERRORS = (requests.exceptions.Timeout, requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout)


def post_json(url: str, payload: dict, headers: dict, timeout: Optional[float] = None,
              retries: Optional[int] = None) -> requests.Response:
    """POST JSON with timeout, retries and per-IP failover. Returns the raw response
    (any HTTP status). Raises TransportFailure if no response was received."""
    timeout = get_timeout() if timeout is None else timeout
    retries = get_retries() if retries is None else retries
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    ips = resolve_ips(host, port) if parts.scheme in ("http", "https") else []

    total = 1 + retries
    attempts = []
    ip_index = 0
    last_kind = "unreachable"
    backoff = get_backoff()

    for attempt in range(total):
        ip = ips[ip_index % len(ips)] if ips else None
        _route.pin = (host, ip) if ip else None
        started = time.monotonic()
        try:
            resp = requests.post(url, json=payload, headers=headers, timeout=timeout, verify=True)
            if ip:
                with _lock:
                    _last_good_ip[host] = ip
            resp.aru_attempts = attempts + [{"ip": ip, "result": f"HTTP {resp.status_code}",
                                             "seconds": round(time.monotonic() - started, 2)}]
            resp.aru_ip = ip
            return resp
        except _TIMEOUT_ERRORS as e:
            last_kind = "timeout"
            attempts.append({"ip": ip, "result": "timeout", "error": type(e).__name__,
                             "seconds": round(time.monotonic() - started, 2)})
            # A timeout is usually a slow server, so retry the same IP first.
        except (requests.exceptions.SSLError, requests.exceptions.ConnectionError) as e:
            last_kind = "unreachable"
            attempts.append({"ip": ip, "result": "connection_error", "error": type(e).__name__,
                             "seconds": round(time.monotonic() - started, 2)})
            ip_index += 1  # try the other resolved IP next
        except requests.exceptions.RequestException as e:
            last_kind = "unreachable"
            attempts.append({"ip": ip, "result": "request_error", "error": type(e).__name__,
                             "seconds": round(time.monotonic() - started, 2)})
            ip_index += 1
        finally:
            _route.pin = None
        if attempt < total - 1 and backoff:
            time.sleep(backoff * (attempt + 1))

    summary = "; ".join(
        f"attempt {i + 1} via {a['ip'] or host}: {a['result']} ({a.get('error', '')}) after {a['seconds']}s"
        for i, a in enumerate(attempts)
    )
    raise TransportFailure(last_kind, summary, attempts)
