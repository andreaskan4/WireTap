"""
Extra analysis on top of the basic tracker:

  * Domains     - which sites each device visits (TLS SNI, HTTP Host, DNS queries)
  * Programs    - which program on *this* machine owns each connection (psutil)
  * Alerts      - new devices, ARP spoofing, unencrypted logins, foreign DNS servers, plain HTTP

Everything here works on metadata. Encrypted traffic (HTTPS, QUIC, messaging apps)
cannot be read; only the destination name, sizes and timing are visible.
"""

import base64
import re
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field

try:
    import psutil
except ImportError:          # the Programs feature just switches off
    psutil = None


# --------------------------------------------------------------------------- #
# TLS ClientHello -> server name (SNI)
# --------------------------------------------------------------------------- #

def tls_record_length(data: bytes) -> int | None:
    """If data starts a TLS handshake record holding a ClientHello, its full length."""
    if len(data) >= 6 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01:
        return 5 + struct.unpack(">H", data[3:5])[0]
    return None


def parse_sni(data: bytes) -> str | None:
    """Extract the server name from a (possibly truncated) TLS ClientHello."""
    try:
        if tls_record_length(data) is None:
            return None
        p = 5 + 4 + 2 + 32                           # record hdr, handshake hdr, version, random
        p += 1 + data[p]                             # session id
        p += 2 + struct.unpack(">H", data[p:p + 2])[0]   # cipher suites
        p += 1 + data[p]                             # compression methods
        end = min(len(data), p + 2 + struct.unpack(">H", data[p:p + 2])[0])
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", data[p:p + 4])
            p += 4
            if etype == 0 and p + 5 <= len(data):    # server_name
                nlen = struct.unpack(">H", data[p + 3:p + 5])[0]
                name = data[p + 5:p + 5 + nlen]
                if len(name) == nlen:
                    return name.decode("ascii", errors="replace").lower()
                return None
            p += elen
    except (IndexError, struct.error):
        pass
    return None


# --------------------------------------------------------------------------- #
# Plain-text protocols
# --------------------------------------------------------------------------- #

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ", b"CONNECT ")
PASSWORD_FIELD = re.compile(rb"(?:^|[&?\s\"'])(pass(?:word|wd)?|pwd|passphrase)=", re.I)


def parse_http_request(data: bytes) -> dict | None:
    if not data.startswith(HTTP_METHODS):
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ")
    req = {"method": parts[0].decode(errors="replace"),
           "path": parts[1].decode(errors="replace")[:200] if len(parts) > 1 else "",
           "host": "", "basic_user": None, "password_field": False}
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        k, v = k.strip().lower(), v.strip()
        if k == b"host":
            req["host"] = v.decode(errors="replace").split(":")[0].lower()
        elif k == b"authorization" and v.lower().startswith(b"basic "):
            try:
                req["basic_user"] = base64.b64decode(v[6:]).split(b":", 1)[0].decode(errors="replace")
            except ValueError:
                req["basic_user"] = "?"
    if PASSWORD_FIELD.search(body) or PASSWORD_FIELD.search(parts[1] if len(parts) > 1 else b""):
        req["password_field"] = True
    return req


# port -> (protocol name, regex matching a login command, group index of the user name or None)
CLEARTEXT_LOGINS = {
    21: ("FTP", re.compile(rb"^USER (\S+)", re.I | re.M), 1),
    23: ("Telnet", None, None),
    110: ("POP3", re.compile(rb"^USER (\S+)", re.I | re.M), 1),
    143: ("IMAP", re.compile(rb"^\S+ LOGIN \"?([^\s\"]+)", re.I | re.M), 1),
    25: ("SMTP", re.compile(rb"^AUTH (PLAIN|LOGIN)", re.I | re.M), None),
    587: ("SMTP", re.compile(rb"^AUTH (PLAIN|LOGIN)", re.I | re.M), None),
    513: ("rlogin", None, None),
}


# --------------------------------------------------------------------------- #
# Programs on this machine
# --------------------------------------------------------------------------- #

class ProcessMapper(threading.Thread):
    """Keeps a (proto, local port) -> program table fresh from the OS connection list."""

    def __init__(self, interval: float = 1.0):
        super().__init__(daemon=True)
        self.interval = interval
        self.table: dict[tuple[str, int], tuple[str, int]] = {}
        self.available = psutil is not None
        self._proc_names: dict[int, str] = {}
        self._wake = threading.Event()
        self.on_refresh = None          # called after each refresh

    def refresh_soon(self):
        self._wake.set()

    def _proc_name(self, pid: int) -> str:
        if pid not in self._proc_names:
            try:
                self._proc_names[pid] = psutil.Process(pid).name()
            except (psutil.Error, OSError):
                self._proc_names[pid] = f"pid {pid}"
        return self._proc_names[pid]

    def refresh(self):
        table = {}
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError):
            return
        for c in conns:
            if c.pid and c.laddr:
                proto = "TCP" if c.type == 1 else "UDP"      # SOCK_STREAM == 1
                table[(proto, c.laddr.port)] = (self._proc_name(c.pid), c.pid)
        self.table = table
        if len(self._proc_names) > 5000:
            self._proc_names.clear()

    def run(self):
        if not self.available:
            return
        while True:
            self.refresh()
            if self.on_refresh:
                try:
                    self.on_refresh()
                except Exception:
                    pass
            self._wake.wait(self.interval)
            self._wake.clear()
            time.sleep(0.05)            # batch bursts of new connections

    def lookup(self, proto: str, port: int):
        return self.table.get((proto, port))


def local_addresses(iface: str | None) -> set[str]:
    """All IPv4/IPv6 addresses and the MAC of an interface."""
    out = set()
    if psutil is None or not iface:
        return out
    for a in psutil.net_if_addrs().get(iface, []):
        out.add(a.address.split("%")[0].lower())
    return out


@dataclass
class Flow:
    proto: str
    local_port: int
    remote: str
    remote_port: int
    conv_key: tuple
    program: str = ""
    pid: int = 0
    packets: int = 0
    bytes: int = 0
    last: float = 0.0
    tries: int = 0


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #

@dataclass
class Alert:
    id: int
    ts: float
    level: str          # critical | warning | info
    kind: str
    message: str
    device: str = ""


class AlertBook:
    def __init__(self, limit: int = 500):
        self.alerts: deque[Alert] = deque(maxlen=limit)
        self._seen: set = set()
        self._next = 1
        self.counts = {"critical": 0, "warning": 0, "info": 0}

    def add(self, dedupe_key, level: str, kind: str, message: str, device: str = "", ts: float | None = None):
        if dedupe_key in self._seen:
            return
        self._seen.add(dedupe_key)
        self.alerts.append(Alert(self._next, ts or time.time(), level, kind, message, device))
        self._next += 1
        self.counts[level] = self.counts.get(level, 0) + 1


@dataclass
class DomainHit:
    hits: int = 0
    first: float = field(default_factory=time.time)
    last: float = field(default_factory=time.time)
    via: set = field(default_factory=set)       # sni | http | dns
