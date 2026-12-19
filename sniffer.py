#!/usr/bin/env python3
"""
Network "who talks to whom" sniffer built on scapy.

Captures packets on an interface, records them (pcap + CSV), and shows a live
dashboard of:
  * conversations   - which host talks to which host, over what protocol/service
  * hosts           - every IP seen, its MAC and any hostname learned
  * recent packets  - a rolling feed of the latest packets

Hostnames are learned passively from DNS/mDNS answers seen on the wire, and
optionally by reverse-DNS lookups (--resolve).

Must be run as root (or with CAP_NET_RAW):  sudo python3 sniffer.py -i wlan0
Only sniff networks you own or are authorized to monitor.
"""

import argparse
import csv
import ipaddress
import json
import os
import random
import re
import socket
import struct
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime

from scapy.all import (
    ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, AsyncSniffer, Ether, IPv6,
    PcapWriter, conf, get_if_addr, get_if_hwaddr,
)
from scapy.layers.dhcp import BOOTP, DHCP

from devicetype import UA_RX
from insights import (
    CLEARTEXT_LOGINS, AlertBook, DomainHit, Flow, ProcessMapper, parse_http_request, parse_sni,
    tls_record_length,
)

try:
    from rich.console import Console, Group
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    HAVE_RICH = True
except ImportError:
    HAVE_RICH = False


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

@dataclass
class Conversation:
    a: str
    b: str
    proto: str
    service: str
    packets: int = 0
    bytes: int = 0
    a_to_b: int = 0          # packets sent a -> b
    b_to_a: int = 0          # packets sent b -> a
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    programs: set = field(default_factory=set)   # programs on this machine using it
    domains: set = field(default_factory=set)    # site names seen in it (TLS SNI / HTTP Host)
    noise: bool = False                          # LAN discovery chatter (mDNS, NetBIOS, SSDP, ...)


@dataclass
class Host:
    addr: str
    mac: str = ""
    name: str = ""
    name_src: str = ""       # where the name came from: custom, dhcp, mdns, netbios, rdns, dns
    vendor: str = ""         # NIC manufacturer from the MAC address
    # clues for guessing the device type (see devicetype.py)
    services: set = field(default_factory=set)       # mDNS services it offers, e.g. _ipp
    model: str = ""                                    # model from mDNS TXT records
    dhcp_class: str = ""                               # DHCP vendor class, e.g. android-dhcp-14
    user_agents: set = field(default_factory=set)    # HTTP User-Agent strings
    ttl: int = 0                                       # IP TTL / hop limit of packets it sends
    packets_sent: int = 0
    packets_recv: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    last_seen: float = field(default_factory=time.time)


@dataclass
class PacketInfo:
    ts: float
    src: str
    dst: str
    proto: str
    sport: int | None
    dport: int | None
    length: int
    summary: str
    id: int = 0
    note: str = ""          # e.g. "TLS → www.instagram.com" or "HTTP GET example.com/"
    noise: bool = False     # LAN discovery chatter, see NOISE_PORTS


# Ports used by devices announcing / discovering each other on the LAN via broadcast or
# multicast. Rarely interesting, but very chatty. The packets are still recorded and still
# used to learn device names; the filter only hides them from the tables and the feed.
NOISE_PORTS: dict[int, str] = {
    5353: "mDNS",
    5355: "LLMNR",
    137: "NetBIOS name",
    138: "NetBIOS datagram",
    1900: "SSDP / UPnP",
    3702: "WS-Discovery",
}

# Ports that are noise only when the packet is broadcast. DHCP discover/request/offer go to
# 255.255.255.255, but renewals and replies to a known client are unicast and worth seeing.
BROADCAST_NOISE_PORTS: dict[int, str] = {
    67: "DHCP server",
    68: "DHCP client",
}


def is_broadcast(dst: str, dst_mac: str) -> bool:
    """Sent to everyone on the LAN: limited/subnet broadcast IP or the broadcast MAC."""
    return (dst == "255.255.255.255" or dst.endswith(".255")
            or dst_mac.lower() == "ff:ff:ff:ff:ff:ff")


def parse_ports(text: str) -> set[int]:
    """'5353,137-138' -> {5353, 137, 138}"""
    ports: set[int] = set()
    for part in filter(None, (x.strip() for x in text.split(","))):
        lo, _, hi = part.partition("-")
        ports.update(range(int(lo), int(hi or lo) + 1))
    return ports


_service_cache: dict[tuple[int, str], str] = {}


def service_name(port: int, proto: str) -> str:
    key = (port, proto)
    if key not in _service_cache:
        try:
            _service_cache[key] = socket.getservbyport(port, proto.lower())
        except (OSError, OverflowError):
            _service_cache[key] = str(port)
    return _service_cache[key]


def _is_local(addr: str) -> bool:
    """Only LAN hosts have a meaningful MAC: remote hosts arrive with the router's MAC."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ((ip.is_private or ip.is_link_local) and not ip.is_multicast and not ip.is_unspecified
            and addr != "255.255.255.255")


# Name sources, best first. A better source replaces a worse one.
NAME_PRIORITY = {"custom": 0, "known": 1, "dhcp": 1, "mdns": 2, "netbios": 3, "rdns-lan": 4,
                 "dns": 5, "sni": 5, "http": 5, "rdns": 6}

# Special addresses that are not devices.
KNOWN_ADDRESSES = {
    "0.0.0.0": "No address yet (DHCP)",
    "255.255.255.255": "Broadcast (everyone)",
    "224.0.0.1": "All hosts (multicast)",
    "224.0.0.251": "mDNS (multicast)",
    "224.0.0.252": "LLMNR (multicast)",
    "239.255.255.250": "SSDP/UPnP (multicast)",
    "ff02::1": "All nodes (IPv6 multicast)",
    "ff02::2": "All routers (IPv6 multicast)",
    "ff02::fb": "mDNS (IPv6 multicast)",
    "ff02::1:2": "DHCPv6 (multicast)",
    "ff:ff:ff:ff:ff:ff": "Broadcast (everyone)",
}

_VENDOR_SUFFIX = re.compile(
    r"[,.]?\s*\b(inc|incorporated|corp|corporation|co|ltd|limited|llc|gmbh|ag|s\.?a|b\.?v|"
    r"technologies|technology|electronics|international|holdings|group)\b\.?", re.I)


def mac_vendor(mac: str) -> str:
    """Manufacturer for a MAC address, 'Private MAC' for randomized ones, '' if unknown."""
    try:
        first = int(mac[:2], 16)
    except ValueError:
        return ""
    if first & 1:
        return ""                       # multicast / broadcast
    if first & 2:
        return "Private MAC"            # locally administered = randomized (phones, laptops)
    try:
        full = conf.manufdb._get_manuf(mac)
    except Exception:
        return ""
    if not full or full.lower().startswith(mac[:8].lower()) or ":" in full:
        return ""
    short = _VENDOR_SUFFIX.sub("", full).strip(" ,.")
    return short or full


def _probeable(addr: str) -> bool:
    """LAN unicast IPv4 addresses that can sensibly be asked for their name."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return (ip.version == 4 and ip.is_private and not ip.is_multicast and not ip.is_unspecified
            and not addr.endswith(".255"))


def _clean_name(name) -> str:
    if isinstance(name, bytes):
        name = name.decode(errors="replace")
    name = str(name).strip().rstrip(".")
    if name.endswith(".local"):
        name = name[:-6]
    return name[:80]


def real_user_ids() -> tuple[int, int] | None:
    """The (uid, gid) of the person who started us via sudo or pkexec, if we run as root for them."""
    if os.geteuid() != 0:
        return None
    if os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
        return int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    if os.environ.get("PKEXEC_UID"):
        import pwd
        uid = int(os.environ["PKEXEC_UID"])
        try:
            return uid, pwd.getpwuid(uid).pw_gid
        except KeyError:
            return None
    return None


def give_to_user(path: str) -> None:
    """Files we create as root (captures, settings) should belong to the real user."""
    ids = real_user_ids()
    if ids:
        try:
            os.chown(path, *ids)
        except OSError:
            pass


def save_json(path: str, data) -> None:
    """Write JSON atomically and hand the file to the real user."""
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)
    give_to_user(path)


def mdns_reverse(addr: str, timeout: float = 1.0) -> str:
    """Ask a device for its own name with a unicast mDNS reverse (PTR) query."""
    rev = ".".join(reversed(addr.split("."))) + ".in-addr.arpa"
    q = bytes(DNS(id=random.randint(1, 65535), rd=0, qd=DNSQR(qname=rev, qtype="PTR")))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(q, (addr, 5353))
        data, _ = sock.recvfrom(4096)
    dns = DNS(data)
    records = dns.an if isinstance(dns.an, list) else list(_iter_chain(dns.an))
    for rr in records:
        if getattr(rr, "type", None) == 12:      # PTR
            return _clean_name(rr.rdata)
    return ""


def netbios_name(addr: str, timeout: float = 1.0) -> str:
    """NetBIOS node-status query (what Windows machines and Samba answer to)."""
    tid = random.randint(1, 65535)
    star = b"\x20" + b"CK" + b"AA" * 15 + b"\x00"          # encoded name "*"
    q = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + star + struct.pack(">HH", 0x21, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(q, (addr, 137))
        data, _ = sock.recvfrom(4096)
    if len(data) < 57:
        return ""
    count, off = data[56], 57
    for _ in range(count):
        entry = data[off:off + 18]
        off += 18
        if len(entry) < 18:
            break
        name, suffix, flags = entry[:15], entry[15], struct.unpack(">H", entry[16:18])[0]
        if suffix == 0x00 and not flags & 0x8000:          # workstation name, not a group
            return name.decode(errors="replace").strip()
    return ""


def pick_service_port(sport: int, dport: int) -> int:
    """Guess the 'server' side port: the well-known / lower one."""
    return min(sport, dport)


# --------------------------------------------------------------------------- #
# Packet tracker
# --------------------------------------------------------------------------- #

class Tracker:
    def __init__(self, resolve: bool, recent: int, probe: bool = True,
                 names_file: str | None = None, my_addrs=(), gateway: str | None = None,
                 programs: bool = False, known_file: str | None = None, keep_packets: int = 2000,
                 noise_ports=None):
        self.lock = threading.Lock()
        self.noise_ports: set[int] = set(NOISE_PORTS if noise_ports is None else noise_ports)
        self.noise_packets = 0
        self.noise_bytes = 0
        self.gateway = gateway
        self.alerts = AlertBook()
        self.domains: dict[str, dict[str, DomainHit]] = {}     # device -> site -> hits
        self.flows: dict[tuple, Flow] = {}                     # connections of this machine
        self._pending_flows: dict[tuple, float] = {}
        self._tls_buf: dict[tuple, bytearray] = {}
        self.ip_macs: dict[str, str] = {}                      # from ARP, for spoofing detection
        self.lan_macs: set[str] = set()                        # MACs seen with a LAN address
        self.packet_store: dict[int, object] = {}              # id -> raw packet, for the inspector
        self.keep_packets = keep_packets
        self._next_id = 1
        self.known_file = known_file
        self.known_macs: dict[str, dict] = {}
        self._known_existed = False
        if known_file and os.path.exists(known_file):
            try:
                with open(known_file) as f:
                    self.known_macs = json.load(f)
                self._known_existed = bool(self.known_macs)
            except (OSError, ValueError):
                pass
        self.procmap = None
        if programs:
            self.procmap = ProcessMapper()
            if self.procmap.available:
                self.procmap.on_refresh = self._resolve_pending_flows
        self.probe = probe
        self.my_addrs = set(my_addrs)
        self.names_file = names_file
        self.custom_names: dict[str, str] = {}     # key: MAC or IP (lowercase)
        self.mac_names: dict[str, tuple[str, str]] = {}   # MAC -> (name, source), e.g. from DHCP
        if names_file and os.path.exists(names_file):
            try:
                with open(names_file) as f:
                    self.custom_names = {k.lower(): str(v) for k, v in json.load(f).items() if v}
            except (OSError, ValueError) as e:
                print(f"Could not read {names_file}: {e}", file=sys.stderr)
        self.conversations: dict[tuple, Conversation] = {}
        self.hosts: dict[str, Host] = {}
        self.recent: deque[PacketInfo] = deque(maxlen=recent)
        self.total_packets = 0
        self.total_bytes = 0
        self.start = time.time()
        self.resolve = resolve
        self._resolving: set[str] = set()

    # ---- hostnames ------------------------------------------------------- #
    def learn_name(self, addr: str, name, source: str = "dns") -> None:
        """Record a name for an address; keeps the best-quality name seen so far. Call with lock held."""
        name = _clean_name(name)
        if not name:
            return
        host = self.hosts.get(addr)
        if host is None:
            host = self.hosts[addr] = Host(addr)
        cur = NAME_PRIORITY.get(host.name_src, 99)
        if not host.name or NAME_PRIORITY.get(source, 50) <= cur:
            host.name, host.name_src = name, source

    def learn_mac_name(self, mac: str, name, source: str) -> None:
        """A name tied to a MAC (e.g. DHCP hostname): applies to every IP using that MAC. Lock held."""
        name = _clean_name(name)
        if not name:
            return
        old = self.mac_names.get(mac)
        if old and NAME_PRIORITY.get(old[1], 99) < NAME_PRIORITY.get(source, 50):
            return
        self.mac_names[mac] = (name, source)
        for host in self.hosts.values():
            if host.mac == mac:
                self.learn_name(host.addr, name, source)

    def _apply_known_names(self, host: Host) -> None:
        if host.mac in self.mac_names:
            self.learn_name(host.addr, *self.mac_names[host.mac])
        custom = self.custom_names.get(host.mac.lower()) if host.mac else None
        custom = custom or self.custom_names.get(host.addr.lower())
        if custom:
            self.learn_name(host.addr, custom, "custom")

    def set_custom_name(self, key: str, name: str) -> None:
        """Give a device your own name (key = MAC or IP). Empty name removes it. Saved to names_file."""
        key = key.strip().lower()
        name = _clean_name(name)
        with self.lock:
            if name:
                self.custom_names[key] = name
            else:
                self.custom_names.pop(key, None)
            for host in self.hosts.values():
                if host.addr.lower() == key or (host.mac and host.mac.lower() == key):
                    if name:
                        self.learn_name(host.addr, name, "custom")
                    elif host.name_src == "custom":
                        host.name, host.name_src = "", ""
                        self._apply_known_names(host)
            data = dict(sorted(self.custom_names.items()))
        if self.names_file:
            save_json(self.names_file, data)

    def _lookup_names(self, addr: str, lan: bool) -> None:
        """Background name discovery for one address."""
        found: list[tuple[str, str]] = []
        if lan:
            for fn, src in ((mdns_reverse, "mdns"), (netbios_name, "netbios")):
                try:
                    name = fn(addr)
                except (OSError, ValueError, IndexError):
                    name = ""
                if name:
                    found.append((name, src))
        if lan or self.resolve:
            try:
                name = socket.gethostbyaddr(addr)[0]
                if name and name != addr:
                    found.append((name, "rdns-lan" if lan else "rdns"))
            except (OSError, UnicodeError):
                pass
        if found:
            with self.lock:
                for name, src in found:
                    self.learn_name(addr, name, src)

    def _maybe_resolve(self, addr: str) -> None:
        if addr in self._resolving or addr in self.my_addrs:
            return
        lan = self.probe and _probeable(addr)
        if not lan and not (self.resolve and ":" not in addr[:2] and not _is_local(addr)):
            return
        self._resolving.add(addr)
        threading.Thread(target=self._lookup_names, args=(addr, lan), daemon=True).start()

    def label(self, addr: str) -> str:
        host = self.hosts.get(addr)
        if host and host.name:
            return f"{addr} ({host.name})"
        if host and host.vendor:
            return f"{addr} ({host.vendor} device)"
        return addr

    # ---- packet processing ---------------------------------------------- #
    def _touch_host(self, addr: str, mac: str, now: float, sent: bool, length: int) -> None:
        host = self.hosts.get(addr)
        if host is None:
            host = self.hosts[addr] = Host(addr)
            if addr in KNOWN_ADDRESSES:
                host.name, host.name_src = KNOWN_ADDRESSES[addr], "known"
            elif addr.endswith(".255"):
                host.name, host.name_src = "Broadcast (local network)", "known"
            else:
                self._maybe_resolve(addr)
        if sent and mac and not host.mac and _is_local(addr):
            host.mac = mac
            host.vendor = mac_vendor(mac)
            self._apply_known_names(host)
            self._note_device(mac, addr)
            self.lan_macs.add(mac)
        elif sent and mac and not host.mac and ":" in addr and mac in self.lan_macs and mac != self._gateway_mac():
            host.mac = mac                    # global IPv6 address of a device on this network
            host.vendor = mac_vendor(mac)
        elif host.addr.lower() in self.custom_names and host.name_src != "custom":
            self._apply_known_names(host)
        host.last_seen = now
        if sent:
            host.packets_sent += 1
            host.bytes_sent += length
        else:
            host.packets_recv += 1
            host.bytes_recv += length

    def reset(self) -> None:
        """Forget all collected traffic. Keeps your own device names, known devices and DHCP names."""
        with self.lock:
            self.conversations.clear()
            self.hosts.clear()
            self.recent.clear()
            self.total_packets = self.total_bytes = 0
            self.noise_packets = self.noise_bytes = 0
            self.start = time.time()
            self.alerts = AlertBook()
            self.domains.clear()
            self.flows.clear()
            self._pending_flows.clear()
            self._tls_buf.clear()
            self.ip_macs.clear()
            self.packet_store.clear()
            self._resolving.clear()           # look device names up again

    # ---- insights: domains, programs, alerts ---------------------------- #
    def start_background(self) -> None:
        """Start helper threads (call after my_addrs is set)."""
        if self.procmap and self.procmap.available and not self.procmap.is_alive():
            self.procmap.start()

    def _domain_hit(self, device: str, domain: str, via: str, now: float) -> None:
        domain = domain.strip().rstrip(".").lower()
        if not domain or domain.endswith((".in-addr.arpa", ".ip6.arpa", ".local")):
            return
        per = self.domains.setdefault(device, {})
        hit = per.get(domain)
        if hit is None:
            hit = per[domain] = DomainHit(first=now, last=now)
        hit.hits += 1
        hit.last = now
        hit.via.add(via)

    def _gateway_mac(self) -> str:
        gw = self.hosts.get(self.gateway) if self.gateway else None
        return (gw.mac if gw else "") or self.ip_macs.get(self.gateway or "", "")

    def _note_device(self, mac: str, addr: str) -> None:
        """Alert when a device (MAC) shows up that was never seen before."""
        mac = mac.lower()
        if mac in self.known_macs:
            self.known_macs[mac]["ip"] = addr
            return
        vendor = mac_vendor(mac)
        self.known_macs[mac] = {"ip": addr, "vendor": vendor,
                                "first_seen": datetime.now().isoformat(timespec="seconds")}
        mine = mac in {a.lower() for a in self.my_addrs}
        if not mine and (self._known_existed or time.time() - self.start > 60):   # quiet first minute of a first run
            what = ("device with a private (randomized) MAC" if vendor == "Private MAC"
                    else f"{vendor} device" if vendor else "device")
            self.alerts.add(("new", mac), "info" if vendor == "Private MAC" else "warning", "New device",
                            f"New {what} joined the network: {addr} ({mac})", addr)
        if self.known_file:
            try:
                save_json(self.known_file, self.known_macs)
            except OSError:
                pass

    def _check_arp(self, arp, now: float) -> None:
        ip, mac = arp.psrc, arp.hwsrc.lower()
        if ip in ("0.0.0.0", "") or not mac or mac == "00:00:00:00:00:00":
            return
        old = self.ip_macs.get(ip)
        if old and old != mac:
            is_gw = ip == self.gateway
            msg = (f"{'Your router ' if is_gw else ''}{self.label(ip)} changed MAC address from {old} "
                   f"({mac_vendor(old) or 'unknown vendor'}) to {mac} ({mac_vendor(mac) or 'unknown vendor'}).")
            msg += (" Another device may be pretending to be your router to intercept traffic (ARP spoofing)."
                    if is_gw else " This can be a re-connected device, or ARP spoofing.")
            self.alerts.add(("arp", ip, frozenset((old, mac))), "critical" if is_gw else "warning",
                            "Possible ARP spoofing" if is_gw else "MAC address changed", msg, ip, ts=now)
        self.ip_macs[ip] = mac

    def _inspect_payload(self, data: bytes, src, dst, proto, sport, dport, now, conv) -> str:
        """Look at unencrypted bits of a TCP payload. Returns a short note for the packet feed."""
        fkey = (src, sport, dst, dport)
        buf = self._tls_buf.get(fkey)
        if buf is not None or tls_record_length(data):
            # TLS ClientHello: the site name (SNI) is readable; it may span several segments
            buf = (buf or bytearray()) + data
            need = tls_record_length(bytes(buf[:6])) or 0
            sni = parse_sni(bytes(buf))
            if sni or len(buf) >= need or len(buf) > 16384:
                self._tls_buf.pop(fkey, None)
            else:
                if len(self._tls_buf) > 5000:
                    self._tls_buf.clear()
                self._tls_buf[fkey] = buf
            if sni:
                self._domain_hit(src, sni, "sni", now)
                self.learn_name(dst, sni, "sni")
                conv.domains.add(sni)
                return f"TLS hello → {sni}"
            return ""

        if dport in CLEARTEXT_LOGINS:
            name, rx, grp = CLEARTEXT_LOGINS[dport]
            if rx is None:
                self.alerts.add(("clear", src, dst, name), "warning", "Unencrypted login",
                                f"{name} session from {self.label(src)} to {self.label(dst)}: everything, "
                                f"including passwords, is sent unencrypted.", src, ts=now)
                return f"{name} (unencrypted)"
            m = rx.search(data)
            if m:
                user = m.group(grp).decode(errors="replace")[:60] if grp else ""
                self.alerts.add(("clear", src, dst, name, user), "warning", "Unencrypted login",
                                f"{name} login{' as ' + repr(user) if user else ''} from {self.label(src)} to "
                                f"{self.label(dst)} is unencrypted: the password is readable on the network.",
                                src, ts=now)
                return f"{name} login (unencrypted)"

        req = parse_http_request(data)
        if req:
            m = UA_RX.search(data)
            if m and src in self.hosts and len(self.hosts[src].user_agents) < 5:
                self.hosts[src].user_agents.add(m.group(1).decode(errors="replace"))
            host = req["host"] or dst
            if req["host"]:
                self._domain_hit(src, host, "http", now)
                self.learn_name(dst, host, "http")
                conv.domains.add(host)
            if req["basic_user"] is not None:
                self.alerts.add(("basic", src, host, req["basic_user"]), "warning", "Unencrypted login",
                                f"HTTP login as {req['basic_user']!r} from {self.label(src)} to {host} is "
                                f"unencrypted (HTTP Basic auth): the password is readable on the network.",
                                src, ts=now)
            elif req["password_field"]:
                self.alerts.add(("form", src, host), "warning", "Unencrypted login",
                                f"{self.label(src)} sent a password to {host} over plain HTTP: "
                                f"it is readable on the network.", src, ts=now)
            else:
                self.alerts.add(("http", src, host), "info", "Plain HTTP",
                                f"{self.label(src)} uses unencrypted HTTP with {host}", src, ts=now)
            return f"HTTP {req['method']} {host}{req['path'][:60]}"
        return ""

    def _track_flow(self, src, dst, proto, sport, dport, length, now, conv_key) -> None:
        """Connections of this machine, so they can be matched to the program that owns them."""
        if src in self.my_addrs:
            lport, remote, rport = sport, dst, dport
        elif dst in self.my_addrs:
            lport, remote, rport = dport, src, sport
        else:
            return
        k = (proto, lport, remote, rport)
        f = self.flows.get(k)
        if f is None:
            if len(self.flows) > 50000:
                cutoff = now - 600
                self.flows = {fk: fv for fk, fv in self.flows.items() if fv.last > cutoff}
            f = self.flows[k] = Flow(proto, lport, remote, rport, conv_key)
        f.packets += 1
        f.bytes += length
        f.last = now
        if not f.program:
            hit = self.procmap.lookup(proto, lport)
            if hit:
                self._assign_program(f, hit)
            elif k not in self._pending_flows:
                self._pending_flows[k] = time.time()
                self.procmap.refresh_soon()

    def _assign_program(self, f: Flow, hit) -> None:
        f.program, f.pid = hit
        conv = self.conversations.get(f.conv_key)
        if conv is not None:
            conv.programs.add(f.program)

    def _resolve_pending_flows(self) -> None:
        with self.lock:
            now = time.time()
            for k, since in list(self._pending_flows.items()):
                f = self.flows.get(k)
                hit = self.procmap.lookup(k[0], k[1]) if f else None
                if hit:
                    self._assign_program(f, hit)
                if hit or not f or now - since > 10:
                    del self._pending_flows[k]

    def get_packet(self, pid: int):
        with self.lock:
            return self.packet_store.get(pid)

    def _learn_dns(self, pkt) -> None:
        dns = pkt[DNS]
        mdns = UDP in pkt and 5353 in (pkt[UDP].sport, pkt[UDP].dport)
        if not dns.qr:
            if not mdns and dns.qd:
                src = pkt[IP].src if IP in pkt else pkt[IPv6].src if IPv6 in pkt else ""
                qs = dns.qd if isinstance(dns.qd, list) else [dns.qd]
                for q in qs:
                    if getattr(q, "qtype", 1) in (1, 28, 65):         # A, AAAA, HTTPS
                        self._domain_hit(src, _clean_name(q.qname), "dns", float(pkt.time))
            return
        records = []
        for section in (dns.an, dns.ar):          # mDNS often puts addresses in 'additional'
            if section:
                records += section if isinstance(section, list) else list(_iter_chain(section))
        if mdns:
            self._learn_mdns_services(pkt, records)
        for rr in records:
            if not isinstance(rr, DNSRR):
                continue
            if rr.type in (1, 28):                                    # A / AAAA
                self.learn_name(str(rr.rdata), rr.rrname, "mdns" if mdns else "dns")
            elif rr.type == 12:                                       # PTR x.x.x.x.in-addr.arpa
                owner = _clean_name(rr.rrname)
                if owner.endswith(".in-addr.arpa"):
                    ip = ".".join(reversed(owner[:-13].split(".")))
                    self.learn_name(ip, rr.rdata, "mdns" if mdns else "rdns")

    _SVC_RX = re.compile(r"(_[a-z0-9-]{1,40})\._(?:tcp|udp)\.local", re.I)
    _MODEL_KEYS = (b"model=", b"md=", b"am=", b"ty=", b"usb_mdl=", b"product=(")

    def _learn_mdns_services(self, pkt, records) -> None:
        """mDNS responses list the services a device offers (printer, cast target…) and often its model."""
        src = pkt[IP].src if IP in pkt else pkt[IPv6].src if IPv6 in pkt else None
        host = self.hosts.get(src)
        if host is None:
            return
        for rr in records:
            texts = [rr.rrname]
            rdata = getattr(rr, "rdata", None)
            if rr.type == 16:                                         # TXT
                for item in (rdata if isinstance(rdata, list) else [rdata]):
                    item = item if isinstance(item, bytes) else str(item).encode()
                    low = item.lower()
                    for key in self._MODEL_KEYS:
                        if low.startswith(key) and not host.model:
                            host.model = item[len(key):].decode(errors="replace").strip("()")[:60]
                    if low.startswith(b"fn=") and len(item) > 3:      # cast devices: user-chosen friendly name
                        self.learn_name(src, item[3:].decode(errors="replace"), "mdns")
            elif rr.type in (12, 33):                                 # PTR, SRV
                texts.append(rdata)
            for t in texts:
                t = t.decode(errors="replace") if isinstance(t, bytes) else str(t or "")
                for svc in self._SVC_RX.findall(t):
                    if svc.lower() not in ("_services", "_dns-sd") and len(host.services) < 30:
                        host.services.add(svc.lower())

    def _learn_dhcp(self, pkt) -> None:
        """Devices announce their hostname when they ask the router for an address."""
        bootp = pkt[BOOTP]
        mac = ":".join(f"{b:02x}" for b in bytes(bootp.chaddr)[:6])
        opts = {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple) and len(o) >= 2}
        ip = opts.get("requested_addr") or (bootp.ciaddr if bootp.ciaddr != "0.0.0.0" else None) \
            or (bootp.yiaddr if bootp.yiaddr != "0.0.0.0" else None)
        if ip and ip not in self.hosts:
            self.hosts[ip] = Host(ip, mac=mac, vendor=mac_vendor(mac))
        if ip and not self.hosts[ip].mac:
            self.hosts[ip].mac, self.hosts[ip].vendor = mac, mac_vendor(mac)
        if ip:
            self._note_device(mac, ip)
        if "hostname" in opts:
            self.learn_mac_name(mac, opts["hostname"], "dhcp")
        vc = opts.get("vendor_class_id")
        if ip and vc:
            self.hosts[ip].dhcp_class = (vc.decode(errors="replace") if isinstance(vc, bytes) else str(vc))[:60]

    def process(self, pkt) -> PacketInfo | None:
        now = float(pkt.time)
        length = len(pkt)
        src_mac = pkt[Ether].src if Ether in pkt else ""
        dst_mac = pkt[Ether].dst if Ether in pkt else ""
        sport = dport = None

        if IP in pkt or IPv6 in pkt:
            ip = pkt[IP] if IP in pkt else pkt[IPv6]
            src, dst = ip.src, ip.dst
            if TCP in pkt:
                proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
            elif UDP in pkt:
                proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
            elif ICMP in pkt:
                proto = "ICMP"
            elif IPv6 in pkt and pkt[IPv6].nh == 58:
                proto = "ICMPv6"
            else:
                proto = f"IP/{getattr(ip, 'proto', getattr(ip, 'nh', '?'))}"
        elif ARP in pkt:
            arp = pkt[ARP]
            src, dst, proto = arp.psrc, arp.pdst, "ARP"
            src_mac = arp.hwsrc
        elif Ether in pkt:
            src, dst = src_mac, dst_mac
            proto = f"L2/0x{pkt[Ether].type:04x}"
        else:
            return None

        if sport is not None and dport is not None:
            port = pick_service_port(sport, dport)
            service = service_name(port, proto)
        else:
            service = proto

        noise = sport in self.noise_ports or dport in self.noise_ports or (
            (sport in BROADCAST_NOISE_PORTS or dport in BROADCAST_NOISE_PORTS)
            and is_broadcast(dst, dst_mac))
        info = PacketInfo(now, src, dst, proto, sport, dport, length, pkt.summary(), noise=noise)

        with self.lock:
            self.total_packets += 1
            self.total_bytes += length
            if noise:
                self.noise_packets += 1
                self.noise_bytes += length
            self._touch_host(src, src_mac, now, sent=True, length=length)
            if proto != "ARP" and src not in self.my_addrs and _is_local(src):
                h = self.hosts[src]
                if not h.ttl:
                    h.ttl = pkt[IP].ttl if IP in pkt else pkt[IPv6].hlim if IPv6 in pkt else 0
            self._touch_host(dst, dst_mac if proto != "ARP" else "", now, sent=False, length=length)

            a, b = sorted((src, dst))
            key = (a, b, proto, service)
            conv = self.conversations.get(key)
            if conv is None:
                conv = self.conversations[key] = Conversation(a, b, proto, service, first_seen=now, noise=noise)
            conv.packets += 1
            conv.bytes += length
            conv.last_seen = now
            if src == a:
                conv.a_to_b += 1
            else:
                conv.b_to_a += 1

            try:
                if DNS in pkt:
                    self._learn_dns(pkt)
                    if dport == 53 and not pkt[DNS].qr and self.gateway and dst != self.gateway \
                            and _is_local(src) and dst not in self.my_addrs:
                        self.alerts.add(("dns", src, dst), "info", "Other DNS server",
                                        f"{self.label(src)} asks {self.label(dst)} for DNS instead of your "
                                        f"router; those lookups bypass any filtering on the router.", src, ts=now)
                if DHCP in pkt and BOOTP in pkt:
                    self._learn_dhcp(pkt)
                if proto == "ARP":
                    self._check_arp(pkt[ARP], now)
                elif proto == "TCP":
                    data = bytes(pkt[TCP].payload)
                    if data:
                        info.note = self._inspect_payload(data, src, dst, proto, sport, dport, now, conv)
                if self.procmap and self.procmap.available and sport is not None:
                    self._track_flow(src, dst, proto, sport, dport, length, now, key)
            except Exception:
                pass   # a malformed packet should never kill the sniffer

            info.id = self._next_id
            self._next_id += 1
            if self.keep_packets:
                self.packet_store[info.id] = pkt
                if len(self.packet_store) > self.keep_packets:
                    del self.packet_store[next(iter(self.packet_store))]
            self.recent.append(info)
        return info


def _iter_chain(rr):
    """Older scapy stores DNS answers as a payload chain instead of a list."""
    while rr is not None and isinstance(rr, DNSRR):
        yield rr
        rr = rr.payload if rr.payload else None


# --------------------------------------------------------------------------- #
# Display
# --------------------------------------------------------------------------- #

def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def ago(ts: float) -> str:
    d = max(0, time.time() - ts)
    if d < 60:
        return f"{d:.0f}s"
    if d < 3600:
        return f"{d / 60:.0f}m"
    return f"{d / 3600:.1f}h"


def build_dashboard(t: Tracker, args, my_addrs: set[str]):
    with t.lock:
        hide = args.hide_noise
        convs = sorted((c for c in t.conversations.values() if not (hide and c.noise)),
                       key=lambda c: c.bytes, reverse=True)[: args.top]
        hosts = sorted(t.hosts.values(), key=lambda h: h.bytes_sent + h.bytes_recv, reverse=True)[: args.top]
        recent = [p for p in t.recent if not (hide and p.noise)][-args.feed:]
        label = t.label
        elapsed = time.time() - t.start
        header = (f"[bold]Interface:[/] {args.iface}   [bold]Filter:[/] {args.filter or '-'}   "
                  f"[bold]Packets:[/] {t.total_packets}   [bold]Data:[/] {human_bytes(t.total_bytes)}   "
                  f"[bold]Conversations:[/] {len(t.conversations)}   [bold]Hosts:[/] {len(t.hosts)}   "
                  f"[bold]Running:[/] {elapsed:.0f}s")
        if hide:
            header += f"   [dim]Hidden noise: {t.noise_packets} pkts / {human_bytes(t.noise_bytes)}[/]"

        def mark(addr: str) -> str:
            text = label(addr)
            return f"[bold green]{text}[/]" if addr in my_addrs else text

        ct = Table(expand=True, header_style="bold cyan", box=None)
        ct.add_column("Host A")
        ct.add_column("", justify="center", width=3)
        ct.add_column("Host B")
        ct.add_column("Proto")
        ct.add_column("Service")
        ct.add_column("Pkts A→B / B→A", justify="right")
        ct.add_column("Bytes", justify="right")
        ct.add_column("Last", justify="right")
        for c in convs:
            ct.add_row(mark(c.a), "⇄", mark(c.b), c.proto, c.service,
                       f"{c.a_to_b} / {c.b_to_a}", human_bytes(c.bytes), ago(c.last_seen))

        ht = Table(expand=True, header_style="bold cyan", box=None)
        ht.add_column("Address")
        ht.add_column("MAC")
        ht.add_column("Name")
        ht.add_column("Sent", justify="right")
        ht.add_column("Recv", justify="right")
        ht.add_column("Last", justify="right")
        for h in hosts:
            addr = f"[bold green]{h.addr} (me)[/]" if h.addr in my_addrs else h.addr
            ht.add_row(addr, h.mac, h.name or (f"[dim]{h.vendor} device[/]" if h.vendor else ""),
                       f"{h.packets_sent} / {human_bytes(h.bytes_sent)}",
                       f"{h.packets_recv} / {human_bytes(h.bytes_recv)}", ago(h.last_seen))

        ft = Table(expand=True, header_style="bold cyan", box=None)
        ft.add_column("Time", width=12)
        ft.add_column("Source")
        ft.add_column("", width=1)
        ft.add_column("Destination")
        ft.add_column("Proto")
        ft.add_column("Len", justify="right")
        for p in recent:
            src = f"{label(p.src)}:{p.sport}" if p.sport is not None else label(p.src)
            dst = f"{label(p.dst)}:{p.dport}" if p.dport is not None else label(p.dst)
            ft.add_row(datetime.fromtimestamp(p.ts).strftime("%H:%M:%S.%f")[:-3],
                       src, "→", dst, p.proto, str(p.length))

    return Group(
        Panel(header, title="[bold]Wiretap[/] — Ctrl+C to stop", border_style="blue"),
        Panel(ct, title=f"Conversations (top {args.top} by bytes) — who talks to whom", border_style="magenta"),
        Panel(ht, title=f"Hosts (top {args.top})", border_style="yellow"),
        Panel(ft, title=f"Latest {args.feed} packets", border_style="green"),
    )


def print_summary(t: Tracker, out=sys.stdout, hide_noise: bool = False) -> None:
    with t.lock:
        convs = sorted((c for c in t.conversations.values() if not (hide_noise and c.noise)),
                       key=lambda c: c.bytes, reverse=True)
        print(f"\n=== Summary: {t.total_packets} packets, {human_bytes(t.total_bytes)}, "
              f"{len(convs)} conversations, {len(t.hosts)} hosts ===", file=out)
        if hide_noise and t.noise_packets:
            print(f"    ({t.noise_packets} packets / {human_bytes(t.noise_bytes)} of discovery noise hidden; "
                  f"--show-noise to include)", file=out)
        for c in convs:
            print(f"{t.label(c.a):>45}  <->  {t.label(c.b):<45} {c.proto:<6} {c.service:<12} "
                  f"{c.packets:>7} pkts {human_bytes(c.bytes):>10}", file=out)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def parse_args():
    p = argparse.ArgumentParser(description="Record network packets and show who talks to whom.")
    p.add_argument("-i", "--iface", default=None, help="interface to sniff (default: scapy's default, e.g. wlan0)")
    p.add_argument("-f", "--filter", default=None, help='BPF filter, e.g. "tcp port 443" or "host 192.168.1.10"')
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (0 = forever)")
    p.add_argument("-w", "--pcap", default=None,
                   help="pcap file to record to (default: capture_<timestamp>.pcap; 'none' to disable)")
    p.add_argument("--csv", default=None, help="also log one line per packet to this CSV file")
    p.add_argument("-r", "--read", default=None, help="analyze an existing pcap file instead of sniffing live")
    p.add_argument("--resolve", action="store_true", help="also reverse-DNS internet IPs (LAN devices are always named)")
    p.add_argument("--no-probe", action="store_true",
                   help="don't ask LAN devices for their name (mDNS/NetBIOS/reverse-DNS); passive only")
    p.add_argument("--names", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "names.json"),
                   help="JSON file with your own device names: {\"aa:bb:cc:dd:ee:ff\": \"Living room TV\"}")
    p.add_argument("--top", type=int, default=15, help="rows to show in conversation/host tables")
    p.add_argument("--feed", type=int, default=10, help="rows to show in the live packet feed")
    p.add_argument("--plain", action="store_true", help="plain line-per-packet output instead of the dashboard")
    p.add_argument("--no-promisc", action="store_true", help="do not put the interface in promiscuous mode")
    add_noise_args(p)
    args = p.parse_args()
    args.noise_ports = parse_ports(args.noise_ports)
    return args


def add_noise_args(p) -> None:
    default = ",".join(str(x) for x in NOISE_PORTS)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--hide-noise", dest="hide_noise", action="store_true", default=True,
                   help="hide LAN discovery chatter (mDNS, NetBIOS, SSDP, ...) from the tables (default)")
    g.add_argument("--show-noise", dest="hide_noise", action="store_false",
                   help="show discovery chatter too")
    p.add_argument("--noise-ports", default=default, metavar="PORTS",
                   help=f"ports counted as noise, e.g. '5353,137-138' (default: {default})")


def main() -> int:
    args = parse_args()
    args.iface = args.iface or (None if args.read else str(conf.iface))
    tracker = Tracker(resolve=args.resolve, recent=max(args.feed, 50), probe=not args.no_probe,
                      names_file=args.names, noise_ports=args.noise_ports)

    my_addrs: set[str] = set()
    if args.iface and not args.read:
        for fn in (get_if_addr, get_if_hwaddr):
            try:
                my_addrs.add(fn(args.iface))
            except Exception:
                pass
    tracker.my_addrs = set(my_addrs)

    pcap_writer = None
    if not args.read and (args.pcap or "").lower() != "none":
        path = args.pcap or f"capture_{datetime.now():%Y%m%d_%H%M%S}.pcap"
        pcap_writer = PcapWriter(path, append=False, sync=True)
        args.pcap = path

    csv_file = csv_writer = None
    if args.csv:
        csv_file = open(args.csv, "w", newline="")
        csv_writer = csv.writer(csv_file)
        csv_writer.writerow(["time", "src", "sport", "dst", "dport", "proto", "length", "summary"])

    plain = args.plain or not HAVE_RICH
    write_lock = threading.Lock()

    def on_packet(pkt):
        info = tracker.process(pkt)
        with write_lock:
            if pcap_writer:
                pcap_writer.write(pkt)
            if info and csv_writer:
                csv_writer.writerow([datetime.fromtimestamp(info.ts).isoformat(), info.src, info.sport,
                                     info.dst, info.dport, info.proto, info.length, info.summary])
        if info and plain and not (args.hide_noise and info.noise):
            src = f"{tracker.label(info.src)}:{info.sport}" if info.sport is not None else tracker.label(info.src)
            dst = f"{tracker.label(info.dst)}:{info.dport}" if info.dport is not None else tracker.label(info.dst)
            print(f"{datetime.fromtimestamp(info.ts):%H:%M:%S}  {info.proto:<6} {src} -> {dst}  ({info.length} B)",
                  flush=True)

    sniff_kwargs = dict(prn=on_packet, store=False, count=args.count, filter=args.filter)
    if args.read:
        sniff_kwargs["offline"] = args.read
    else:
        sniff_kwargs["iface"] = args.iface
        sniff_kwargs["promisc"] = not args.no_promisc

    sniffer = AsyncSniffer(**sniff_kwargs)
    try:
        sniffer.start()
    except PermissionError:
        print("Permission denied: run as root, e.g.  sudo python3 sniffer.py", file=sys.stderr)
        return 1

    if not plain:
        console = Console()
        if args.pcap and pcap_writer:
            console.print(f"[dim]Recording to {args.pcap}[/]")
    else:
        if not HAVE_RICH and not args.plain:
            print("(install 'rich' for the live dashboard: sudo apt install python3-rich)", file=sys.stderr)
        if pcap_writer:
            print(f"Recording to {args.pcap}", file=sys.stderr)

    try:
        time.sleep(0.3)
        err = getattr(sniffer, "exception", None)   # sniffer thread failed to start (e.g. no root)
        if err is not None:
            raise err
        if not plain:
            with Live(build_dashboard(tracker, args, my_addrs), console=console,
                      refresh_per_second=2, screen=False) as live:
                while sniffer.running:
                    time.sleep(0.5)
                    live.update(build_dashboard(tracker, args, my_addrs))
                live.update(build_dashboard(tracker, args, my_addrs))
        else:
            while sniffer.running:
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("Permission denied: run as root, e.g.  sudo python3 sniffer.py", file=sys.stderr)
        return 1
    finally:
        if sniffer.running:
            try:
                sniffer.stop()
            except Exception:
                pass
        if pcap_writer:
            pcap_writer.close()
        if csv_file:
            csv_file.close()

    print_summary(tracker, hide_noise=args.hide_noise)
    if pcap_writer:
        print(f"\nPackets saved to {args.pcap} (open with Wireshark or: python3 sniffer.py -r {args.pcap})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
