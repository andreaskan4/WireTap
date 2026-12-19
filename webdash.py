#!/usr/bin/env python3
"""
Web dashboard for Wiretap.

Sniffs with scapy (via the Tracker in sniffer.py), records to pcap, and serves a
live dashboard at http://127.0.0.1:8080 showing who talks to whom.

    sudo python3 webdash.py -i wlan0
    python3 webdash.py -r capture.pcap        # replay a saved capture, no root needed

Only sniff networks you own or are authorized to monitor.
"""

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from datetime import datetime
from types import SimpleNamespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from urllib.parse import parse_qs, urlparse

from scapy.all import AsyncSniffer, PcapWriter, Raw, conf, get_if_addr, get_if_hwaddr, hexdump

from devicetype import classify
from insights import local_addresses
from ipinfo import IPInfo
from sniffer import Tracker, _is_local, add_noise_args, give_to_user, parse_ports, real_user_ids

IPDB = IPInfo()

HERE = os.path.dirname(os.path.abspath(__file__))
HTML_PATH = os.path.join(HERE, "dashboard.html")
CAPTURE_DIR = os.path.join(HERE, "captures")


class RateSampler(threading.Thread):
    """Samples packet/byte counters once per second for the traffic chart."""

    def __init__(self, tracker: Tracker, seconds: int = 120):
        super().__init__(daemon=True)
        self.tracker = tracker
        self.history: deque[tuple[float, int, int]] = deque(maxlen=seconds)
        self._last = (0, 0)

    def reset(self):
        self.history.clear()
        self._last = (0, 0)

    def run(self):
        while True:
            time.sleep(1)
            with self.tracker.lock:
                p, b = self.tracker.total_packets, self.tracker.total_bytes
            last = self._last
            self._last = (p, b)
            if p >= last[0]:                  # counters go back to 0 after "clear"
                self.history.append((time.time(), p - last[0], b - last[1]))


def domain_rows(t: Tracker, limit: int = 1500) -> list[dict]:
    """Sites visited, one row per (device, domain). Lock held by caller."""
    rows = [{"device": dev, "domain": dom, "hits": h.hits, "first": h.first, "last": h.last,
             "via": sorted(h.via)}
            for dev, per in t.domains.items() for dom, h in per.items()]
    rows.sort(key=lambda r: r["last"], reverse=True)
    return rows[:limit]


def program_rows(t: Tracker) -> list[dict]:
    """Traffic of this machine grouped by program. Lock held by caller."""
    progs: dict[str, dict] = {}
    for f in t.flows.values():
        name = f.program or "(not identified)"
        p = progs.setdefault(name, {"program": name, "pids": set(), "bytes": 0, "packets": 0,
                                    "connections": 0, "last": 0.0, "remotes": {}})
        if f.pid:
            p["pids"].add(f.pid)
        p["bytes"] += f.bytes
        p["packets"] += f.packets
        p["connections"] += 1
        p["last"] = max(p["last"], f.last)
        p["remotes"][f.remote] = p["remotes"].get(f.remote, 0) + f.bytes
    out = []
    for p in progs.values():
        top = sorted(p["remotes"].items(), key=lambda kv: kv[1], reverse=True)
        p["remotes"] = [r for r, _ in top[:8]]
        p["n_remotes"] = len(top)
        p["pids"] = sorted(p["pids"])[:5]
        out.append(p)
    out.sort(key=lambda p: p["bytes"], reverse=True)
    return out


def packet_detail(t: Tracker, pid: int) -> dict | None:
    pkt = t.get_packet(pid)
    if pkt is None:
        return None
    payload = b""
    if Raw in pkt:
        payload = bytes(pkt[Raw].load)
    text = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "·" for b in payload[:4096])
    printable = sum(1 for b in payload if 32 <= b < 127 or b in (9, 10, 13))
    return {
        "id": pid,
        "summary": pkt.summary(),
        "layers": pkt.show(dump=True),
        "hex": hexdump(pkt, dump=True),
        "payload_len": len(payload),
        "payload_text": text,
        "mostly_text": bool(payload) and printable / len(payload) > 0.85,
    }


NAME_RANK = {"custom": 0, "known": 1, "dhcp": 1, "mdns": 2, "netbios": 3, "rdns-lan": 4,
             "dns": 5, "sni": 5, "http": 5, "rdns": 6, "": 99}


def _addr_rank(addr: str) -> tuple:
    """Which address represents a group: IPv4 first, then global IPv6, then link-local."""
    if ":" not in addr:
        return (0, addr)
    return (2 if addr.lower().startswith("fe80") else 1, addr)


def group_hosts(t: Tracker, merge: bool) -> dict[str, list]:
    """Group the addresses that belong together. Lock held by caller.

    * one device on your network  -> all its IPv4/IPv6 addresses (same MAC address)
    * this machine                -> all of its own addresses
    * one website / service       -> all server IPs answering for the same name (CDNs use many)
    """
    groups: dict[str, list] = {}
    for h in t.hosts.values():
        if not merge or h.name_src == "known":
            key = "ip:" + h.addr
        elif h.addr in t.my_addrs:
            key = "me"
        elif h.mac:
            key = "mac:" + h.mac
        elif h.name and h.name_src in ("dns", "sni", "http", "rdns") and not _is_local(h.addr):
            key = "name:" + h.name.lower()
        else:
            key = "ip:" + h.addr
        groups.setdefault(key, []).append(h)
    return groups


def merged_host(t: Tracker, hs: list) -> dict:
    """One dashboard entry for a group of addresses (see group_hosts)."""
    hs = sorted(hs, key=lambda h: _addr_rank(h.addr))
    primary = hs[0]
    best = min(hs, key=lambda h: (NAME_RANK.get(h.name_src, 50) if h.name else 100))
    clue = SimpleNamespace(
        addr=primary.addr, name=best.name, name_src=best.name_src,
        mac=next((h.mac for h in hs if h.mac), ""), vendor=next((h.vendor for h in hs if h.vendor), ""),
        services=set().union(*(h.services for h in hs)), model=next((h.model for h in hs if h.model), ""),
        dhcp_class=next((h.dhcp_class for h in hs if h.dhcp_class), ""),
        user_agents=set().union(*(h.user_agents for h in hs)),
        ttl=next((h.ttl for h in hs if h.ttl and ":" not in h.addr), 0) or next((h.ttl for h in hs if h.ttl), 0))
    me = any(h.addr in t.my_addrs for h in hs)
    gw = any(h.addr == t.gateway for h in hs)
    kind = classify(clue, gateway=primary.addr if gw else None, me=me,
                    is_local=any(_is_local(h.addr) for h in hs) or me, special=best.name_src == "known")
    info = {} if best.name_src == "known" else (IPDB.lookup(primary.addr) or {})
    return {
        "addr": primary.addr, "addrs": [h.addr for h in hs][:40], "n_addrs": len(hs),
        "mac": clue.mac, "name": clue.name, "src": clue.name_src, "vendor": clue.vendor,
        "ps": sum(h.packets_sent for h in hs), "pr": sum(h.packets_recv for h in hs),
        "bs": sum(h.bytes_sent for h in hs), "br": sum(h.bytes_recv for h in hs),
        "last": max(h.last_seen for h in hs),
        "type": kind["type"], "type_label": kind["label"], "os": kind["os"], "why": kind["reasons"],
        "org": info.get("org", ""), "asn": info.get("asn", 0), "country": info.get("country", ""),
        "services": sorted(clue.services)[:10], "model": clue.model,
    }


def _group_addr(addr: str) -> bool:
    """Multicast or broadcast address (IPv4, IPv6 or MAC), i.e. not a real device."""
    if ":" in addr and len(addr) == 17 and "." not in addr:          # MAC
        return bool(int(addr[:2], 16) & 1)
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.is_multicast or (ip.version == 4 and (addr.endswith(".255") or ip == ipaddress.IPv4Address("255.255.255.255")))


def snapshot(t: Tracker, sampler: RateSampler, meta: dict, merge: bool = True, hide_noise: bool = True) -> dict:
    with t.lock:
        groups = group_hosts(t, merge)
        hosts, primary_of = [], {}
        for hs in groups.values():
            mh = merged_host(t, hs)
            hosts.append(mh)
            for a in mh["addrs"]:
                primary_of[a] = mh["addr"]
            for h in hs[40:]:
                primary_of[h.addr] = mh["addr"]
        hosts.sort(key=lambda h: h["bs"] + h["br"], reverse=True)
        P = lambda a: primary_of.get(a, a)

        convs: dict[tuple, dict] = {}
        for c in t.conversations.values():
            if hide_noise and c.noise:
                continue
            pa, pb = P(c.a), P(c.b)
            if pa == pb and c.a != c.b:
                continue                      # a device talking to itself over IPv4 and IPv6
            a2b, b2a = c.a_to_b, c.b_to_a
            if pa > pb:
                pa, pb, a2b, b2a = pb, pa, b2a, a2b
            k = (pa, pb, c.proto, c.service)
            m = convs.get(k)
            if m is None:
                m = convs[k] = {"a": pa, "b": pb, "proto": c.proto, "service": c.service, "packets": 0,
                                "bytes": 0, "a_to_b": 0, "b_to_a": 0, "first": c.first_seen, "last": 0,
                                "programs": set(), "domains": set()}
            m["packets"] += c.packets
            m["bytes"] += c.bytes
            m["a_to_b"] += a2b
            m["b_to_a"] += b2a
            m["first"] = min(m["first"], c.first_seen)
            m["last"] = max(m["last"], c.last_seen)
            m["programs"] |= c.programs
            m["domains"] |= c.domains
        conv_list = sorted(convs.values(), key=lambda c: c["bytes"], reverse=True)[:500]
        if hide_noise:   # multicast / broadcast "hosts" that only exist because of discovery chatter
            talking = {x for c in convs.values() for x in (c["a"], c["b"])}
            hosts = [h for h in hosts if h["addr"] in talking or not _group_addr(h["addr"])]
        for c in conv_list:
            c["programs"] = sorted(c["programs"])
            c["domains"] = sorted(c["domains"])[:5]

        doms: dict[tuple, dict] = {}
        for r in domain_rows(t, limit=5000):
            k = (P(r["device"]), r["domain"])
            m = doms.get(k)
            if m is None:
                doms[k] = {**r, "device": k[0], "via": set(r["via"])}
            else:
                m["hits"] += r["hits"]
                m["first"] = min(m["first"], r["first"])
                m["last"] = max(m["last"], r["last"])
                m["via"] |= set(r["via"])
        dom_list = sorted(doms.values(), key=lambda r: r["last"], reverse=True)[:1500]
        for r in dom_list:
            r["via"] = sorted(r["via"])

        progs = program_rows(t)
        for p in progs:
            p["remotes"] = list(dict.fromkeys(P(r) for r in p["remotes"]))

        return {
            **meta,
            "my_addrs": sorted(t.my_addrs),
            "merged": merge,
            "noise_hidden": hide_noise,
            "noise_packets": t.noise_packets,
            "noise_bytes": t.noise_bytes,
            "noise_ports": sorted(t.noise_ports),
            "now": time.time(),
            "started": t.start,
            "total_packets": t.total_packets,
            "total_bytes": t.total_bytes,
            "n_conversations": len(convs),
            "n_hosts": len(hosts),
            "n_addresses": len(t.hosts),
            "rate": list(sampler.history),
            "conversations": conv_list,
            "alerts": [
                {"id": a.id, "ts": a.ts, "level": a.level, "kind": a.kind, "msg": a.message, "device": P(a.device)}
                for a in reversed(list(t.alerts.alerts)[-300:])
            ],
            "alert_counts": dict(t.alerts.counts),
            "domains": dom_list,
            "programs": progs,
            "programs_available": bool(t.procmap and t.procmap.available),
            "ipdb": "ready" if IPDB.ready else ("loading" if IPDB.has_asn or IPDB.has_country else "missing"),
            "hosts": hosts[:500],
            "aliases": {a: p for a, p in primary_of.items() if a != p},
            "recent": [
                {"id": p.id, "ts": p.ts, "src": p.src, "dst": p.dst, "proto": p.proto, "sport": p.sport,
                 "dport": p.dport, "len": p.length, "summary": p.summary, "note": p.note}
                for p in [p for p in t.recent if not (hide_noise and p.noise)][-60:]
            ],
        }


class CaptureController:
    """Starts / stops the live capture and rolls the pcap file over for each new recording."""

    def __init__(self, tracker: Tracker, sampler, kw: dict, pcap_arg: str | None, live: bool):
        self.tracker, self.sampler, self.kw, self.live = tracker, sampler, kw, live
        self.pcap_arg = pcap_arg                 # -w value: None = timestamped names, "none" = don't record
        self.lock = threading.Lock()             # serialises start/stop/clear
        self.write_lock = threading.Lock()
        self.sniffer = None
        self.writer = None
        self.pcap_path = None                    # file of the current (or last) recording
        self.started_at = 0.0
        self.error = ""
        self._n = 0

    @property
    def running(self) -> bool:
        return bool(self.sniffer and self.sniffer.running)

    def on_packet(self, pkt):
        self.tracker.process(pkt)
        with self.write_lock:
            if self.writer:
                self.writer.write(pkt)

    def _new_pcap(self):
        if not self.live or (self.pcap_arg or "").lower() == "none":
            return
        self._n += 1
        if self.pcap_arg:
            root, ext = os.path.splitext(os.path.abspath(self.pcap_arg))
            path = f"{root}{'' if self._n == 1 else f'_{self._n}'}{ext or '.pcap'}"
        else:
            if not os.path.isdir(CAPTURE_DIR):
                os.makedirs(CAPTURE_DIR, exist_ok=True)
                give_to_user(CAPTURE_DIR)
            path = os.path.join(CAPTURE_DIR, f"capture_{datetime.now():%Y%m%d_%H%M%S}.pcap")
        writer = PcapWriter(path, append=False, sync=True)
        give_to_user(path)                     # leave the file to the real user, not root
        with self.write_lock:
            old, self.writer, self.pcap_path = self.writer, writer, path
        if old:
            old.close()
        print(f"Recording to {path}")

    def _close_pcap(self):
        with self.write_lock:
            old, self.writer = self.writer, None
        if old:
            old.close()

    def start(self, new_file: bool = True) -> None:
        with self.lock:
            if self.running:
                return
            self.error = ""
            if new_file or not self.writer:
                self._new_pcap()
            self.sniffer = AsyncSniffer(prn=self.on_packet, store=False, **self.kw)
            self.sniffer.start()
            self.started_at = time.time()
            time.sleep(0.4)
            err = getattr(self.sniffer, "exception", None)
            if err is not None:
                self.error = ("Permission denied: live capture needs root (sudo)" if isinstance(err, PermissionError)
                              else f"Capture failed: {err}")
                self.sniffer = None
                self._close_pcap()
                raise RuntimeError(self.error)

    def stop(self) -> None:
        with self.lock:
            if self.sniffer is not None:
                try:
                    if self.sniffer.running:
                        self.sniffer.stop()
                except Exception:
                    pass
                self.sniffer = None
            self._close_pcap()
        print("Capture stopped.")

    def clear(self) -> None:
        """Forget everything collected so far. A running capture continues into a fresh pcap file."""
        with self.lock:
            self.tracker.reset()
            self.sampler.reset()
            if self.running:
                self._new_pcap()
        print("Data cleared.")

    def status(self) -> dict:
        return {"running": self.running, "live": self.live, "error": self.error,
                "pcap": os.path.basename(self.pcap_path) if self.pcap_path else "",
                "recording": bool(self.writer), "since": self.started_at}


def make_handler(tracker, sampler, meta, ctl: "CaptureController"):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):   # keep the terminal quiet
            pass

        def _send(self, code, body: bytes, ctype: str, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                with open(HTML_PATH, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            elif path == "/api/packet":
                try:
                    pid = int(parse_qs(urlparse(self.path).query)["id"][0])
                except (KeyError, ValueError, IndexError):
                    return self._send(400, b"bad id", "text/plain")
                d = packet_detail(tracker, pid)
                if d is None:
                    return self._send(404, b'{"error":"packet no longer in memory"}', "application/json")
                self._send(200, json.dumps(d).encode(), "application/json")
            elif path == "/api/whois":
                ip = parse_qs(urlparse(self.path).query).get("ip", [""])[0]
                try:
                    body, code = json.dumps(IPDB.whois(ip)).encode(), 200
                except ValueError as e:
                    body, code = json.dumps({"error": str(e) or "not a valid IP address"}).encode(), 400
                except Exception as e:          # network errors, registry hiccups
                    body, code = json.dumps({"error": f"lookup failed: {e}"}).encode(), 502
                self._send(code, body, "application/json")
            elif path == "/api/state":
                q = parse_qs(urlparse(self.path).query)
                merge = q.get("merge", ["1"])[0] != "0"
                hide_noise = q.get("noise", ["0" if meta["hide_noise"] else "1"])[0] == "0"
                snap = snapshot(tracker, sampler, meta, merge, hide_noise)
                snap["capture"] = ctl.status()
                snap["pcap"] = snap["capture"]["pcap"]
                self._send(200, json.dumps(snap).encode(), "application/json")
            elif path == "/capture.pcap" and ctl.pcap_path and os.path.exists(ctl.pcap_path):
                with open(ctl.pcap_path, "rb") as f:
                    self._send(200, f.read(), "application/vnd.tcpdump.pcap",
                               {"Content-Disposition": f'attachment; filename="{os.path.basename(ctl.pcap_path)}"'})
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            # Requiring a JSON content type means a random web page can't post here
            # cross-site without a CORS preflight, which this server never approves.
            if self.path not in ("/api/name", "/api/capture") or \
                    not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._send(404, b"not found", "text/plain")
            try:
                n = min(int(self.headers.get("Content-Length", 0)), 4096)
                req = json.loads(self.rfile.read(n))
            except (ValueError, TypeError):
                return self._send(400, b"bad request", "text/plain")
            if self.path == "/api/capture":
                return self._capture(req)
            try:
                key, name = str(req["key"]), str(req.get("name", ""))
            except (KeyError, TypeError):
                return self._send(400, b"bad request", "text/plain")
            try:
                tracker.set_custom_name(key, name)
            except OSError as e:
                return self._send(500, str(e).encode(), "text/plain")
            self._send(200, b'{"ok":true}', "application/json")

        def _capture(self, req):
            action = req.get("action") if isinstance(req, dict) else None
            try:
                if action == "stop":
                    ctl.stop()
                elif action == "start":
                    if not ctl.live:
                        raise RuntimeError("this dashboard shows a saved file; there is nothing to capture")
                    ctl.start(new_file=True)
                elif action == "clear":
                    ctl.clear()
                elif action == "quit":
                    # answer first, then shut the server down from another thread
                    self._send(200, b'{"ok":true,"quit":true}', "application/json")
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                    return
                else:
                    return self._send(400, b'{"error":"unknown action"}', "application/json")
            except RuntimeError as e:
                return self._send(409, json.dumps({"error": str(e), **ctl.status()}).encode(), "application/json")
            self._send(200, json.dumps({"ok": True, **ctl.status()}).encode(), "application/json")

    return Handler


def main() -> int:
    p = argparse.ArgumentParser(description="Live web dashboard: who talks to whom on the network.")
    p.add_argument("-i", "--iface", default=None, help="interface to sniff (default: scapy's default)")
    p.add_argument("-f", "--filter", default=None, help='BPF filter, e.g. "not port 22"')
    p.add_argument("-r", "--read", default=None, help="load an existing pcap instead of sniffing live")
    p.add_argument("-w", "--pcap", default=None,
                   help="pcap file to record to (default: capture_<timestamp>.pcap; 'none' to disable)")
    p.add_argument("--resolve", action="store_true", help="also reverse-DNS internet IPs (LAN devices are always named)")
    p.add_argument("--no-probe", action="store_true",
                   help="don't ask LAN devices for their name (mDNS/NetBIOS/reverse-DNS); passive only")
    p.add_argument("--names", default=os.path.join(HERE, "names.json"),
                   help="JSON file where your own device names are kept")
    p.add_argument("--no-programs", action="store_true", help="don't match connections to programs on this machine")
    p.add_argument("--host", default="127.0.0.1",
                   help="address to serve on (default 127.0.0.1; use 0.0.0.0 to expose to the LAN)")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    p.add_argument("--quiet-if-running", action="store_true",
                   help="exit quietly if a dashboard is already running on --port (used by the app launcher)")
    add_noise_args(p)
    args = p.parse_args()
    args.noise_ports = parse_ports(args.noise_ports)

    iface = None if args.read else (args.iface or str(conf.iface))
    if IPDB.has_asn or IPDB.has_country:
        IPDB.load_async()
    else:
        print("No IP owner/country data yet: run  python3 ipinfo.py --update  to download it (~15 MB).")
    gateway = None
    if not args.read:
        try:
            gateway = conf.route.route("0.0.0.0")[2]
            gateway = None if gateway == "0.0.0.0" else gateway
        except Exception:
            pass
    tracker = Tracker(resolve=args.resolve, recent=100, probe=not args.no_probe, names_file=args.names,
                      gateway=gateway, programs=not args.read and not args.no_programs,
                      known_file=os.path.join(HERE, "known_devices.json") if not args.read else None,
                      noise_ports=args.noise_ports)
    sampler = RateSampler(tracker)
    sampler.start()

    my_addrs = []
    if iface:
        for fn in (get_if_addr, get_if_hwaddr):
            try:
                my_addrs.append(fn(iface))
            except Exception:
                pass
    tracker.my_addrs = set(my_addrs) | local_addresses(iface)
    tracker.start_background()

    kw = dict(filter=args.filter)
    if args.read:
        kw["offline"] = args.read
    else:
        kw["iface"] = iface
    ctl = CaptureController(tracker, sampler, kw, args.pcap, live=not args.read)
    meta = {
        "iface": iface or f"file: {os.path.basename(args.read)}",
        "filter": args.filter or "",
        "live": not args.read,
        "gateway": gateway or "",
        "hide_noise": args.hide_noise,
    }
    try:                                   # claim the port first: maybe we're already running
        server = ThreadingHTTPServer((args.host, args.port), make_handler(tracker, sampler, meta, ctl))
    except OSError as e:
        if args.quiet_if_running:
            return 0
        print(f"Port {args.port} is busy ({e}). Is the dashboard already running? Try --port 8081.", file=sys.stderr)
        return 1
    try:
        ctl.start()
    except RuntimeError as e:
        server.server_close()
        print(f"{e}  e.g.  sudo .venv/bin/python webdash.py -i {iface or 'wlan0'}", file=sys.stderr)
        return 1
    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '') else args.host}:{args.port}/"
    print(f"Dashboard: {url}")
    print("Ctrl+C to quit. Stop / start / clear the recording from the dashboard.")

    if not args.no_browser:
        # Running as root: open the browser as the real user, not as root.
        sudo_user = os.environ.get("SUDO_USER")
        if os.geteuid() == 0 and sudo_user:
            subprocess.Popen(["sudo", "-u", sudo_user, "xdg-open", url],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif os.geteuid() == 0:
            pass                              # started by the app launcher, which opens the browser itself
        else:
            threading.Timer(0.5, webbrowser.open, args=(url,)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        ctl.stop()
    if ctl.pcap_path:
        print(f"\nLast recording saved to {ctl.pcap_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
