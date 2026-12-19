"""
Offline IP -> owner (network / company) and country lookups, plus on-demand RDAP "whois".

Data files (downloaded with  python3 ipinfo.py --update ):
  data/ip2asn-combined.tsv.gz   iptoasn.com, public domain: IP range -> AS number, AS name
  data/dbip-country-lite.csv.gz  DB-IP Lite, CC-BY 4.0 (https://db-ip.com): IP range -> country

Nothing is sent anywhere for the offline lookups. Only the explicit whois lookup
(RDAP) contacts the internet registries, and only for the one public IP you ask about.
"""

import bisect
import csv
import gzip
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from array import array
from datetime import date

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
ASN_FILE = os.path.join(DATA, "ip2asn-combined.tsv.gz")
COUNTRY_FILE = os.path.join(DATA, "dbip-country-lite.csv.gz")
ASN_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
COUNTRY_URL = "https://download.db-ip.com/free/dbip-country-lite-{y}-{m:02d}.csv.gz"

_ORG_SUFFIX = re.compile(r"[,.]?\s*\b(inc|corp|corporation|co|ltd|limited|llc|gmbh|ag|s\.?a|b\.?v|plc|"
                         r"pte|pty|srl|sas|ab|oy|as)\b\.?", re.I)

# Friendlier names for the networks seen most often (the raw AS names are cryptic).
FRIENDLY_AS = {
    15169: "Google", 396982: "Google Cloud", 19527: "Google", 36040: "YouTube (Google)",
    32934: "Meta (Facebook/Instagram/WhatsApp)", 63293: "Meta", 54115: "Meta",
    8075: "Microsoft", 8068: "Microsoft", 8069: "Microsoft", 3598: "Microsoft",
    16509: "Amazon AWS", 14618: "Amazon AWS", 8987: "Amazon",
    13335: "Cloudflare", 209242: "Cloudflare", 54113: "Fastly", 20940: "Akamai", 16625: "Akamai",
    714: "Apple", 6185: "Apple", 2906: "Netflix", 40027: "Netflix", 13414: "Twitter/X",
    396986: "Bytedance (TikTok)", 138699: "Bytedance (TikTok)", 62041: "Telegram", 44907: "Telegram",
    14061: "DigitalOcean", 24940: "Hetzner", 16276: "OVH", 63949: "Akamai (Linode)",
    46489: "Twitch", 11643: "eBay", 36459: "GitHub", 8674: "Netnod", 2635: "Automattic (WordPress)",
    22822: "Edgio (Limelight)", 15133: "Edgecast", 12322: "Free SAS", 3320: "Deutsche Telekom",
    6799: "OTE (Cosmote)", 1241: "Forthnet (Nova)", 25472: "Wind Hellas", 3329: "Vodafone Greece",
}


def _ip_int(addr: str) -> tuple[int, int]:
    ip = ipaddress.ip_address(addr)
    return ip.version, int(ip)


def clean_org(desc: str) -> str:
    """'CLOUDFLARENET - Cloudflare, Inc.' -> 'Cloudflare'"""
    if " - " in desc:
        desc = desc.split(" - ", 1)[1]
    desc = re.sub(r",\s*[A-Z]{2}$", "", desc.strip())            # trailing ", US"
    short = _ORG_SUFFIX.sub("", desc).strip(" ,.-")
    return short or desc


class RangeTable:
    """Sorted, non-overlapping IP ranges -> value index, for v4 and v6, searched with bisect."""

    def __init__(self):
        self.v4 = (array("Q"), array("Q"), array("I"))
        self.v6 = ([], [], array("I"))

    def add(self, start: str, end: str, value_idx: int):
        # inet_pton is ~10x faster than ipaddress for the ~1.4M rows loaded at startup
        if ":" in start:
            fam, starts, ends, vals = socket.AF_INET6, *self.v6
        else:
            fam, starts, ends, vals = socket.AF_INET, *self.v4
        try:
            s = int.from_bytes(socket.inet_pton(fam, start), "big")
            e = int.from_bytes(socket.inet_pton(fam, end), "big")
        except OSError:
            return
        starts.append(s)
        ends.append(e)
        vals.append(value_idx)

    def find(self, addr: str) -> int | None:
        try:
            v, n = _ip_int(addr)
        except ValueError:
            return None
        starts, ends, vals = self.v4 if v == 4 else self.v6
        i = bisect.bisect_right(starts, n) - 1
        if i >= 0 and n <= ends[i]:
            return vals[i]
        return None


class IPInfo:
    """Loads the datasets in the background; lookup() returns None until they're ready."""

    def __init__(self):
        self.ready = False
        self.error = ""
        self.asn = RangeTable()
        self.as_info: list[tuple[int, str, str]] = []   # (asn, org, registered country)
        self.cc = RangeTable()
        self.countries: list[str] = []
        self._cache: dict[str, dict | None] = {}
        self._whois_cache: dict[str, dict] = {}
        self.has_asn = os.path.exists(ASN_FILE)
        self.has_country = os.path.exists(COUNTRY_FILE)

    def load_async(self):
        threading.Thread(target=self._load, daemon=True).start()

    def _load(self):
        t0 = time.time()
        try:
            if self.has_asn:
                idx: dict[int, int] = {}
                with gzip.open(ASN_FILE, "rt", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        parts = line.rstrip("\n").split("\t")
                        if len(parts) < 5 or parts[2] == "0":
                            continue
                        asn = int(parts[2])
                        if asn not in idx:
                            idx[asn] = len(self.as_info)
                            org = FRIENDLY_AS.get(asn) or clean_org(parts[4])
                            self.as_info.append((asn, org, parts[3] if parts[3] != "None" else ""))
                        self.asn.add(parts[0], parts[1], idx[asn])
            if self.has_country:
                cidx: dict[str, int] = {}
                with gzip.open(COUNTRY_FILE, "rt", encoding="utf-8", errors="replace") as f:
                    for row in csv.reader(f):
                        if len(row) < 3 or row[2] == "ZZ":
                            continue
                        if row[2] not in cidx:
                            cidx[row[2]] = len(self.countries)
                            self.countries.append(row[2])
                        self.cc.add(row[0], row[1], cidx[row[2]])
            self.ready = True
            print(f"IP owner/country data loaded in {time.time() - t0:.1f}s", file=sys.stderr)
        except Exception as e:      # corrupt download etc.: keep running without it
            self.error = str(e)
            print(f"Could not load IP data: {e}", file=sys.stderr)

    def lookup(self, addr: str) -> dict | None:
        """{'org', 'asn', 'country'} for a public IP; {'org': 'Local network'} for private ones."""
        if addr in self._cache:
            return self._cache[addr]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return None
        if not ip.is_global:
            res = None if ip.is_multicast or ip.is_unspecified else {"org": "Local network", "asn": 0, "country": ""}
            self._cache[addr] = res
            return res
        if not self.ready:
            return None                       # not cached: try again once loaded
        res = {"org": "", "asn": 0, "country": ""}
        i = self.asn.find(addr)
        if i is not None:
            res["asn"], res["org"], res["country"] = self.as_info[i]
        c = self.cc.find(addr)
        if c is not None:
            res["country"] = self.countries[c]        # geolocated country beats AS registration
        if len(self._cache) > 200000:
            self._cache.clear()
        self._cache[addr] = res
        return res

    # ---- on-demand whois (RDAP) ------------------------------------------ #
    def whois(self, addr: str) -> dict:
        ip = ipaddress.ip_address(addr)           # raises ValueError for junk
        if not ip.is_global:
            raise ValueError("whois only works for public internet addresses")
        if addr in self._whois_cache:
            return self._whois_cache[addr]
        req = urllib.request.Request(f"https://rdap.org/ip/{addr}",
                                     headers={"Accept": "application/rdap+json", "User-Agent": "wiretap-dashboard"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read(2_000_000))
        out = {
            "ip": addr,
            "network": data.get("name", ""),
            "handle": data.get("handle", ""),
            "range": f"{data.get('startAddress', '')} – {data.get('endAddress', '')}",
            "country": data.get("country", ""),
            "type": data.get("type", ""),
            "registry": (data.get("port43") or "").replace("whois.", ""),
            "contacts": [],
            "remarks": [],
            "link": next((l.get("href") for l in data.get("links", []) if l.get("rel") == "self"), ""),
        }
        for ent in _walk_entities(data.get("entities", [])):
            name = _vcard(ent, "fn")
            email = _vcard(ent, "email")
            if (name or email) and not any(c["name"] == name and c["email"] == email for c in out["contacts"]):
                out["contacts"].append({"roles": ent.get("roles", []), "name": name, "email": email,
                                        "address": _vcard_addr(ent)})
        for rem in data.get("remarks", [])[:3]:
            out["remarks"].append(" ".join(rem.get("description", []))[:300])
        out["contacts"] = out["contacts"][:8]
        self._whois_cache[addr] = out
        return out


def _walk_entities(ents, depth=0):
    for e in ents or []:
        yield e
        if depth < 2:
            yield from _walk_entities(e.get("entities"), depth + 1)


def _vcard(ent, field):
    for item in (ent.get("vcardArray") or [None, []])[1]:
        if item and item[0] == field:
            return str(item[3])
    return ""


def _vcard_addr(ent):
    for item in (ent.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "adr":
            label = item[1].get("label") if isinstance(item[1], dict) else None
            if label:
                return label.replace("\n", ", ")
            parts = item[3] if isinstance(item[3], list) else []
            return ", ".join(p for p in parts if isinstance(p, str) and p)
    return ""


def update(verbose=True) -> None:
    """Download the newest datasets into data/."""
    os.makedirs(DATA, exist_ok=True)
    today = date.today()
    targets = [(ASN_URL, ASN_FILE)]
    # DB-IP publishes monthly; early in a month the new file may not exist yet
    prev = date(today.year - (today.month == 1), 12 if today.month == 1 else today.month - 1, 1)
    country_urls = [COUNTRY_URL.format(y=d.year, m=d.month) for d in (today, prev)]
    for url, path in targets + [(country_urls, COUNTRY_FILE)]:
        urls = url if isinstance(url, list) else [url]
        for u in urls:
            try:
                if verbose:
                    print(f"Downloading {u} …")
                tmp = path + ".part"
                req = urllib.request.Request(u, headers={"User-Agent": "wiretap-dashboard"})
                with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
                    while chunk := r.read(1 << 16):
                        f.write(chunk)
                with gzip.open(tmp, "rt") as g:      # sanity check before replacing
                    g.readline()
                os.replace(tmp, path)
                break
            except (urllib.error.URLError, OSError, EOFError) as e:
                if verbose:
                    print(f"  failed: {e}")
    if verbose:
        print("Done. IP-to-country data by DB-IP (https://db-ip.com), CC-BY 4.0; IP-to-ASN by iptoasn.com.")


if __name__ == "__main__":
    if "--update" in sys.argv:
        update()
    else:
        db = IPInfo()
        db._load()
        for a in sys.argv[1:] or ["8.8.8.8", "157.240.1.174", "1.1.1.1", "192.168.1.1"]:
            print(a, db.lookup(a))
