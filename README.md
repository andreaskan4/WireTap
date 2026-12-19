# Wiretap

**See who talks to whom on your network, live.**

Wiretap is a self-hosted network monitor written in Python on top of [Scapy](https://scapy.net/).
It captures traffic on your network interface and turns raw packets into a real-time web dashboard.
You can see every device on your LAN, what it probably is, which servers and sites it talks to,
and which program on your own computer opened each connection.
It also raises alerts when something looks wrong.

![Wiretap overview: network map, traffic chart, top devices and sites](docs/overview.png)

> The screenshots come from a synthetic demo capture, not from a real network.

---

## Features

**Live network map**
- Interactive force-directed graph of the top 60 hosts. Line width shows bytes exchanged and colour shows the protocol (TCP / UDP / other).
- Click a node to focus every view on that device. Drag nodes to rearrange the map, or expand it to full screen.

**Device identification**
- Learns names passively from DHCP, mDNS, NetBIOS and DNS answers. Optionally it also asks LAN devices for their names.
- Guesses the device type (phone, laptop, printer, TV, camera, Raspberry Pi, router…) and the OS from several clues: MAC vendor, mDNS services and model records, DHCP vendor class, HTTP User-Agent and TTL.
- Every guess comes with the reasons behind it, so you can judge it yourself.
- Merges the IPv4 and IPv6 addresses of one device, and the many server IPs of one website, into a single entry.
- Lets you give devices your own names, saved by MAC address.

**Who owns that IP?**
- Offline IP → network owner (ASN) and country lookups, with no data sent anywhere.
- On-demand whois / RDAP registry lookup for any public IP.

**Sites visited**
- Shows which device visited which site, read from DNS queries, the TLS handshake (SNI) and plain-HTTP `Host` headers.
- Encrypted content stays encrypted. Wiretap only shows metadata.

**Programs on this machine**
- Shows which local program (browser, updater, chat app…) owns each connection, using `psutil`.

**Security alerts**
| Alert | Level |
|---|---|
| Possible **ARP spoofing**: an IP suddenly answers from a different MAC (critical if it is the gateway) | critical / warning |
| **Unencrypted logins**: FTP, Telnet, POP3, IMAP, HTTP Basic auth, password forms over plain HTTP | warning |
| **New device** joined the network | warning / info |
| Device using a **different DNS server** than the rest of the network | info |
| **Plain HTTP** traffic | info |

**Recording & analysis**
- Records every session to a `.pcap` file that opens in Wireshark, and you can download it from the dashboard.
- Packet inspector shows the decoded layers, a hex dump and the payload as text.
- Replays any existing `.pcap` file, which doesn't need root.
- Hides LAN "discovery noise" (mDNS, SSDP, NetBIOS, LLMNR…), with a toggle to show it.

**Dashboard UI**
- Single-file frontend in vanilla JavaScript, with no frameworks and no build step.
- Pages for Overview, Alerts, Devices, Conversations, Sites and Live packets, with search and sortable tables.
- Light / dark / auto theme, keyboard shortcuts (`1`–`6`, `/`, `P`, `Esc`), and a pause view that keeps capturing in the background.
- Data from the network is treated as untrusted and always rendered as text, never as HTML.

<table>
<tr>
<td><img src="docs/devices.png" alt="Devices page with the device details panel (dark theme)"></td>
<td><img src="docs/map-focus.png" alt="Network map focused on one device (dark theme)"></td>
</tr>
<tr>
<td align="center"><sub>Devices page and device details panel</sub></td>
<td align="center"><sub>Focus mode: everything filtered to one device</sub></td>
</tr>
</table>

---

## Getting started

### Requirements
- **Linux.** The desktop launcher uses `pkexec`, `xdg-open` and `notify-send`.
- **Python 3.10+**
- Root rights (or `CAP_NET_RAW`) for live capture. Replaying a `.pcap` file needs no root.

### Install

```bash
git clone https://github.com/andreaskan4/WireTap.git
cd WireTap
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# optional, recommended: download the offline IP-owner / country databases (~15 MB)
.venv/bin/python ipinfo.py --update
```

### Run

**Web dashboard** (recommended). It opens `http://127.0.0.1:8080` in your browser:

```bash
sudo .venv/bin/python webdash.py -i wlan0
```

**Replay a saved capture** (no root needed):

```bash
.venv/bin/python webdash.py -r capture.pcap
```

**Terminal dashboard** (rich text UI, no browser):

```bash
sudo .venv/bin/python sniffer.py -i wlan0
```

**As a desktop app.** This adds *Wiretap* to your applications menu with a graphical password prompt:

```bash
./install-app.sh            # remove again with: ./install-app.sh --uninstall
```

### Useful options

| Option | What it does |
|---|---|
| `-i, --iface IFACE` | Interface to capture on (e.g. `wlan0`, `eth0`) |
| `-f, --filter BPF` | Capture filter, e.g. `"not port 22"` or `"host 192.168.1.10"` |
| `-r, --read FILE` | Analyse an existing pcap instead of sniffing live |
| `-w, --pcap FILE` | Where to record (default `captures/capture_<timestamp>.pcap`, `none` to disable) |
| `--resolve` | Also reverse-DNS internet IPs |
| `--no-probe` | Purely passive: never ask LAN devices for their names |
| `--no-programs` | Don't map connections to local programs |
| `--show-noise` | Show LAN discovery chatter too |
| `--host 0.0.0.0` | Make the dashboard reachable from the LAN (default: localhost only) |
| `--port N` | Dashboard port (default `8080`) |

Run `webdash.py --help` or `sniffer.py --help` for the full list.

---

## How it works

```
 network interface
        │  scapy (raw sockets, promiscuous mode)
        ▼
 sniffer.py ── Tracker: hosts, conversations, names, flows ──► .pcap recording
        │          ├── devicetype.py  device type / OS guessing
        │          ├── insights.py    sites (SNI/HTTP/DNS), programs (psutil), alerts
        │          └── ipinfo.py      offline ASN + country lookups, RDAP whois
        ▼
 webdash.py ── small HTTP server, JSON API (/api/state, /api/packet, /api/whois …)
        │
        ▼
 dashboard.html ── vanilla JS + SVG: force-directed graph, charts, tables
```

| File | Purpose |
|---|---|
| `sniffer.py` | Packet capture, parsing and state tracking. Also runs standalone as a terminal dashboard |
| `webdash.py` | Web server and JSON API, capture control (start / stop / clear) and pcap recording |
| `dashboard.html` | The whole web UI in one file |
| `devicetype.py` | Heuristics that guess what kind of device a host is |
| `insights.py` | Visited sites, program attribution and security alerts |
| `ipinfo.py` | Offline IP → owner / country database and RDAP whois |
| `launch.sh`, `install-app.sh` | Desktop launcher and app-menu installer |

### Privacy by design
- The dashboard listens on **localhost only** by default. POST endpoints require a JSON content type, so other websites can't send commands to it cross-site.
- Owner and country lookups run **offline**. The only outgoing request is the whois lookup, and only for the single public IP you ask about.
- Recordings, device lists and your own device names are kept locally and are git-ignored.

---

## ⚠️ Legal & ethical use

Wiretap is a learning and network-administration tool.
**Only capture traffic on networks you own or are explicitly authorised to monitor.**
Intercepting other people's communications without permission is illegal in most countries.
You are responsible for how you use this software.

---

## Credits

- [Scapy](https://scapy.net/) for packet capture and dissection
- [Rich](https://github.com/Textualize/rich) for the terminal dashboard
- [psutil](https://github.com/giampaolo/psutil) for mapping connections to processes
- IP-to-ASN data from [iptoasn.com](https://iptoasn.com/) (public domain)
- IP-to-country data by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

## License

Released under the [MIT License](LICENSE).

## Author

**Andreas Kandilas** · [@andreaskan4](https://github.com/andreaskan4)
