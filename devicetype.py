"""
Guess what kind of device a host is (phone, laptop, printer, TV, …) from clues seen on the wire:

  * its name          (DHCP / mDNS / NetBIOS / your own)      e.g. "Galaxy-S24", "DESKTOP-4F2K1QX"
  * mDNS services     it advertises                             e.g. _ipp (printer), _googlecast (TV)
  * mDNS model        from TXT records                          e.g. model=MacBookPro18,3
  * DHCP vendor class                                           e.g. "android-dhcp-14", "MSFT 5.0"
  * HTTP User-Agent   when it browses over plain HTTP
  * MAC vendor        e.g. Hikvision -> camera, Brother -> printer
  * TTL               128 is typical for Windows
  * randomized MAC    typical for phones

Each guess comes with the reasons, so you can judge it.
"""

import re

# type -> label shown in the UI
TYPES = {
    "router": "Router", "network": "Network gear", "phone": "Phone", "tablet": "Tablet",
    "laptop": "Laptop", "computer": "Computer", "printer": "Printer", "tv": "TV / streaming",
    "speaker": "Speaker", "camera": "Camera", "console": "Game console", "nas": "NAS / file server",
    "raspberry": "Raspberry Pi", "iot": "Smart home / IoT", "internet": "Internet server",
    "multicast": "Broadcast / multicast", "unknown": "Unknown",
}

MODEL_RULES = [
    (r"macbook", "laptop", "macOS"), (r"imac|macmini|mac\d|macpro|macstudio", "computer", "macOS"),
    (r"iphone", "phone", "iOS"), (r"ipad", "tablet", "iPadOS"), (r"appletv|apple tv", "tv", "tvOS"),
    (r"audioaccessory|homepod", "speaker", "HomePod"), (r"chromecast|google ?tv", "tv", "Google TV"),
    (r"nest|google ?home", "speaker", ""), (r"bravia|tizen|webos|roku|fire ?tv|shield", "tv", ""),
]

NAME_RULES = [
    (r"iphone", "phone", "iOS"), (r"ipad", "tablet", "iPadOS"),
    (r"android|galaxy|pixel|redmi|xiaomi|poco|oneplus|huawei|honor|oppo|vivo|realme|moto|nokia|sm-[a-z]\d", "phone", "Android"),
    (r"macbook", "laptop", "macOS"), (r"imac|mac-?mini|mac-?studio|mac-?pro", "computer", "macOS"),
    (r"^laptop-[a-z0-9]{6,}", "laptop", "Windows"), (r"^desktop-[a-z0-9]{6,}", "computer", "Windows"),
    (r"printer|laserjet|officejet|deskjet|epson|brother|canon|mfc-|^hp[0-9a-f]{6}|xerox|kyocera|lexmark", "printer", ""),
    (r"chromecast|roku|fire-?tv|firetv|bravia|smart-?tv|\btv\b|-tv|tv-|webos|tizen|shield|appletv|apple-tv", "tv", ""),
    (r"echo|alexa|homepod|sonos|google-?home|nest-?(mini|audio|hub)|speaker", "speaker", ""),
    (r"cam\b|camera|ipcam|doorbell|\bring-|reolink|hikvision|wyze|blink", "camera", ""),
    (r"\bnas\b|diskstation|synology|qnap|truenas|unraid|-nas", "nas", ""),
    (r"raspberry|raspberrypi|^pi-|pihole|pi-hole|^rpi", "raspberry", "Linux"),
    (r"xbox|playstation|ps[345]\b|nintendo", "console", ""),
    (r"^esp[-_]|esp32|esp8266|tasmota|shelly|tuya|wled|sonoff|wiz|hue|tplink-?plug|kasa|smartplug|vacuum|roborock|dyson", "iot", ""),
    (r"router|gateway|fritz|openwrt|mikrotik|unifi|udm|edgerouter|access-?point|\bap\b", "router", ""),
    (r"thinkpad|latitude|xps|zenbook|vivobook|ideapad|surface|laptop|notebook|chromebook", "laptop", ""),
    (r"desktop|workstation|\bpc\b|-pc\b|^pc-", "computer", ""),
    (r"kali|ubuntu|debian|fedora|arch|linux|mint", "computer", "Linux"),
]

SERVICE_RULES = [
    ({"_ipp", "_ipps", "_printer", "_pdl-datastream", "_uscan", "_scanner", "_ptp"}, "printer", ""),
    ({"_googlecast", "_androidtvremote", "_androidtvremote2", "_amzn-wplay", "_roku", "_mediaremotetv", "_airplay"}, "tv", ""),
    ({"_raop", "_spotify-connect", "_sonos", "_sonos-audio"}, "speaker", ""),
    ({"_hap", "_matter", "_matterc", "_hue", "_homekit", "_ewelink", "_shelly", "_esphomelib", "_miio", "_wled"}, "iot", ""),
    ({"_apple-mobdev2"}, "phone", "iOS"),
    ({"_adisk", "_afpovertcp", "_nfs", "_smb"}, "nas", ""),
    ({"_companion-link", "_rdlink"}, "computer", "macOS"),
    ({"_workstation", "_ssh", "_sftp-ssh"}, "computer", "Linux"),
]

VENDOR_RULES = [
    (r"raspberry", "raspberry", "Linux"),
    (r"hikvision|dahua|reolink|wyze|axis comm|amcrest|foscam|\bring\b|\barlo\b|eufy|ezviz|uniview", "camera", ""),
    (r"brother|epson|seiko epson|canon|xerox|lexmark|kyocera|ricoh|konica|zebra", "printer", ""),
    (r"espressif|tuya|shelly|allterco|itead|sonoff|signify|philips lighting|lifx|wiz|ecobee|belkin|wemo|"
     r"roborock|ezviz|dreame|xiaomi comm|chuango|broadlink|meross|tp-link .*kasa", "iot", ""),
    (r"sonos|bose|harman|bang & olufsen|denon|yamaha", "speaker", ""),
    (r"roku|vizio|tcl|hisense|lg innotek|skyworth|amlogic", "tv", ""),
    (r"nintendo|sony interactive|valve", "console", ""),
    (r"synology|qnap|western digital|seagate|buffalo|asustor", "nas", ""),
    (r"ubiquiti|mikrotik|routerboard|netgear|cisco|meraki|aruba|juniper|ruckus|avm|zyxel|d-link|"
     r"tp-link|tplink|linksys|huawei device|sagemcom|technicolor|arris|\bzte\b|fortinet", "network", ""),
    (r"amazon", "iot", "Amazon (Echo / Fire TV / Kindle)"),
    (r"^google", "iot", "Google (Nest / Chromecast)"),
    (r"apple", "computer", "Apple"),          # real Apple MAC: Macs, Apple TVs, HomePods (iPhones randomize)
    (r"intel|realtek|liteon|azurewave|hon hai|foxconn|quanta|compal|wistron|pegatron|dell|lenovo|"
     r"hewlett|hp inc|asustek|micro-star|gigabyte|framework", "computer", ""),
    (r"samsung|lg electronics|sony|motorola|oneplus|xiaomi|oppo|vivo|huawei", "phone", ""),
]

UA_RULES = [
    (r"iphone", "phone", "iOS"), (r"ipad", "tablet", "iPadOS"),
    (r"android.*mobile", "phone", "Android"), (r"android", "tablet", "Android"),
    (r"smart-?tv|tizen|web0s|webos|bravia|hbbtv|roku|aftb|aftm|crkey", "tv", ""),
    (r"playstation|xbox|nintendo", "console", ""),
    (r"windows nt", "computer", "Windows"), (r"macintosh|mac os x", "computer", "macOS"),
    (r"cros", "laptop", "ChromeOS"), (r"linux", "computer", "Linux"),
]

DHCP_RULES = [
    (r"android-dhcp", "phone", "Android"), (r"msft", "computer", "Windows"),
    (r"dhcpcd|isc-dhcp|systemd|networkmanager", "computer", "Linux"), (r"udhcp", "iot", "embedded Linux"),
]

# How much each clue counts: names you gave and specific clues beat vendor guesses.
WEIGHT = {"model": 9, "service": 7, "dhcp": 6, "ua": 6, "name": 5, "vendor": 3, "ttl": 2, "random-mac": 2}


def _match(rules, text):
    for rx, typ, os_ in rules:
        if re.search(rx, text, re.I):
            return typ, os_
    return None


def classify(host, *, gateway=None, me=False, is_local=True, special=False) -> dict:
    """Returns {'type', 'label', 'os', 'reasons': [...]} for a Host from sniffer.py."""
    if special:
        return {"type": "multicast", "label": TYPES["multicast"], "os": "", "reasons": ["special address"]}
    if gateway and host.addr == gateway:
        return {"type": "router", "label": TYPES["router"], "os": "", "reasons": ["it is your default gateway"]}
    if not is_local:
        return {"type": "internet", "label": TYPES["internet"], "os": "", "reasons": ["public internet address"]}

    votes: dict[str, int] = {}
    os_votes: dict[str, int] = {}
    reasons: list[str] = []

    def vote(kind, hit, why):
        if not hit:
            return
        typ, os_ = hit
        votes[typ] = votes.get(typ, 0) + WEIGHT[kind]
        if os_:
            os_votes[os_] = os_votes.get(os_, 0) + WEIGHT[kind]
        reasons.append(why)

    if host.model:
        vote("model", _match(MODEL_RULES, host.model), f"model {host.model!r} (mDNS)")
    for svc in sorted(host.services):
        for names, typ, os_ in SERVICE_RULES:
            if svc in names:
                vote("service", (typ, os_), f"offers {svc} (mDNS)")
                break
    if host.dhcp_class:
        vote("dhcp", _match(DHCP_RULES, host.dhcp_class), f"DHCP client says {host.dhcp_class!r}")
    for ua in list(host.user_agents)[:3]:
        hit = _match(UA_RULES, ua)
        if hit:
            vote("ua", hit, "browser identifies as " + (hit[1] or TYPES[hit[0]]))
            break
    if host.name and host.name_src not in ("dns", "sni", "http", "rdns", "known"):
        vote("name", _match(NAME_RULES, host.name), f"name {host.name!r}")
    if host.vendor == "Private MAC":
        vote("random-mac", ("phone", ""), "randomized MAC (phones do this by default)")
    elif host.vendor:
        vote("vendor", _match(VENDOR_RULES, host.vendor), f"made by {host.vendor}")
    if host.ttl == 128:
        vote("ttl", ("computer", "Windows"), "TTL 128 (Windows default)")

    if me:
        votes["computer"] = votes.get("computer", 0) + 20
        reasons.insert(0, "this machine")

    if not votes:
        return {"type": "unknown", "label": TYPES["unknown"], "os": "", "reasons": ["no clues yet"]}
    typ = max(votes, key=votes.get)
    os_ = max(os_votes, key=os_votes.get) if os_votes else ""
    return {"type": typ, "label": TYPES[typ], "os": os_, "reasons": reasons}


UA_RX = re.compile(rb"\r\nuser-agent:\s*([^\r\n]{1,300})", re.I)
