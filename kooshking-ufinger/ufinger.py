#!/usr/bin/env python3
"""uFinger - a tiny Fing-like LAN scanner (standalone, no external services).

Discovers devices with arp-scan, then identifies each one from on-device
signals only: MAC vendor (bundled OUI database), NetBIOS NBSTAT and mDNS
hostnames, SSDP/UPnP descriptions, HTTP(S) page titles and a light probe of
well-known TCP ports. From those signals it makes a best-guess friendly
name and device classification (with the reason recorded). Users can
rename / reclassify any device; user edits are keyed by MAC address and
are never overwritten by later scans.

Serves two pages: "/" (device table) and "/map" (SVG network map).
Standard library only.
"""

import concurrent.futures
import fcntl
import html
import http.client
import json
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("UFINGER_PORT", "8085"))
SUBNET = os.environ.get("UFINGER_SUBNET", "192.168.0.0/24")
SCAN_INTERVAL = int(os.environ.get("UFINGER_SCAN_INTERVAL", "900"))
# Devices not seen for this many days are pruned from the inventory
# at scan time (0 or negative disables pruning). Devices the user has
# customised (name, class or location) are never pruned.
PRUNE_DAYS = int(os.environ.get("UFINGER_PRUNE_DAYS", "30"))
DATA_DIR = os.environ.get("UFINGER_DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "devices.json")
OUI_PATH = os.environ.get("UFINGER_OUI_PATH", "/app/oui.txt")

CLASSES = ["Router", "Computer", "Phone", "Tablet", "TV / Streaming",
           "Camera", "Printer", "NAS", "Smart / IoT", "Miner",
           "Game / VR", "Network", "Unknown"]

# Curated TCP probe set (port -> well-known service label).
PROBE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP",
    111: "RPCbind", 135: "MS-RPC", 139: "NetBIOS", 443: "HTTPS",
    445: "SMB", 548: "AFP", 554: "RTSP", 631: "IPP Printing",
    1723: "PPTP", 1883: "MQTT", 3306: "MySQL", 3389: "RDP",
    5000: "Synology DSM", 5001: "Synology DSM", 5900: "VNC",
    8000: "HTTP", 8080: "HTTP", 8443: "HTTPS", 8554: "RTSP",
    8883: "MQTT (TLS)", 9100: "Raw Printing", 32400: "Plex",
}

# Ports whose probed service is a web UI -> URL scheme for the clickable
# browse links in the device table. Derived from the PROBE_PORTS labels:
# "HTTP" ports are plain http, "HTTPS" ports are https, and Synology DSM
# uses http on 5000 and https on 5001.
WEB_SCHEMES = {80: "http", 443: "https", 5000: "http", 5001: "https",
               8000: "http", 8080: "http", 8443: "https"}

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")

state_lock = threading.Lock()
scan_lock = threading.Lock()
state = {
    "devices": {},      # mac -> record dict
    "positions": {},    # mac -> [x, y] user-arranged network map positions
    "locations": [],    # known location vocabulary, in first-seen order
    "last_scan": None,  # epoch seconds
    "scanning": False,
    "gateway_ip": None,
    "scan_interval": None,  # persisted GUI scan-interval override (seconds)
}


def _valid_interval(value):
    """Return value as an int scan interval if it is a whole number of
    seconds in [60, 86400], else None. Booleans, NaN and infinities are
    rejected even though Python's json accepts them."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value != value or value in (float("inf"), float("-inf")):
        return None
    iv = int(value)
    if iv != value or not (60 <= iv <= 86400):
        return None
    return iv


def _interval_locked():
    """Effective scan interval in seconds; caller must hold state_lock.

    Resolution order: the persisted GUI setting, then the
    UFINGER_SCAN_INTERVAL environment value (SCAN_INTERVAL, which
    itself defaults to 900 when the variable is unset)."""
    v = _valid_interval(state.get("scan_interval"))
    return v if v is not None else SCAN_INTERVAL


def scan_schedule():
    """(interval, last_scan, next_scan) for the API and pages.

    next_scan is last_scan + the effective interval; a scan that is
    triggered manually updates last_scan when it lands, which moves
    next_scan with it, so manual scans reset the schedule."""
    with state_lock:
        interval = _interval_locked()
        last = state["last_scan"]
    return interval, last, (last + interval) if last is not None else None


# ---------------------------------------------------------------------------
# OUI vendor database
# ---------------------------------------------------------------------------

def load_oui(path):
    """Parse IEEE oui.txt or nmap-mac-prefixes into { 'AABBCC': 'Vendor' }.

    IEEE oui.txt has two lines per OUI: 'AA-BB-CC (hex) Vendor' and
    'AABBCC (base 16) Vendor'. First clean entry wins."""
    db = {}
    try:
        with open(path, "r", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                m = re.match(r"^([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$", line)
                if m:
                    key = (m.group(1) + m.group(2) + m.group(3)).upper()
                    db.setdefault(key, clean_vendor(m.group(4)))
                    continue
                m = re.match(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$", line)
                if m:
                    db.setdefault(m.group(1).upper(), clean_vendor(m.group(2)))
                    continue
                m = re.match(r"^([0-9A-Fa-f]{6})\s+(.+)$", line)
                if m:
                    db.setdefault(m.group(1).upper(), clean_vendor(m.group(2)))
    except OSError:
        pass
    return db


def clean_vendor(vendor):
    """Normalise a vendor string from arp-scan / OUI data: drop the IEEE
    '(base 16)' / '(hex)' markers and collapse whitespace."""
    v = (vendor or "").replace("\t", " ")
    v = re.sub(r"^\((?:base 16|hex)\)\s*", "", v.strip())
    v = re.sub(r"\s+", " ", v).strip()
    return v


OUI_DB = load_oui(OUI_PATH)


def oui_vendor(mac):
    prefix = mac.replace(":", "").replace("-", "")[:6].upper()
    return OUI_DB.get(prefix, "")


def is_locally_administered(mac):
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def vendor_short(vendor):
    """'TP-Link Systems, Inc.' -> 'TP-Link'; 'Samsung Electronics' -> 'Samsung'."""
    if not vendor or vendor.startswith("Randomised"):
        return ""
    low = vendor.lower()
    if "raspberry pi" in low:
        return "Raspberry Pi"
    v = vendor.split(",")[0].strip().rstrip(".")
    v = re.sub(r"\s+", " ", v)
    suffixes = [" Incorporated", " Technologies", " Technology", " Electronics",
                " Corporation", " International", " Singapore", " Systems",
                " System", " Limited", " Trading", " Company", " Corp",
                " Inc", " Ltd", " GmbH", " Co.", " Co", " PTE.", " PTE"]
    changed = True
    while changed:
        changed = False
        for suf in suffixes:
            if v.lower().endswith(suf.lower()) and len(v) > len(suf):
                v = v[: -len(suf)].strip()
                changed = True
    return v.strip(" .")


# ---------------------------------------------------------------------------
# Network helpers
# ---------------------------------------------------------------------------

def default_gateway():
    """Default gateway IPv4 from /proc/net/route (host net namespace)."""
    try:
        with open("/proc/net/route") as fh:
            lines = fh.readlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) > 2 and parts[1] == "00000000":
                raw = int(parts[2], 16)
                return ".".join(str((raw >> (8 * i)) & 0xFF) for i in range(4))
    except (OSError, ValueError, IndexError):
        pass
    return None


def detect_interface():
    """Interface whose IPv4 address falls inside SUBNET (fallback: eth0)."""
    try:
        net_ip, prefix = SUBNET.split("/")
        prefix = int(prefix)
    except ValueError:
        return "eth0"
    net_int = struct.unpack(">I", socket.inet_aton(net_ip))[0]
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    for _idx, ifname in socket.if_nameindex():
        if ifname == "lo":
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                packed = fcntl.ioctl(s.fileno(), 0x8915,
                                     struct.pack("256s", ifname.encode()[:15]))
            ip = socket.inet_ntoa(packed[20:24])
        except OSError:
            continue
        if struct.unpack(">I", socket.inet_aton(ip))[0] & mask == net_int & mask:
            return ifname
    return "eth0"


def run_arp_scan():
    iface = detect_interface()
    cmd = ["arp-scan", "--interface=" + iface, "--localnet",
           "--numeric", "--retry=2", "--timeout=400"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    found = {}
    pairings = {}  # mac -> {ip: observation count} for THIS sweep
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        ip, mac = parts[0].strip(), parts[1].strip().lower()
        if not IP_RE.match(ip) or not MAC_RE.match(mac):
            continue
        slot = pairings.setdefault(mac, {})
        slot[ip] = slot.get(ip, 0) + 1
        vendor = parts[2].strip() if len(parts) > 2 else ""
        vendor = clean_vendor(re.sub(r"\s*\(DUP: \d+\)$", "", vendor))
        if vendor.lower().startswith("(unknown"):
            vendor = oui_vendor(mac)
            if not vendor and is_locally_administered(mac):
                vendor = "Randomised MAC (locally administered)"
        elif not vendor:
            vendor = oui_vendor(mac)
        found[mac] = {"ip": ip, "mac": mac, "vendor": vendor}
    return found, pairings


def neighbour_pairs():
    """(mac -> set of ips) from the kernel ARP cache (/proc/net/arp).

    Pairings in the neighbour table are learned from real traffic and
    are usually right - real traffic to an address mostly arrives from
    the interface that owns it - but a weak-host's traffic can
    occasionally flip an entry, so this is supporting evidence, ranked
    below devices' own ARP announcements in choose_primary(). Read it
    BEFORE running a sweep: the sweep's own ARP exchanges pollute the
    cache with weak-host replies. Only complete entries (ATF_COM,
    flag 0x2) are used.
    """
    pairs = {}
    try:
        with open("/proc/net/arp") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return pairs
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, flags, mac = parts[0], parts[2], parts[3].lower()
        if not IP_RE.match(ip) or not MAC_RE.match(mac):
            continue
        try:
            if not int(flags, 16) & 0x2:
                continue
        except ValueError:
            continue
        pairs.setdefault(mac, set()).add(ip)
    return pairs


def choose_primary(mac, candidates, counts, neigh, announced, sweep, current):
    """Pick a device's primary IP from its observed candidate IPs.

    Evidence tiers, strongest first:
    A. IPs the device announced as its own in ARP requests during the
       scan - a request's sender pair belongs to the sending interface.
    B. IPs the kernel neighbour table pairs with this MAC - unless the
       table pairs every candidate with this MAC (it happens when the
       real owner is absent from the table), which cannot
       discriminate and falls through.
    C. IPs no other MAC answered for in this sweep - a contested IP's
       sweep counts are inflated by the second interface answering,
       so uncontested IPs win before counts are compared.
    D. The most frequently observed IP overall.
    Before tiers B-D, candidates are narrowed to the IPs this MAC
    actually answered for in the current sweep (when it answered at
    all): a candidate it did not answer for is history-only and
    suspect - typically the other interface's address recorded during
    an earlier flux.
    Within a tier: most observations, then the current primary, then
    the lowest IP, so the choice is deterministic. `counts` is
    {ip: observations}; `neigh`/`announced` are {mac: set of ips};
    `sweep` is this scan's pairings {mac: {ip: count}}.
    """
    cands = [ip for ip in dict.fromkeys(candidates) if ip]
    if not cands:
        return current

    def best(pool):
        return sorted(pool, key=lambda ip: (-counts.get(ip, 0),
                                            0 if ip == current else 1,
                                            _ip_tuple(ip)))[0]

    def exclusive(pool, evidence):
        by_ip = {}
        for other_mac, ips in evidence.items():
            for ip in ips:
                by_ip.setdefault(ip, set()).add(other_mac)
        return [ip for ip in pool if by_ip.get(ip, set()) == {mac}]

    ann = [ip for ip in cands if ip in announced.get(mac, set())]
    if ann:
        return best(ann)
    seen = sweep.get(mac) or {}
    if seen:
        narrowed = [ip for ip in cands if ip in seen]
        if narrowed:
            cands = narrowed
    base = cands
    endorsed = [ip for ip in cands if ip in neigh.get(mac, set())]
    if endorsed:
        ex = exclusive(endorsed, neigh)
        if len(ex) < len(endorsed) or len(endorsed) == 1:
            return best(ex if ex else endorsed)
        base = endorsed  # table endorses all candidates: no discrimination
    uncontested = [ip for ip in base
                   if not any(ip in ips for other, ips in sweep.items()
                              if other != mac)]
    if uncontested:
        return best(uncontested)
    return best(base)


class ArpSniffer(threading.Thread):
    """Passively harvest (ip, mac) pairs that devices announce as
    their own in ARP requests during a scan.

    A request's sender protocol/hardware pair is the sending
    interface's own address pair - unlike ARP replies, which a
    weak-host may send from any interface for any local address.
    Capture failure (no privilege) simply yields no evidence.
    """

    def __init__(self, iface):
        super().__init__(daemon=True)
        self.iface = iface
        self.pairs = {}
        self._stop_event = threading.Event()

    def run(self):
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.ntohs(0x0806))
            sock.bind((self.iface, 0))
            sock.settimeout(0.5)
        except OSError:
            return
        try:
            while not self._stop_event.is_set():
                try:
                    frame = sock.recv(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                # Ethernet II header is 14 bytes; ARP body follows:
                # htype(2) ptype(2) hlen(1) plen(1) op(2) sha(6) spa(4)
                if len(frame) < 42:
                    continue
                if frame[14:16] != b"\x00\x01" or frame[16:18] != b"\x08\x00":
                    continue
                if frame[18] != 6 or frame[19] != 4:
                    continue
                if frame[20:22] != b"\x00\x01":  # requests only
                    continue
                sha = ":".join("%02x" % b for b in frame[22:28])
                spa = ".".join(str(b) for b in frame[28:32])
                if spa == "0.0.0.0" or not MAC_RE.match(sha) or not IP_RE.match(spa):
                    continue
                self.pairs.setdefault(sha, set()).add(spa)
        finally:
            sock.close()

    def stop(self):
        self._stop_event.set()
        self.join(timeout=2)
        return self.pairs


def _ip_tuple(ip):
    try:
        return tuple(int(p) for p in ip.split("."))
    except (ValueError, AttributeError):
        return (999,)


def probe_ports(ip, timeout=0.7):
    """Light TCP connect probe of the curated port set."""
    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port
        except OSError:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        results = pool.map(check, PROBE_PORTS.keys())
    return sorted(p for p in results if p is not None)


# ---------------------------------------------------------------------------
# Hostname discovery: mDNS reverse PTR, NetBIOS NBSTAT
# ---------------------------------------------------------------------------

def _encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def _read_name(msg, offset):
    labels = []
    jumped = False
    next_offset = offset
    hops = 0
    while offset < len(msg) and hops < 20:
        hops += 1
        length = msg[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                break
            pointer = ((length & 0x3F) << 8) | msg[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        offset += 1
        labels.append(msg[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), next_offset


def mdns_reverse_name(ip, timeout=1.2):
    """Reverse PTR query over mDNS multicast; many devices self-report."""
    qname = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    query = struct.pack(">HHHHHH", 0x0000, 0x0000, 1, 0, 0, 0)
    query += _encode_name(qname) + struct.pack(">HH", 12, 0x8001)  # QU bit set
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(query, ("224.0.0.251", 5353))
        msg, _ = sock.recvfrom(4096)
    except OSError:
        return ""
    finally:
        sock.close()
    try:
        if len(msg) < 12:
            return ""
        qd, an = struct.unpack(">HH", msg[4:8])
        offset = 12
        for _ in range(qd):
            _, offset = _read_name(msg, offset)
            offset += 4
        for _ in range(an):
            _, offset = _read_name(msg, offset)
            if offset + 10 > len(msg):
                return ""
            rtype, _rc, _ttl, rdlen = struct.unpack(">HHIH", msg[offset:offset + 10])
            if rtype == 12:
                name, _ = _read_name(msg, offset + 10)
                if name:
                    return name.rstrip(".")
            offset += 10 + rdlen
    except (struct.error, IndexError):
        return ""
    return ""


def _skip_nbns_name(msg, offset):
    if offset >= len(msg):
        return offset
    if msg[offset] & 0xC0 == 0xC0:
        return offset + 2
    if msg[offset] == 0x20:
        return offset + 1 + 32 + 1
    return offset + 1


def nbstat_name(ip, timeout=1.0):
    """NetBIOS NBSTAT (UDP 137) node status query -> workstation name.

    Responses usually have QDCOUNT=0 and a single answer whose name is the
    34-byte encoded form; parse per the header counts and validate names
    strictly (printable ASCII) so binary junk never becomes a 'hostname'."""
    raw_name = b"*" + b"\x00" * 15
    encoded = b"".join(bytes([0x41 + (b >> 4), 0x41 + (b & 0x0F)]) for b in raw_name)
    tid = random.randint(0, 0xFFFF)
    packet = struct.pack(">HHHHHH", tid, 0x0000, 1, 0, 0, 0)
    packet += b"\x20" + encoded + b"\x00" + struct.pack(">HH", 0x0021, 0x0001)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, 137))
        msg, _ = sock.recvfrom(4096)
    except OSError:
        return ""
    finally:
        sock.close()
    try:
        if len(msg) < 12:
            return ""
        qd, an = struct.unpack(">HH", msg[4:8])
        offset = 12
        for _ in range(qd):
            offset = _skip_nbns_name(msg, offset) + 4
        for _ in range(an):
            offset = _skip_nbns_name(msg, offset)
            if offset + 10 > len(msg):
                return ""
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", msg[offset:offset + 10])
            rdata = msg[offset + 10: offset + 10 + rdlen]
            offset += 10 + rdlen
            if rtype != 0x0021 or not rdata:
                continue
            count = rdata[0]
            names = []
            for i in range(count):
                entry = rdata[1 + i * 18: 1 + (i + 1) * 18]
                if len(entry) < 18:
                    break
                raw = entry[:15].rstrip(b"\x00 ")
                suffix = entry[15]
                flags = struct.unpack(">H", entry[16:18])[0]
                if flags & 0x8000:  # group name (e.g. the workgroup)
                    continue
                try:
                    nm = raw.decode("ascii")
                except UnicodeDecodeError:
                    continue
                if not nm or not all(0x20 <= ord(c) <= 0x7E for c in nm):
                    continue
                names.append((suffix, nm.strip()))
            for suffix, nm in names:
                if suffix == 0x00 and nm:
                    return nm
            return names[0][1] if names else ""
    except (struct.error, IndexError):
        return ""
    return ""




# ---------------------------------------------------------------------------
# SSDP / UPnP discovery
# ---------------------------------------------------------------------------

def _xml_field(xml, tag):
    m = re.search(r"<%s>([^<]+)</%s>" % (tag, tag), xml, re.IGNORECASE)
    return m.group(1).strip() if m else ""


def ssdp_discover(timeout=2.5):
    """One M-SEARCH broadcast; returns {ip: {friendly, model, manufacturer,
    server, description}} enriched from each device's description XML."""
    request = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.5)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(request, ("239.255.255.250", 1900))
        raw = {}
        deadline = time.time() + timeout
        resent = False
        while time.time() < deadline:
            if not resent and time.time() > deadline - timeout / 2:
                try:
                    sock.sendto(request, ("239.255.255.250", 1900))
                except OSError:
                    pass
                resent = True
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            ip = addr[0]
            text = data.decode("utf-8", "replace")
            headers = {}
            for line in text.split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            entry = raw.setdefault(ip, {})
            entry.setdefault("location", headers.get("location", ""))
            entry.setdefault("server", headers.get("server", ""))
    finally:
        sock.close()

    def fetch(entry):
        out = {"friendly": "", "model": "", "manufacturer": "",
               "server": entry.get("server", ""), "description": ""}
        loc = entry.get("location", "")
        if loc:
            m = re.match(r"^http://([^/:]+)(?::(\d+))?(/.*)?$", loc)
            if m:
                host = m.group(1)
                port = int(m.group(2) or 80)
                path = m.group(3) or "/"
                try:
                    conn = http.client.HTTPConnection(host, port, timeout=1.5)
                    conn.request("GET", path, headers={"User-Agent": "uFinger"})
                    resp = conn.getresponse()
                    xml = resp.read(65536).decode("utf-8", "replace")
                    conn.close()
                    out["friendly"] = _xml_field(xml, "friendlyName")
                    out["model"] = _xml_field(xml, "modelName")
                    out["manufacturer"] = _xml_field(xml, "manufacturer")
                    out["description"] = _xml_field(xml, "modelDescription")
                except (OSError, http.client.HTTPException):
                    pass
        return out

    result = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(fetch, e): ip for ip, e in raw.items()}
        for fut in concurrent.futures.as_completed(futures):
            try:
                result[futures[fut]] = fut.result()
            except Exception:
                pass
    return result


# ---------------------------------------------------------------------------
# HTTP(S) title fetching
# ---------------------------------------------------------------------------

def _fetch_title(ip, port, use_tls):
    path = "/"
    for _hop in range(3):
        try:
            if use_tls:
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(ip, port, timeout=1.5, context=ctx)
            else:
                conn = http.client.HTTPConnection(ip, port, timeout=1.5)
            # Accept-Encoding: identity - some servers (AxeOS on the
            # miners) gzip their pages even when never asked, and the
            # raw gzip bytes defeat the <title> search below.
            conn.request("GET", path, headers={"User-Agent": "uFinger",
                                               "Accept-Encoding": "identity"})
            resp = conn.getresponse()
            body = resp.read(65536).decode("utf-8", "replace")
            status = resp.status
            loc = resp.getheader("Location") or ""
            conn.close()
        except (OSError, http.client.HTTPException, ssl.SSLError):
            return ""
        if status in (301, 302, 307, 308) and loc.startswith("/"):
            path = loc
            continue
        m = re.search(r"<title[^>]*>([^<]+)</title>", body, re.IGNORECASE)
        if m:
            return re.sub(r"\s+", " ", m.group(1)).strip()[:80]
        return ""
    return ""


def http_title(ip, open_ports):
    for port, tls in ((80, False), (8080, False), (8000, False),
                      (443, True), (8443, True)):
        if port in open_ports:
            title = _fetch_title(ip, port, tls)
            if title:
                return title
    return ""


def miner_api_probe(ip):
    """Identify miners by their HTTP APIs. AxeOS-family devices
    (NerdQAxe, Bitaxe, ...) and NMminers serve JS single-page web UIs
    whose page titles carry no usable fingerprint - AxeOS answers
    with a gzipped app shell, NMminer with a 'Loading...' redirect
    page - so the title/blob checks in classify() never fire for
    them and they fall through to the Espressif vendor rule. Their
    APIs do identify them. Returns (product_label, hostname), or
    (None, "") when neither API answers. A transport error is
    retried once after a short pause: these are small ESP32 web
    servers and a first attempt can land while the device is still
    busy. An HTTP answer (even a 404) is final - no retry."""
    def get(path):
        for attempt in range(2):
            try:
                conn = http.client.HTTPConnection(ip, 80, timeout=2)
                conn.request("GET", path, headers={"User-Agent": "uFinger"})
                resp = conn.getresponse()
                body = resp.read(65536).decode("utf-8", "replace")
                status = resp.status
                conn.close()
                return body if status == 200 else None
            except (OSError, http.client.HTTPException):
                if attempt == 0:
                    time.sleep(0.3)
        return None

    body = get("/api/system/info")
    if body:
        try:
            info = json.loads(body)
            model = (info.get("deviceModel") or "").strip()
            if model:
                return model, (info.get("hostname") or "").strip()
        except ValueError:
            pass
    body = get("/swarm")
    if body:
        try:
            swarm = json.loads(body)
            if isinstance(swarm, dict) and "summary" in swarm \
                    and "devices" in swarm:
                return "NMminer", ""
        except ValueError:
            pass
    return None, ""


# ---------------------------------------------------------------------------
# Best-guess identification (on-device signals only)
# ---------------------------------------------------------------------------

CLASS_NOUN = {
    "Router": "Router", "Computer": "Computer", "Phone": "Phone",
    "Tablet": "Tablet", "TV / Streaming": "Streaming Device",
    "Camera": "Camera", "Printer": "Printer", "NAS": "NAS",
    "Smart / IoT": "Smart Device", "Miner": "Miner",
    "Game / VR": "Game / VR Device", "Network": "Network Device",
    "Unknown": "Device",
}

PRODUCT_NAMES = [
    ("nerdqaxe", "NerdQAxe"), ("nmminer", "NMMiner"),
    ("nerdminer", "NerdMiner"), ("bitaxe", "Bitaxe"),
    ("diskstation", "Synology DiskStation"),
    ("chromecast", "Chromecast"), ("eureka dongle", "Chromecast"),
    ("google nest hub", "Google Nest Hub"),
    ("nest hub", "Google Nest Hub"), ("pico", "Pico VR Headset"),
]


def clean_hostname(name):
    name = (name or "").strip().rstrip(".")
    if name.lower().endswith(".local"):
        name = name[:-6]
    name = name.replace("_", " ")
    return re.sub(r"\s+", " ", name).strip()


def classify(sig):
    """sig: dict with vendor, ports(set), blob(str), ip, gateway_ip,
    product text fields. Returns (cls, reason, product_name)."""
    vendor = sig["vendor"]
    vlow = vendor.lower()
    ports = sig["ports"]
    blob = sig["blob"]
    reasons = []

    def has(*words):
        return any(w in blob for w in words)

    product = ""
    for token, label in PRODUCT_NAMES:
        if token in blob:
            product = label
            break

    if sig["ip"] == sig["gateway_ip"]:
        return "Router", "Default gateway of this network", product
    if has("nerdqaxe", "nmminer", "nerdminer", "bitaxe") or \
            ("miner" in (sig["title"] or "").lower()):
        reasons.append("Web UI identifies it as a miner")
        return "Miner", "; ".join(reasons), product
    if 554 in ports or 8554 in ports:
        reasons.append("RTSP port open (%s)" % (554 if 554 in ports else 8554))
        return "Camera", "; ".join(reasons), product
    if has("camera", "tapo", "dafang", "hikvision", "dahua", "reolink",
           "wyze", "ipcam", "ip-cam"):
        reasons.append("Name/description mentions a camera")
        return "Camera", "; ".join(reasons), product
    if "synology" in vlow or "qnap" in vlow or 5001 in ports or \
            (5000 in ports and 445 in ports):
        if "synology" in vlow or "qnap" in vlow:
            reasons.append("Vendor %s" % vendor_short(vendor))
        if 5000 in ports or 5001 in ports:
            reasons.append("Synology DSM port open")
        return "NAS", "; ".join(reasons) or "NAS-like services", product
    if has("diskstation", "synology", "qnap", "nas"):
        reasons.append("Name/description mentions a NAS")
        return "NAS", "; ".join(reasons), product
    if 631 in ports or 9100 in ports:
        reasons.append("Printing port open (%s)" % (631 if 631 in ports else 9100))
        return "Printer", "; ".join(reasons), product
    if has("printer", "laserjet", "officejet", "inkjet"):
        reasons.append("Name/description mentions a printer")
        return "Printer", "; ".join(reasons), product
    if has("chromecast", "bravia", "smart tv", "smarttv", "android tv",
           "fire tv", "firetv", "roku", "apple tv", "appletv", "mi tv",
           "television", "eureka dongle") or \
            "tv" in blob.replace("-", " ").split():
        reasons.append("Name/description identifies a TV/streamer")
        return "TV / Streaming", "; ".join(reasons), product
    if has("pico", "oculus", "quest", "playstation", "xbox", "nintendo",
           "steam deck", "vr headset"):
        reasons.append("Name/description identifies a game/VR device")
        return "Game / VR", "; ".join(reasons), product
    if has("ipad", "tablet", "galaxy tab", "mediapad", "tab s"):
        reasons.append("Name/description identifies a tablet")
        return "Tablet", "; ".join(reasons), product
    if has("iphone", "galaxy", "pixel", "oneplus", "redmi", "poco",
           "narzo", "honor", "huawei", "oppo", "vivo", "realme", "android"):
        reasons.append("Name/description identifies a phone")
        return "Phone", "; ".join(reasons), product
    if "raspberry pi" in vlow:
        return "Computer", "Vendor Raspberry Pi", product
    if any(v in vlow for v in ("giga-byte", "micro-star", "asustek",
                               "minisforum", "dell", "lenovo",
                               "hewlett", "hp inc")):
        return "Computer", "PC hardware vendor %s" % vendor_short(vendor), product
    if 3389 in ports:
        reasons.append("RDP port open")
        return "Computer", "; ".join(reasons), product
    if 445 in ports and 135 in ports:
        reasons.append("Windows services (SMB + MS-RPC) open")
        return "Computer", "; ".join(reasons), product
    if has("laptop", "desktop", "notebook", "macbook", "imac", "elmo-",
           "workstation", "-pc"):
        reasons.append("Hostname looks like a computer")
        return "Computer", "; ".join(reasons), product
    if "apple" in vlow:
        return "Phone", "Vendor Apple (no better signal)", product
    if "samsung" in vlow:
        return "Phone", "Vendor Samsung (no better signal)", product
    if any(v in vlow for v in ("tp-link", "netgear", "ubiquiti", "mikrotik",
                               "zyxel", "d-link", "linksys", "asus")):
        reasons.append("Networking vendor %s" % vendor_short(vendor))
        if has("extender", "repeater", "access point", "switch", "router"):
            reasons.append("Name/description is network gear")
        return "Network", "; ".join(reasons), product
    if has("netgear", "extender", "repeater", "access point", "mesh wifi"):
        reasons.append("Name/description is network gear")
        return "Network", "; ".join(reasons), product
    if "espressif" in vlow:
        return "Smart / IoT", "Vendor Espressif (ESP32/ESP8266)", product
    if 1883 in ports or 8883 in ports:
        reasons.append("MQTT port open")
        return "Smart / IoT", "; ".join(reasons), product
    if has("nest", "echo", "homepod", "smart", "iot", "bulb", "plug",
           "thermostat", "doorbell"):
        reasons.append("Name/description identifies a smart device")
        return "Smart / IoT", "; ".join(reasons), product
    if "xiaomi" in vlow:
        return "Smart / IoT", "Vendor Xiaomi (no better signal)", product
    if "google" in vlow:
        return "Smart / IoT", "Vendor Google (Nest/Cast-class device)", product
    if 22 in ports:
        reasons.append("SSH port open")
        return "Computer", "; ".join(reasons), product
    if vendor:
        reasons.append("Vendor %s only" % vendor)
        return "Unknown", "; ".join(reasons), product
    return "Unknown", "No identifying signals", product


GENERIC_TITLES = {"login", "sign in", "home", "index", "welcome", "status",
                  "dashboard", "device", "router", "web management",
                  "web manager", "device information", "sign-in",
                  "loading", "loading...", "please wait"}


def _serial_like(name):
    """True for serial/MAC-style node names (e.g. 'BRN10B1DFD3C4E9') that
    make poor display names."""
    if " " in name or "-" in name:
        return False
    if len(name) < 10:
        return False
    digits = sum(c.isdigit() for c in name)
    return digits >= 4 and name == name.upper()


def guess_name(sig, cls, product):
    """Friendly auto name: discovered hostname > page title > product >
    vendor+class. Serial-like node names are deprioritised."""
    candidates = [clean_hostname(c) for c in
                  (sig["ssdp_friendly"], sig["nbstat"], sig["mdns"])]
    for cleaned in candidates:
        if len(cleaned) >= 2 and not _serial_like(cleaned):
            return cleaned
    title = (sig["title"] or "").strip()
    if len(title) >= 3 and title.lower() not in GENERIC_TITLES:
        return title
    for cleaned in candidates:
        if len(cleaned) >= 2:
            return cleaned
    if product:
        return product
    vs = vendor_short(sig["vendor"])
    noun = CLASS_NOUN.get(cls, "Device")
    if cls == "Computer" and vs == "Raspberry Pi":
        return "Raspberry Pi"
    if vs:
        return "%s %s" % (vs, noun)
    last = sig["ip"].split(".")[-1]
    return "%s (%s)" % (noun, last)


def real_discovered_name(sig, product):
    """The best REAL discovered name in this scan's signals, or "" when
    the scan only supports a generic guess.

    Mirrors guess_name()'s preference order (discovered hostname, then
    a meaningful page title, then a recognised product) but stops
    before the vendor/class fallbacks: a "" result must never overwrite
    a name learned earlier, because the identification signals (SSDP,
    mDNS, NBSTAT, page titles) are flaky per-scan while the name they
    once produced is not."""
    candidates = [clean_hostname(c) for c in
                  (sig["ssdp_friendly"], sig["nbstat"], sig["mdns"])]
    for cleaned in candidates:
        if len(cleaned) >= 2 and not _serial_like(cleaned):
            return cleaned
    title = (sig["title"] or "").strip()
    if len(title) >= 3 and title.lower() not in GENERIC_TITLES:
        return title
    for cleaned in candidates:
        if len(cleaned) >= 2:
            return cleaned
    return product or ""


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

def save_state():
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = DB_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"devices": state["devices"], "positions": state["positions"],
                   "locations": state["locations"],
                   "scan_interval": state["scan_interval"],
                   "last_scan": state["last_scan"]}, fh, indent=1)
    os.replace(tmp, DB_PATH)


def register_location(raw):
    """Canonicalise a raw location string against the vocabulary.

    Returns the value to store on the device ("" for empty input). A
    value that is not yet in the vocabulary - compared case-insensitively
    after trimming - is appended to it, keeping the capitalisation first
    seen. Caller must hold state_lock.
    """
    loc = (raw or "").strip()[:64]
    if not loc:
        return ""
    for existing in state["locations"]:
        if existing.lower() == loc.lower():
            return existing
    state["locations"].append(loc)
    return loc


def load_state():
    try:
        with open(DB_PATH) as fh:
            data = json.load(fh)
        with state_lock:
            state["devices"] = data.get("devices", {})
            state["positions"] = {}
            for mac, pos in (data.get("positions") or {}).items():
                if isinstance(pos, (list, tuple)) and len(pos) == 2:
                    try:
                        state["positions"][mac] = [float(pos[0]), float(pos[1])]
                    except (TypeError, ValueError):
                        pass
            state["last_scan"] = data.get("last_scan")
            state["scan_interval"] = _valid_interval(data.get("scan_interval"))
            # Location vocabulary: the stored list first (in its saved
            # order), then any in-use device locations not yet in it -
            # this seeds the vocabulary for data files written before
            # the vocabulary existed. Dedupe is case-insensitive and
            # keeps the first-seen capitalisation.
            vocab = []
            seen = set()
            for loc in (data.get("locations") or []):
                if isinstance(loc, str):
                    loc = loc.strip()
                    if loc and loc.lower() not in seen:
                        seen.add(loc.lower())
                        vocab.append(loc)
            for rec in state["devices"].values():
                loc = (rec.get("custom_location") or "").strip()
                if loc and loc.lower() not in seen:
                    seen.add(loc.lower())
                    vocab.append(loc)
            state["locations"] = vocab
            for rec in state["devices"].values():
                # Keep the saved online state across a restart: the
                # first scan runs immediately and do_scan()'s
                # missed-scan grace corrects stale entries; forcing
                # False here would flash every device offline in the
                # UI after each restart.
                rec.setdefault("missed_scans", 0)
                if not rec.get("discovered_name") and rec.get("hostname"):
                    # Migration: records written before 1.0.12 carry no
                    # persisted discovered name. If a hostname was ever
                    # discovered, the stored guess was derived from a
                    # real discovered signal, so adopt it as the
                    # discovered name rather than leaving the device
                    # one flaky scan away from a generic name.
                    rec["discovered_name"] = rec.get("guess_name") or rec["hostname"]
    except (OSError, ValueError):
        pass


# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------

def enrich(rec, ssdp_info, gateway_ip):
    ip = rec["ip"]
    # Probe the miner APIs first, while the device is fresh: the
    # port sweep and title fetch below can leave a small ESP32 web
    # server too busy to answer, and the miners' web UIs carry no
    # fingerprint for classify() to find (see miner_api_probe).
    miner_product, api_hostname = miner_api_probe(ip)
    ports = probe_ports(ip)
    mdns = mdns_reverse_name(ip)
    nbstat = nbstat_name(ip)
    title = http_title(ip, set(ports))
    upnp = ssdp_info.get(ip, {})
    blob_parts = [mdns, nbstat, title, upnp.get("friendly", ""),
                  upnp.get("model", ""), upnp.get("manufacturer", ""),
                  upnp.get("description", ""), upnp.get("server", "")]
    sig = {
        "ip": ip, "vendor": rec["vendor"], "ports": set(ports),
        "blob": " ".join(p for p in blob_parts if p).lower(),
        "title": title, "gateway_ip": gateway_ip,
        "ssdp_friendly": upnp.get("friendly", ""),
        "nbstat": nbstat, "mdns": mdns,
    }
    cls, reason, product = classify(sig)
    if miner_product and cls != "Router":
        # An API that identifies the device as a miner is stronger
        # evidence than any title/vendor heuristic.
        cls = "Miner"
        reason = "Miner API identifies it as %s" % miner_product
        product = miner_product
        if api_hostname and not sig["mdns"]:
            sig["mdns"] = api_hostname
    hostname = ""
    cleaned_cands = [clean_hostname(c) for c in
                     (sig["nbstat"], sig["mdns"], sig["ssdp_friendly"])]
    for cleaned in cleaned_cands:
        if len(cleaned) >= 2 and not _serial_like(cleaned):
            hostname = cleaned
            break
    if not hostname:
        for cleaned in cleaned_cands:
            if len(cleaned) >= 2:
                hostname = cleaned
                break
    return {
        "ip": ip, "mac": rec["mac"], "vendor": rec["vendor"],
        "hostname": hostname, "open_ports": ports,
        "http_title": title,
        "guess_class": cls, "guess_reason": reason,
        "_base_name": guess_name(sig, cls, product),
        "discovered_name": real_discovered_name(sig, product),
    }


def do_scan():
    if not scan_lock.acquire(blocking=False):
        return False
    sniffer = None
    with state_lock:
        state["scanning"] = True
    try:
        gateway_ip = default_gateway()
        # Read the neighbour table BEFORE the sweep (the sweep's own
        # ARP traffic pollutes it) and passively capture devices' own
        # ARP announcements for the duration of the scan.
        neigh = neighbour_pairs()
        sniffer = ArpSniffer(detect_interface())
        sniffer.start()
        found, pairings = run_arp_scan()
        # Choose the IP to enrich (probe) per MAC from the evidence;
        # the stored primary is re-chosen with the full history at
        # merge time below.
        with state_lock:
            stored = {mac: (rec.get("ip"), dict(rec.get("ip_counts") or {}))
                      for mac, rec in state["devices"].items()}
        for mac, rec in found.items():
            counts = dict(stored.get(mac, (None, {}))[1])
            for ip, n in pairings.get(mac, {}).items():
                counts[ip] = counts.get(ip, 0) + n
            rec["ip"] = choose_primary(mac, list(pairings.get(mac, {})) or [rec["ip"]],
                                       counts, neigh, sniffer.pairs, pairings,
                                       stored.get(mac, (None, {}))[0])
        ssdp_info = ssdp_discover()
        enriched = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(enrich, rec, ssdp_info, gateway_ip): mac
                       for mac, rec in found.items()}
            for fut in concurrent.futures.as_completed(futures):
                try:
                    enriched[futures[fut]] = fut.result()
                except Exception as exc:
                    print("enrich error:", exc, flush=True)
        announced = sniffer.stop()
        # Liveness for known devices the ARP sweep missed. A device
        # counts as online only on actual contact: an ARP sweep reply
        # (it is in `enriched`) or a successful TCP connect on one of
        # its known open ports (or 80/443). Presence evidence - the
        # device announced itself during this scan (sniffer), or it
        # has a complete entry in the neighbour table read before the
        # sweep - is NOT proof of life on its own: a device stuck
        # re-joining WiFi announces itself without ever becoming
        # reachable, and a departed device's neighbour entry lingers
        # complete while other hosts keep polling it. (1.0.11-1.0.13
        # treated presence as proof and could hold such devices
        # online indefinitely.) Presence instead buys an already-
        # online device exactly one held scan in the merge below,
        # which absorbs a single flaky scan for sleepy WiFi devices -
        # the ESP32 miners routinely sleep through arp-scan sweeps -
        # while a device that has actually left still goes offline
        # within a few scans. Symmetrically (1.0.15), a device that
        # is offline must make contact in two consecutive scans
        # before it shows online again (the per-device "pending"
        # counter), so a device that only blips onto the network -
        # e.g. a miner cycling on a failing power supply - never
        # flips online at all.
        with state_lock:
            known = {mac: (rec.get("ip"), list(rec.get("open_ports") or []),
                           rec.get("vendor", ""))
                     for mac, rec in state["devices"].items()}
        presence = {mac for mac in known
                    if mac not in enriched
                    and (mac in announced or mac in neigh)}
        alive, to_probe = set(), []
        for mac in known:
            if mac in enriched:
                continue
            to_probe.append(mac)

        def _tcp_alive(mac):
            ip, ports = known[mac][0], known[mac][1]
            if not ip:
                return False
            # Two passes: a sleepy device (or one just woken by the
            # sweep) may refuse the first connect and answer the next.
            for attempt in range(2):
                for port in (ports or [80, 443]):
                    try:
                        with socket.create_connection((ip, port), timeout=1.5):
                            return True
                    except OSError:
                        continue
                if attempt == 0:
                    time.sleep(0.3)
            return False

        if to_probe:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                for mac, ok in zip(to_probe, pool.map(_tcp_alive, to_probe)):
                    if ok:
                        alive.add(mac)
        # Enrich the proven-alive devices too, so their ports, titles
        # and classification refresh on the same scan instead of
        # waiting for a lucky ARP sweep (this is what lets the miners'
        # API probe in enrich() reclassify them deterministically).
        extra = [mac for mac in alive if mac not in enriched]
        if extra:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                futures = {pool.submit(enrich,
                                       {"ip": known[mac][0], "mac": mac,
                                        "vendor": known[mac][2]},
                                       ssdp_info, gateway_ip): mac
                           for mac in extra}
                for fut in concurrent.futures.as_completed(futures):
                    try:
                        enriched[futures[fut]] = fut.result()
                    except Exception as exc:
                        print("enrich error:", exc, flush=True)
        # Disambiguate duplicate auto names deterministically (by MAC).
        by_name = {}
        for mac in sorted(enriched):
            by_name.setdefault(enriched[mac]["_base_name"], []).append(mac)
        for base, macs in by_name.items():
            for i, mac in enumerate(macs):
                enriched[mac]["guess_name"] = base if i == 0 else "%s (%d)" % (base, i + 1)
        # Same disambiguation for real discovered names, so two devices
        # reporting the same hostname stay distinguishable.
        by_disc = {}
        for mac in sorted(enriched):
            if enriched[mac].get("discovered_name"):
                by_disc.setdefault(enriched[mac]["discovered_name"], []).append(mac)
        for base, macs in by_disc.items():
            for i, mac in enumerate(macs):
                if i:
                    enriched[mac]["discovered_name"] = "%s (%d)" % (base, i + 1)
        now = int(time.time())
        with state_lock:
            state["gateway_ip"] = gateway_ip
            for mac, rec in state["devices"].items():
                if mac in enriched:
                    continue  # rebuilt below, online with a fresh record
                if mac in alive:
                    # TCP contact. The 1.0.15 gate: an offline device
                    # needs contact in two consecutive scans to come
                    # back online; this scan only arms its counter.
                    rec["missed_scans"] = 0
                    rec["held"] = False
                    rec["last_seen"] = now
                    if rec.get("online"):
                        rec["pending"] = 0
                    else:
                        rec["pending"] = (rec.get("pending") or 0) + 1
                        if rec["pending"] >= 2:
                            rec["online"] = True
                            rec["pending"] = 0
                elif mac in presence and rec.get("online") \
                        and not rec.get("held"):
                    # Presence evidence only: hold the online state
                    # for this one scan, without refreshing last_seen
                    # (no contact was made). The hold cannot chain -
                    # the next scan needs actual contact, so a device
                    # that has left goes offline on the scans that
                    # follow instead of being held online forever.
                    rec["held"] = True
                else:
                    # No contact this scan: any pending run of
                    # consecutive contact scans is broken.
                    rec["pending"] = 0
                    rec["missed_scans"] = rec.get("missed_scans", 0) + 1
                    if rec["missed_scans"] >= 2:
                        rec["online"] = False
            for mac, rec in enriched.items():
                existing = state["devices"].get(mac)
                # Multi-homed attribution: keep every observed IP for
                # this MAC (union across scans) with observation counts,
                # then choose the primary from neighbour-table evidence.
                ips = set()
                counts = {}
                if existing:
                    ips.update(existing.get("ips") or [])
                    counts.update(existing.get("ip_counts") or {})
                    if existing.get("ip"):
                        # Migration: records written before 1.0.7 carry
                        # only the single "ip" field.
                        ips.add(existing["ip"])
                        counts.setdefault(existing["ip"], 1)
                for ip, n in pairings.get(mac, {}).items():
                    ips.add(ip)
                    counts[ip] = counts.get(ip, 0) + n
                primary = choose_primary(mac, sorted(ips), counts, neigh, announced,
                                         pairings,
                                         existing.get("ip") if existing else rec["ip"])
                # Online gate (1.0.15): contact in this scan flips a
                # device online immediately only if it is already
                # online or brand new; an offline device must first
                # arm its pending counter and make contact again in
                # the next scan, so a lone blip never shows online.
                if existing is None or existing.get("online"):
                    new_online, new_pending = True, 0
                else:
                    new_pending = (existing.get("pending") or 0) + 1
                    new_online = new_pending >= 2
                    if new_online:
                        new_pending = 0
                state["devices"][mac] = {
                    "ip": primary, "mac": mac, "vendor": rec["vendor"],
                    "ips": sorted(ips, key=_ip_tuple),
                    "ip_counts": counts,
                    # Never downgrade identity: a scan whose flaky
                    # signals (SSDP/mDNS/NBSTAT/title) came back empty
                    # must not erase a hostname or real discovered name
                    # learned by an earlier scan. Only another real
                    # value replaces the stored one, so an offline
                    # device keeps the last name it was known by.
                    "hostname": rec["hostname"] or
                                (existing.get("hostname") if existing else ""),
                    "discovered_name": rec.get("discovered_name") or
                                       (existing.get("discovered_name") if existing else None),
                    "open_ports": rec["open_ports"],
                    "http_title": rec["http_title"],
                    "guess_name": rec["guess_name"],
                    "guess_class": rec["guess_class"],
                    "guess_reason": rec["guess_reason"],
                    "custom_name": existing.get("custom_name") if existing else None,
                    "custom_class": existing.get("custom_class") if existing else None,
                    "custom_location": existing.get("custom_location") if existing else None,
                    "first_seen": existing["first_seen"] if existing else now,
                    "last_seen": now, "online": new_online,
                    "missed_scans": 0, "pending": new_pending,
                    "held": False,
                }
            if PRUNE_DAYS > 0:
                cutoff = now - PRUNE_DAYS * 86400
                stale = [mac for mac, rec in state["devices"].items()
                         if rec.get("last_seen", now) < cutoff
                         and not rec.get("custom_name")
                         and not rec.get("custom_class")
                         and not rec.get("custom_location")]
                for mac in stale:
                    del state["devices"][mac]
                    state["positions"].pop(mac, None)
                if stale:
                    print("pruned %d stale device(s) unseen for over "
                          "%d days" % (len(stale), PRUNE_DAYS), flush=True)
            state["last_scan"] = now
            save_state()
        return True
    finally:
        if sniffer is not None:
            sniffer.stop()
        with state_lock:
            state["scanning"] = False
        scan_lock.release()


def _scan_once():
    try:
        do_scan()
    except Exception as exc:
        print("scan error:", exc, flush=True)


def do_scan_async():
    if state["scanning"]:
        return False
    threading.Thread(target=_scan_once, daemon=True).start()
    return True


def scan_loop():
    while True:
        attempt = time.time()
        _scan_once()
        # Wait until last_scan + the effective interval, recomputed in
        # short increments so an interval changed in the GUI takes
        # effect from the last scan without a restart, and a manual
        # scan (which moves last_scan) resets the schedule. The base
        # never precedes this loop's own attempt, so repeated scan
        # failures cannot spin the loop.
        while True:
            with state_lock:
                last = state["last_scan"]
                interval = _interval_locked()
            base = max(last or 0, attempt)
            remaining = base + interval - time.time()
            if remaining <= 0:
                break
            time.sleep(min(remaining, 5.0))


# ---------------------------------------------------------------------------
# Presentation helpers
# ---------------------------------------------------------------------------

def effective(rec):
    out = dict(rec)
    # Display precedence: the user's own name, then the persisted real
    # discovered name, then the (possibly generic) per-scan guess.
    out["name"] = (rec.get("custom_name") or rec.get("discovered_name")
                   or rec.get("guess_name") or "Unknown Device")
    out["class"] = rec.get("custom_class") or rec.get("guess_class") or "Unknown"
    out["customised"] = bool(rec.get("custom_name") or rec.get("custom_class"))
    out["location"] = rec.get("custom_location") or ""
    out["also_ips"] = sorted((ip for ip in (rec.get("ips") or [])
                              if ip and ip != rec.get("ip")), key=_ip_tuple)
    out["ports"] = []
    for p in rec.get("open_ports", []):
        entry = {"port": p, "service": PROBE_PORTS.get(p, "")}
        scheme = WEB_SCHEMES.get(p)
        if scheme:
            entry["url"] = "%s://%s:%d" % (scheme, rec["ip"], p)
        out["ports"].append(entry)
    return out


def link_multihomed(devices):
    """Display-level grouping of one host's interfaces.

    A weak-host interface may never answer an ARP sweep for its
    sibling interface's address, so a record's own observed IPs can
    miss the host's other address entirely. Records that are (a) both
    online, (b) carry an identical non-empty hostname and (c) have
    overlapping observed-IP sets are treated as interfaces of one
    host, and each record's also_ips gains the group's other
    addresses. All three conditions must hold, so distinct devices
    are not merged; nothing is persisted - the stored per-record
    attribution is untouched.
    """
    groups = []
    for d in devices:
        host = (d.get("hostname") or "").strip().casefold()
        if not d.get("online") or not host:
            continue
        ips = {d["ip"]} | set(d.get("also_ips") or [])
        for g in groups:
            if g["hostname"] == host and g["ips"] & ips:
                g["members"].append(d)
                g["ips"] |= ips
                break
        else:
            groups.append({"hostname": host, "ips": set(ips), "members": [d]})
    for g in groups:
        if len(g["members"]) < 2:
            continue
        for d in g["members"]:
            d["also_ips"] = sorted(g["ips"] - {d["ip"]}, key=_ip_tuple)
    return devices


def ip_key(rec):
    try:
        return tuple(int(p) for p in rec["ip"].split("."))
    except ValueError:
        return (999,)


CLASS_COLORS = {
    "Router": "#ff6600", "Computer": "#4c8dff", "Phone": "#ab7df8",
    "Tablet": "#26c6da", "TV / Streaming": "#ef5350", "Camera": "#ffd54f",
    "Printer": "#a1887f", "NAS": "#66bb6a", "Smart / IoT": "#26a69a",
    "Miner": "#ffa726", "Game / VR": "#ec407a", "Network": "#78909c",
    "Unknown": "#9e9e9e",
}

CSS = """
  :root {
    color-scheme: dark;
    --bg: #0e0f13; --text: #e8e9eb; --muted: #9aa0ab; --faint: #7d828c;
    --accent: #ff6600; --surface: #2a2c33; --panel: #1a1b20;
    --border: #3a3d46; --row-border: #23252c; --ports: #c9cdd4;
    --badge-bg: #2a2c33; --badge-text: #ffb74d;
    --on: #3fb950; --off: #5a5e66;
  }
  :root[data-theme="light"] {
    color-scheme: light;
    --bg: #f4f5f7; --text: #1d1f24; --muted: #5c636e; --faint: #767e8a;
    --accent: #c25100; --surface: #e7e9ed; --panel: #ffffff;
    --border: #c3c9d2; --row-border: #e1e4e9; --ports: #3d434d;
    --badge-bg: #fdeed3; --badge-text: #9a6200;
    --on: #2da44e; --off: #a6adb8;
  }
  body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; margin: 0; background: var(--bg); color: var(--text); }
  header { padding: 20px 24px 8px; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  .sub { color: var(--muted); font-size: 13px; }
  nav { padding: 0 24px 8px; font-size: 14px; }
  nav a { color: var(--accent); text-decoration: none; margin-right: 16px; }
  nav a.current { color: var(--text); font-weight: 600; }
  .theme-ctl { float: right; display: inline-flex; gap: 2px; border: 1px solid var(--border); border-radius: 8px; padding: 2px; }
  .theme-ctl button { background: transparent; color: var(--muted); border-radius: 6px; padding: 4px 10px; font-size: 12px; }
  .theme-ctl button.active { background: var(--surface); color: var(--text); font-weight: 600; }
  .bar { padding: 8px 24px 16px; display: flex; gap: 16px; align-items: center; flex-wrap: wrap; }
  button { background: var(--accent); color: #fff; border: 0; border-radius: 8px; padding: 7px 14px; font-size: 13px; cursor: pointer; }
  button.secondary { background: var(--surface); color: var(--text); }
  button:disabled { opacity: .5; cursor: default; }
  table { border-collapse: collapse; width: calc(100% - 48px); margin: 0 24px 24px; font-size: 14px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--row-border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  th[data-sort] { cursor: pointer; user-select: none; }
  th[data-sort]:hover { color: var(--text); }
  th .arrow { color: var(--accent); font-size: 10px; margin-left: 4px; }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 6px; }
  .on { background: var(--on); } .off { background: var(--off); }
  .off-row { color: var(--faint); }
  .mono { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 13px; }
  .small { color: var(--muted); font-size: 12px; }
  .badge { background: var(--badge-bg); color: var(--badge-text); border-radius: 6px; padding: 1px 6px; font-size: 11px; margin-left: 6px; }
  .ports { font-size: 12px; color: var(--ports); line-height: 1.5; }
  .ports a { color: var(--accent); text-decoration: none; }
  .ports a:hover { text-decoration: underline; }
  .locbtn { padding: 3px 8px; font-size: 12px; }
  .editable { cursor: pointer; border-radius: 4px; padding: 0 2px; margin: 0 -2px; }
  .editable:hover { background: var(--surface); text-decoration: underline dotted; text-decoration-color: var(--muted); text-underline-offset: 3px; }
  .editable:hover::after { content: ""; display: inline-block; width: 11px; height: 11px; margin-left: 5px; vertical-align: -1px; background: var(--faint); -webkit-mask-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04c.39-.39.39-1.02 0-1.41l-2.34-2.34a1 1 0 0 0-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z'/%3E%3C/svg%3E"); -webkit-mask-size: contain; -webkit-mask-repeat: no-repeat; mask-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04c.39-.39.39-1.02 0-1.41l-2.34-2.34a1 1 0 0 0-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z'/%3E%3C/svg%3E"); mask-size: contain; mask-repeat: no-repeat; }
  .editbtns { margin-top: 6px; display: flex; gap: 6px; flex-wrap: wrap; }
  input[type=text], input[type=number], select { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 7px; font-size: 13px; }
  .legend { padding: 0 24px 8px; font-size: 13px; color: var(--ports); }
  .legend .dot { margin: 0 5px 0 14px; }
  .node { cursor: grab; touch-action: none; }
  .node:active { cursor: grabbing; }
  svg text { user-select: none; -webkit-user-select: none; }
  .link { stroke: var(--border); }
  .panel { fill: var(--panel); }
  .tname { fill: var(--text); }
  .tsub { fill: var(--muted); }
"""

# Theme boot: runs in <head> before the stylesheet so the resolved theme
# is on <html> before first paint (no flash of the wrong theme). The stored
# choice lives in localStorage under a key shared by both pages; "system"
# (the default) stores nothing and follows prefers-color-scheme.
THEME_BOOT = ('<script>(function(){var t=null;'
              'try{t=window.localStorage.getItem("ufinger-theme");}catch(e){}'
              'if(t!=="light"&&t!=="dark"){'
              't=(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches)?"dark":"light";}'
              'document.documentElement.setAttribute("data-theme",t);})();</script>')

THEME_CONTROL = ('<span class="theme-ctl" role="group" aria-label="Theme">'
                 '<button type="button" data-theme-choice="light">Light</button>'
                 '<button type="button" data-theme-choice="dark">Dark</button>'
                 '<button type="button" data-theme-choice="system">System</button></span>')

# Theme control logic: appended to both pages' scripts. An explicit
# Light/Dark choice is persisted and wins; System clears it and follows
# the OS live via a matchMedia change listener.
THEME_JS = """
(function () {
  var KEY = "ufinger-theme";
  var mq = window.matchMedia("(prefers-color-scheme: dark)");
  function stored() {
    try {
      var v = window.localStorage.getItem(KEY);
      return (v === "light" || v === "dark") ? v : null;
    } catch (e) { return null; }
  }
  function apply() {
    var s = stored();
    document.documentElement.setAttribute("data-theme", s || (mq.matches ? "dark" : "light"));
    var cur = s || "system";
    document.querySelectorAll("[data-theme-choice]").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-theme-choice") === cur);
    });
  }
  document.querySelectorAll("[data-theme-choice]").forEach(function (b) {
    b.addEventListener("click", function () {
      var c = b.getAttribute("data-theme-choice");
      try {
        if (c === "system") window.localStorage.removeItem(KEY);
        else window.localStorage.setItem(KEY, c);
      } catch (e) {}
      apply();
    });
  });
  function onSystemChange() { if (!stored()) apply(); }
  if (mq.addEventListener) mq.addEventListener("change", onSystemChange);
  else if (mq.addListener) mq.addListener(onSystemChange);
  apply();
})();
"""

LIST_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>uFinger - Network Scanner</title>
__THEME_BOOT__
<style>__CSS__</style>
</head>
<body>
<header>
  <h1>&#128270; uFinger</h1>
  <div class="sub">Local network device scanner - standalone, guesses from on-device signals</div>
</header>
<nav><a href="/" class="current">Devices</a><a href="/map">Network Map</a>__THEME_CONTROL__</nav>
<div class="bar">
  <span id="counts">Loading&hellip;</span>
  <span id="lastscan" class="sub"></span>
  <button id="scanbtn" onclick="scanNow()">Scan now</button>
  <span class="sub"><label for="interval-min">Scan every</label>
  <input type="number" id="interval-min" min="1" max="1440" step="1" style="width:4.5em"> min
  <button class="secondary" id="interval-apply" style="display:none" onclick="applyInterval()">Set</button></span>
</div>
<div class="bar">
  <input type="text" id="f-text" placeholder="Search name, IP, MAC, vendor or location" size="34">
  <select id="f-type"></select>
  <select id="f-status">
    <option value="all">All statuses</option>
    <option value="online">Online only</option>
    <option value="offline">Offline only</option>
  </select>
  <button class="secondary" id="f-clear">Clear filters</button>
  <span id="showing" class="sub"></span>
</div>
<table>
  <thead><tr><th data-sort="status">Status<span class="arrow"></span></th><th data-sort="ip">IP<span class="arrow"></span></th><th data-sort="name">Name<span class="arrow"></span></th><th data-sort="type">Class<span class="arrow"></span></th><th data-sort="location">Location<span class="arrow"></span></th><th data-sort="ports">Open ports<span class="arrow"></span></th><th data-sort="mac">MAC<span class="arrow"></span></th><th data-sort="vendor">Vendor<span class="arrow"></span></th><th data-sort="first">First seen<span class="arrow"></span></th><th data-sort="last">Last seen<span class="arrow"></span></th></tr></thead>
  <tbody id="rows"></tbody>
</table>
<datalist id="loc-list"></datalist>
<script>
const CLASSES = __CLASSES__;
let locations = __LOCATIONS__;
function fmt(ts) { return ts ? new Date(ts * 1000).toLocaleString() : "-"; }
function esc(s) { const d = document.createElement("div"); d.textContent = s == null ? "" : String(s); return d.innerHTML; }
function escAttr(s) { return esc(s).replace(/"/g, "&quot;"); }
let devices = [];
let intervalBaselineMin = null;  // effective scan interval (minutes) the field is synced to
let editing = -1;  // index into devices of the row being edited (-1 = none)
let sortState = { col: "ip", dir: 1 };
let filterState = { text: "", type: "", status: "all" };
function saveViewState() {
  try { localStorage.setItem("ufinger-list-view", JSON.stringify({ sort: sortState, filter: filterState })); } catch (e) {}
}
function loadViewState() {
  try {
    const raw = localStorage.getItem("ufinger-list-view");
    if (!raw) return;
    const v = JSON.parse(raw);
    if (v.sort && v.sort.col) sortState = { col: v.sort.col, dir: v.sort.dir < 0 ? -1 : 1 };
    if (v.filter) filterState = { text: v.filter.text || "", type: v.filter.type || "", status: v.filter.status || "all" };
  } catch (e) {}
}
function ipKeyOf(ip) {
  const p = String(ip || "").split(".").map(Number);
  if (p.length !== 4 || p.some(isNaN)) return 0;
  return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3];
}
function natCmp(a, b) {
  const as = String(a).toLowerCase().match(/\d+|\D+/g) || [];
  const bs = String(b).toLowerCase().match(/\d+|\D+/g) || [];
  for (let i = 0; i < Math.min(as.length, bs.length); i++) {
    const x = as[i], y = bs[i];
    if (/^\d+$/.test(x) && /^\d+$/.test(y)) {
      const d = Number(x) - Number(y);
      if (d) return d;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return as.length - bs.length;
}
function compareDs(a, b) {
  let r = 0;
  switch (sortState.col) {
    case "status": r = (a.online === "1" ? 0 : 1) - (b.online === "1" ? 0 : 1); break;
    case "ip": r = Number(a.ipkey) - Number(b.ipkey); break;
    case "name": r = natCmp(a.name, b.name); break;
    case "type": r = natCmp(a.type, b.type); break;
    case "location": r = natCmp(a.location, b.location); break;
    case "vendor": r = natCmp(a.vendor, b.vendor); break;
    case "mac": r = natCmp(a.mac, b.mac); break;
    case "ports": r = (Number(a.portcount) - Number(b.portcount)) || (Number(a.portmin) - Number(b.portmin)); break;
    case "first": r = Number(a.first) - Number(b.first); break;
    case "last": r = Number(a.last) - Number(b.last); break;
  }
  if (r) return r * sortState.dir;
  return Number(a.ipkey) - Number(b.ipkey);
}
function visibleDs(ds) {
  if (filterState.text && ds.search.indexOf(filterState.text) === -1) return false;
  if (filterState.type && ds.type !== filterState.type) return false;
  if (filterState.status === "online" && ds.online !== "1") return false;
  if (filterState.status === "offline" && ds.online !== "0") return false;
  return true;
}
async function refresh() {
  if (editing >= 0) return;  // an edit is open: never re-render under it
  const r = await fetch("/api/devices");
  const data = await r.json();
  devices = data.devices;
  if (Array.isArray(data.locations)) locations = data.locations;
  document.getElementById("counts").textContent =
    data.count_online + " online / " + data.count_total + " known devices";
  document.getElementById("lastscan").textContent =
    (data.scanning ? "Scanning now... " : "") +
    (data.last_scan ? "Last scan: " + fmt(data.last_scan) : "No scan yet") +
    (data.next_scan ? " · Next scan: " + fmt(data.next_scan) : "");
  document.getElementById("scanbtn").disabled = data.scanning;
  const ivIn = document.getElementById("interval-min");
  if (ivIn && document.activeElement !== ivIn && data.scan_interval) {
    // While the field is being edited (focused, or holding an unsaved
    // value) leave the field and the Set button exactly as they are.
    if (!intervalFieldDirty()) ivIn.value = Math.round(data.scan_interval / 60);
    intervalBaselineMin = Math.round(data.scan_interval / 60);
    updateIntervalApplyVisibility();
  }
  renderRows();
}
function renderLocOptions() {
  document.getElementById("loc-list").innerHTML =
    locations.map(l => '<option value="' + escAttr(l) + '"></option>').join("");
}
function renderRows() {
  document.getElementById("rows").innerHTML = devices.map((d, i) => rowHtml(d, i)).join("");
  renderLocOptions();
  rebuildTypeOptions();
  applySortFilter();
}
function rebuildTypeOptions() {
  const sel = document.getElementById("f-type");
  const present = CLASSES.filter(c => devices.some(d => d.class === c));
  const extra = [...new Set(devices.map(d => d.class))].filter(c => !present.includes(c));
  const types = present.concat(extra);
  if (filterState.type && !types.includes(filterState.type)) filterState.type = "";
  sel.innerHTML = '<option value="">All types</option>' + types.map(c =>
    "<option" + (c === filterState.type ? " selected" : "") + ' value="' + escAttr(c) + '">' + esc(c) + "</option>").join("");
  sel.value = filterState.type;
}
function applySortFilter() {
  const tbody = document.getElementById("rows");
  const rows = Array.from(tbody.children);
  rows.sort((ra, rb) => compareDs(ra.dataset, rb.dataset));
  let shown = 0;
  rows.forEach(r => {
    tbody.appendChild(r);
    const vis = visibleDs(r.dataset);
    r.style.display = vis ? "" : "none";
    if (vis) shown++;
  });
  document.getElementById("showing").textContent = "Showing " + shown + " of " + rows.length + " devices";
  document.querySelectorAll("th[data-sort]").forEach(th => {
    const arrow = th.querySelector(".arrow");
    if (arrow) arrow.textContent = th.dataset.sort === sortState.col ? (sortState.dir > 0 ? "▲" : "▼") : "";
  });
}
function rowHtml(d, i) {
  const ports = d.ports.length ? d.ports.map(p => {
    const label = esc(p.port + (p.service ? " " + p.service : ""));
    return p.url ? '<a href="' + escAttr(p.url) + '" target="_blank" rel="noopener noreferrer">' + label + "</a>" : label;
  }).join(" &middot; ") : "-";
  const badge = d.customised ? '<span class="badge">edited</span>' : "";
  const host = d.hostname && d.hostname !== d.name ? '<div class="small">host: ' + esc(d.hostname) + "</div>" : "";
  const portNums = d.ports.map(p => p.port);
  const attrs =
    ' data-ipkey="' + ipKeyOf(d.ip) + '"' +
    ' data-name="' + escAttr(d.name) + '"' +
    ' data-type="' + escAttr(d.class) + '"' +
    ' data-location="' + escAttr(d.location || "") + '"' +
    ' data-vendor="' + escAttr(d.vendor || "") + '"' +
    ' data-mac="' + escAttr(d.mac) + '"' +
    ' data-portcount="' + portNums.length + '"' +
    ' data-portmin="' + (portNums.length ? Math.min(...portNums) : 0) + '"' +
    ' data-first="' + (d.first_seen || 0) + '"' +
    ' data-last="' + (d.last_seen || 0) + '"' +
    ' data-online="' + (d.online ? "1" : "0") + '"' +
    ' data-search="' + escAttr((d.name + " " + d.ip + " " + d.mac + " " + (d.vendor || "") + " " + (d.location || "")).toLowerCase()) + '"';
  const also = d.also_ips && d.also_ips.length ?
    '<div class="small">also ' + d.also_ips.map(esc).join(", ") + "</div>" : "";
  return "<tr" + attrs + (d.online ? "" : ' class="off-row"') + ">" +
    "<td><span class='dot " + (d.online ? "on" : "off") + "'></span>" + (d.online ? "Online" : "Offline") + "</td>" +
    "<td class='mono'>" + esc(d.ip) + also + "</td>" +
    '<td id="name-' + i + '"><span class="editable" title="Click to edit name and type" onclick="editRow(' + i + ')"><strong>' + esc(d.name) + "</strong></span>" + badge + host + "</td>" +
    '<td id="class-' + i + '"><span class="editable" title="Click to edit name and type" onclick="editRow(' + i + ')">' + esc(d.class) + '</span><div class="small">' + esc(d.guess_reason || "") + "</div></td>" +
    '<td id="loc-' + i + '">' + locHtml(d, i) + "</td>" +
    '<td class="ports">' + ports + "</td>" +
    "<td class='mono'>" + esc(d.mac) + "</td>" +
    "<td>" + esc(d.vendor || "-") + "</td>" +
    "<td>" + fmt(d.first_seen) + "</td>" +
    "<td>" + fmt(d.last_seen) + "</td></tr>";
}
function locHtml(d, i) {
  const inner = d.location ? esc(d.location) : '<span class="small">-</span>';
  return '<span class="editable" title="Click to edit location" onclick="editLocation(' + i + ')">' + inner + "</span>";
}
function editLocation(i) {
  if (editing >= 0) return;  // another edit is open; the refresh guard owns the table
  const d = devices[i];
  editing = i;
  document.getElementById("loc-" + i).innerHTML =
    '<input type="text" id="edit-loc-' + i + '" list="loc-list" value="' + escAttr(d.location || "") + '" maxlength="64" size="12" placeholder="Pick or type a location">' +
    '<div class="editbtns"><button class="locbtn" onclick="saveLocation(' + i + ')">Save</button>' +
    ' <button class="secondary locbtn" onclick="cancelEdit()">Cancel</button>' +
    (d.location ? ' <button class="secondary locbtn" onclick="clearLocation(' + i + ')">Clear</button>' : "") + "</div>";
  const inp = document.getElementById("edit-loc-" + i);
  inp.focus();
  inp.select();
}
async function saveLocation(i) {
  const d = devices[i];
  const loc = document.getElementById("edit-loc-" + i).value.trim();
  await fetch("/api/device/location", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac: d.mac, location: loc }) });
  editing = -1;
  refresh();
}
async function clearLocation(i) {
  const d = devices[i];
  await fetch("/api/device/location", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac: d.mac, location: "" }) });
  editing = -1;
  refresh();
}
function editRow(i) {
  if (editing >= 0) return;  // another edit is open; the refresh guard owns the table
  const d = devices[i];
  editing = i;
  document.getElementById("name-" + i).innerHTML =
    '<input type="text" id="edit-name-' + i + '" value="' + escAttr(d.name) + '" maxlength="64" size="18">';
  document.getElementById("class-" + i).innerHTML =
    '<select id="edit-class-' + i + '">' + CLASSES.map(c =>
      "<option" + (c === d.class ? " selected" : "") + ">" + esc(c) + "</option>").join("") + "</select>" +
    '<div class="editbtns"><button class="locbtn" onclick="saveRow(' + i + ')">Save</button>' +
    ' <button class="secondary locbtn" onclick="cancelEdit()">Cancel</button>' +
    (d.customised ? ' <button class="secondary locbtn" onclick="revertRow(' + i + ')">Revert</button>' : "") + "</div>";
  const inp = document.getElementById("edit-name-" + i);
  inp.focus();
  inp.select();
}
async function saveRow(i) {
  const d = devices[i];
  const name = document.getElementById("edit-name-" + i).value.trim();
  const cls = document.getElementById("edit-class-" + i).value;
  if (!name) { alert("Name cannot be empty"); return; }
  await fetch("/api/device/update", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac: d.mac, name: name, class: cls }) });
  editing = -1;
  refresh();
}
function cancelEdit() {
  editing = -1;
  refresh();
}
async function revertRow(i) {
  const d = devices[i];
  await fetch("/api/device/reset", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac: d.mac }) });
  editing = -1;
  refresh();
}
async function scanNow() {
  document.getElementById("scanbtn").disabled = true;
  await fetch("/api/scan", { method: "POST" });
  setTimeout(refresh, 2000);
}
function intervalFieldDirty() {
  const ivIn = document.getElementById("interval-min");
  if (!ivIn || intervalBaselineMin === null) return false;
  const v = String(ivIn.value).trim();
  if (v === "") return false;
  const n = parseInt(v, 10);
  return isNaN(n) || n !== intervalBaselineMin;
}
function updateIntervalApplyVisibility() {
  const btn = document.getElementById("interval-apply");
  if (btn) btn.style.display = intervalFieldDirty() ? "" : "none";
}
async function applyInterval() {
  const ivIn = document.getElementById("interval-min");
  const mins = parseInt(ivIn.value, 10);
  if (!mins || mins < 1 || mins > 1440) { alert("Enter a scan interval between 1 and 1440 minutes"); return; }
  const r = await fetch("/api/settings/scan-interval", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ seconds: mins * 60 }) });
  if (!r.ok) { alert("Could not save the scan interval"); return; }
  intervalBaselineMin = mins;  // the saved value is the new clean baseline
  ivIn.value = mins;
  updateIntervalApplyVisibility();
  refresh();
}
document.querySelectorAll("th[data-sort]").forEach(th => {
  th.addEventListener("click", () => {
    const col = th.dataset.sort;
    if (sortState.col === col) sortState.dir = -sortState.dir;
    else { sortState.col = col; sortState.dir = 1; }
    saveViewState();
    applySortFilter();
  });
});
document.getElementById("interval-min").addEventListener("input", updateIntervalApplyVisibility);
document.getElementById("interval-min").addEventListener("change", updateIntervalApplyVisibility);
document.getElementById("f-text").addEventListener("input", e => {
  filterState.text = e.target.value.trim().toLowerCase();
  saveViewState();
  applySortFilter();
});
document.getElementById("f-type").addEventListener("change", e => {
  filterState.type = e.target.value;
  saveViewState();
  applySortFilter();
});
document.getElementById("f-status").addEventListener("change", e => {
  filterState.status = e.target.value;
  saveViewState();
  applySortFilter();
});
document.getElementById("f-clear").addEventListener("click", () => {
  filterState = { text: "", type: "", status: "all" };
  document.getElementById("f-text").value = "";
  document.getElementById("f-type").value = "";
  document.getElementById("f-status").value = "all";
  saveViewState();
  applySortFilter();
});
loadViewState();
document.getElementById("f-text").value = filterState.text;
document.getElementById("f-status").value = filterState.status;
refresh();
setInterval(refresh, 30000);
__THEME_JS__
</script>
</body>
</html>
"""


MAP_W, MAP_H = 1200, 900

MAP_JS = """
var POS = __POS__;
var MAPW = __W__, MAPH = __H__;
var svg = document.getElementById("mapsvg");
var dragging = null;
function svgPoint(evt) {
  var pt = svg.createSVGPoint();
  pt.x = evt.clientX;
  pt.y = evt.clientY;
  return pt.matrixTransform(svg.getScreenCTM().inverse());
}
function clampPos(g, x, y) {
  var w = parseFloat(g.getAttribute("data-w"));
  var h = parseFloat(g.getAttribute("data-h"));
  return [Math.min(Math.max(x, w / 2 + 6), MAPW - w / 2 - 6),
          Math.min(Math.max(y, h / 2 + 6), MAPH - h / 2 - 6)];
}
document.querySelectorAll(".node").forEach(function (g) {
  g.addEventListener("pointerdown", function (e) {
    var mac = g.getAttribute("data-mac");
    var p = svgPoint(e);
    dragging = { g: g, mac: mac, dx: p.x - POS[mac][0], dy: p.y - POS[mac][1] };
    g.setPointerCapture(e.pointerId);
    e.preventDefault();
  });
  g.addEventListener("pointermove", function (e) {
    if (!dragging || dragging.g !== g) return;
    var p = svgPoint(e);
    var np = clampPos(g, p.x - dragging.dx, p.y - dragging.dy);
    POS[dragging.mac] = np;
    g.setAttribute("transform", "translate(" + np[0] + "," + np[1] + ")");
    var line = document.querySelector('.link[data-mac="' + dragging.mac + '"]');
    if (line) { line.setAttribute("x2", np[0]); line.setAttribute("y2", np[1]); }
  });
  function endDrag() {
    if (!dragging || dragging.g !== g) return;
    var mac = dragging.mac;
    var pos = POS[mac];
    dragging = null;
    fetch("/api/device/position", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mac: mac, x: Math.round(pos[0]), y: Math.round(pos[1]) }) });
  }
  g.addEventListener("pointerup", endDrag);
  g.addEventListener("pointercancel", endDrag);
});
async function resetLayout() {
  await fetch("/api/layout/reset", { method: "POST" });
  location.reload();
}
setInterval(function () { if (!dragging) location.reload(); }, 60000);
"""


def _declutter(boxes, width, height, pad=10):
    """Deterministically push overlapping panel boxes apart.

    Boxes are dicts with centre x/y, w/h and a pinned flag. A free panel
    always takes the full push from a pinned one (the gateway and
    user-saved positions are never nudged by newcomers). Two pinned boxes
    that overlap are separated by moving the later one - the only way to
    resolve that conflict. All boxes are clamped inside the canvas.
    """
    for _ in range(400):
        moved = False
        for i in range(len(boxes)):
            a = boxes[i]
            for k in range(i + 1, len(boxes)):
                b = boxes[k]
                dx = b["x"] - a["x"]
                dy = b["y"] - a["y"]
                ox = (a["w"] + b["w"]) / 2 + pad - abs(dx)
                oy = (a["h"] + b["h"]) / 2 + pad - abs(dy)
                if ox <= 0 or oy <= 0:
                    continue
                if a["pinned"] and b["pinned"]:
                    move_a, move_b = 0.0, 1.0
                elif a["pinned"]:
                    move_a, move_b = 0.0, 1.0
                elif b["pinned"]:
                    move_a, move_b = 1.0, 0.0
                else:
                    move_a, move_b = 0.5, 0.5
                if ox < oy:
                    s = 1.0 if dx >= 0 else -1.0
                    a["x"] -= s * ox * move_a
                    b["x"] += s * ox * move_b
                else:
                    s = 1.0 if dy >= 0 else -1.0
                    a["y"] -= s * oy * move_a
                    b["y"] += s * oy * move_b
                moved = True
        for b in boxes:
            b["x"] = min(max(b["x"], b["w"] / 2 + 6), width - b["w"] / 2 - 6)
            b["y"] = min(max(b["y"], b["h"] / 2 + 6), height - b["h"] / 2 - 6)
        if not moved:
            break


def render_map_page():
    import math
    with state_lock:
        devices = [effective(d) for d in sorted(state["devices"].values(), key=ip_key)]
        gateway_ip = state.get("gateway_ip") or default_gateway()
        last_scan = state["last_scan"]
        interval = _interval_locked()
        saved = {}
        for m, p in state["positions"].items():
            if isinstance(p, (list, tuple)) and len(p) == 2:
                try:
                    saved[m] = (float(p[0]), float(p[1]))
                except (TypeError, ValueError):
                    pass
    centre = None
    others = []
    for d in devices:
        if gateway_ip and d["ip"] == gateway_ip and centre is None:
            centre = d
        else:
            others.append(d)
    cx, cy = MAP_W / 2, MAP_H / 2

    def panel_width(d, minimum=0):
        name = (d["name"] if d else "Gateway")[:40]
        sub = "%s · %s" % (d["ip"] if d else (gateway_ip or ""),
                           d["class"] if d else "Router")
        w = max(len(name) * 7.4, len(sub) * 6.2) + 30
        return max(minimum, int(min(320, max(132, math.ceil(w)))))

    # Initial class-grouped radial placement: each class gets an angular
    # sector proportional to its size and its members alternate between
    # two rings. User-saved positions are used verbatim (pinned).
    groups = {}
    for d in others:
        groups.setdefault(d["class"], []).append(d)
    ordered = [c for c in CLASSES if c in groups]
    boxes = [{"mac": None, "x": cx, "y": cy,
              "w": panel_width(centre, minimum=190), "h": 52, "pinned": True}]
    placed = {}
    total = max(len(others), 1)
    angle = -90.0
    for cls in ordered:
        members = groups[cls]
        sector = 360.0 * len(members) / total
        for j, d in enumerate(members):
            if d["mac"] in saved:
                x, y = saved[d["mac"]]
                placed[d["mac"]] = {"mac": d["mac"], "x": x, "y": y,
                                    "w": panel_width(d), "h": 44, "pinned": True}
                continue
            a = math.radians(angle + sector * (j + 0.5) / len(members))
            ring = 300.0 if j % 2 == 0 else 368.0
            placed[d["mac"]] = {"mac": d["mac"],
                                "x": cx + ring * math.cos(a) * 1.24,
                                "y": cy + ring * math.sin(a) * 0.94,
                                "w": panel_width(d), "h": 44, "pinned": False}
        angle += sector
    boxes.extend(placed[d["mac"]] for d in others)
    _declutter(boxes, MAP_W, MAP_H)
    pos = {b["mac"]: (b["x"], b["y"]) for b in boxes if b["mac"]}
    dims = {b["mac"]: (b["w"], b["h"]) for b in boxes if b["mac"]}

    parts = []
    parts.append('<svg id="mapsvg" viewBox="0 0 %d %d" width="100%%" xmlns="http://www.w3.org/2000/svg" role="img">' % (MAP_W, MAP_H))
    for d in others:
        x, y = pos[d["mac"]]
        op = "1" if d["online"] else "0.35"
        parts.append('<line class="link" data-mac="%s" x1="%.0f" y1="%.0f" x2="%.1f" y2="%.1f" stroke-width="1" opacity="%s"/>' % (d["mac"], cx, cy, x, y, op))

    def node(x, y, d, w, h, centre_node=False):
        color = CLASS_COLORS.get(d["class"], "#9e9e9e") if d else "#ff6600"
        op = "1" if (d is None or d["online"]) else "0.45"
        name = (d["name"] if d else "Gateway")[:40]
        ip = d["ip"] if d else (gateway_ip or "")
        cls = d["class"] if d else "Router"
        if centre_node:
            attrs = 'class="gnode"'
        else:
            attrs = 'class="node" data-mac="%s" data-w="%d" data-h="%d"' % (d["mac"], w, h)
        return (
            '<g %s transform="translate(%.1f,%.1f)" opacity="%s">'
            '<rect class="panel" x="%.1f" y="%.1f" width="%d" height="%d" rx="9" stroke="%s" stroke-width="%s"/>'
            '<circle cx="0" cy="%.1f" r="5" fill="%s"/>'
            '<text class="tname" x="0" y="2" font-size="12" font-weight="600" text-anchor="middle">%s</text>'
            '<text class="tsub" x="0" y="16" font-size="10.5" text-anchor="middle">%s &middot; %s</text>'
            "</g>"
        ) % (attrs, x, y, op, -w / 2, -h / 2, w, h, color,
             "2.5" if centre_node else "1.5", -h / 2 + 13, color,
             html.escape(name), html.escape(ip), html.escape(cls))

    for d in others:
        x, y = pos[d["mac"]]
        w, h = dims[d["mac"]]
        parts.append(node(x, y, d, w, h))
    parts.append(node(cx, cy, centre, boxes[0]["w"], boxes[0]["h"], centre_node=True))
    parts.append("</svg>")
    legend_items = []
    counts = {}
    for d in devices:
        counts[d["class"]] = counts.get(d["class"], 0) + 1
    for cls in CLASSES:
        if cls in counts:
            legend_items.append('<span class="dot" style="background:%s"></span>%s (%d)'
                                % (CLASS_COLORS[cls], html.escape(cls), counts[cls]))
    last = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_scan)) if last_scan else "no scan yet"
    nxt = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_scan + interval)) if last_scan else "unknown"
    pos_js = json.dumps({m: [round(p[0], 1), round(p[1], 1)] for m, p in pos.items()})
    script = ((MAP_JS + THEME_JS).replace("__POS__", pos_js)
              .replace("__W__", str(MAP_W)).replace("__H__", str(MAP_H)))
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>uFinger - Network Map</title>
%s
<style>%s</style>
</head>
<body>
<header>
  <h1>&#128270; uFinger - Network Map</h1>
  <div class="sub">Star view &middot; Last scan: %s &middot; Next scan: %s. Lines show logical grouping only - not physical switch wiring.</div>
</header>
<nav><a href="/">Devices</a><a href="/map" class="current">Network Map</a>%s</nav>
<div class="legend">%s</div>
<div class="bar"><button class="secondary" onclick="resetLayout()">Reset layout</button><span class="sub">Drag panels to arrange them - positions are remembered.</span></div>
%s
<script>%s</script>
</body>
</html>""" % (THEME_BOOT, CSS, html.escape(last), html.escape(nxt), THEME_CONTROL, " ".join(legend_items), "".join(parts), script)


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, content_type, status=200):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, status=200):
        self._send(json.dumps(obj), "application/json", status)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, OSError):
            return {}

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with state_lock:
                locs = list(state["locations"])
            page = (LIST_PAGE.replace("__CSS__", CSS)
                    .replace("__CLASSES__", json.dumps(CLASSES))
                    .replace("__LOCATIONS__", json.dumps(locs))
                    .replace("__THEME_BOOT__", THEME_BOOT)
                    .replace("__THEME_CONTROL__", THEME_CONTROL)
                    .replace("__THEME_JS__", THEME_JS))
            self._send(page, "text/html; charset=utf-8")
        elif self.path == "/map":
            self._send(render_map_page(), "text/html; charset=utf-8")
        elif self.path == "/api/devices":
            with state_lock:
                devices = link_multihomed(
                    [effective(d) for d in sorted(state["devices"].values(), key=ip_key)])
                interval = _interval_locked()
                payload = {
                    "last_scan": state["last_scan"],
                    "next_scan": (state["last_scan"] + interval)
                                 if state["last_scan"] is not None else None,
                    "scan_interval": interval,
                    "scanning": state["scanning"],
                    "gateway_ip": state.get("gateway_ip"),
                    "count_online": sum(1 for d in devices if d["online"]),
                    "count_total": len(devices),
                    "devices": devices,
                    "locations": list(state["locations"]),
                }
            self._json(payload)
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path == "/api/scan":
            self._json({"ok": True, "started": do_scan_async()})
        elif self.path == "/api/device/update":
            body = self._read_json()
            mac = (body.get("mac") or "").lower()
            name = (body.get("name") or "").strip()[:64]
            cls = body.get("class") or ""
            if cls not in CLASSES or not name:
                self._json({"ok": False, "error": "invalid name or class"}, 400)
                return
            with state_lock:
                rec = state["devices"].get(mac)
                if rec is None:
                    self._json({"ok": False, "error": "unknown device"}, 404)
                    return
                rec["custom_name"] = name
                rec["custom_class"] = cls
                save_state()
            self._json({"ok": True})
        elif self.path == "/api/device/reset":
            body = self._read_json()
            mac = (body.get("mac") or "").lower()
            with state_lock:
                rec = state["devices"].get(mac)
                if rec is None:
                    self._json({"ok": False, "error": "unknown device"}, 404)
                    return
                rec["custom_name"] = None
                rec["custom_class"] = None
                save_state()
            self._json({"ok": True})
        elif self.path == "/api/device/location":
            body = self._read_json()
            mac = (body.get("mac") or "").lower()
            location = (body.get("location") or "").strip()[:64]
            with state_lock:
                rec = state["devices"].get(mac)
                if rec is None:
                    self._json({"ok": False, "error": "unknown device"}, 404)
                    return
                if location:
                    # Adds the value to the persisted vocabulary when it
                    # is new; clearing a device never removes vocabulary.
                    rec["custom_location"] = register_location(location)
                else:
                    rec["custom_location"] = None
                save_state()
                locations = list(state["locations"])
            self._json({"ok": True, "locations": locations})
        elif self.path == "/api/device/position":
            body = self._read_json()
            mac = (body.get("mac") or "").lower()
            try:
                x = float(body.get("x"))
                y = float(body.get("y"))
            except (TypeError, ValueError):
                self._json({"ok": False, "error": "invalid position"}, 400)
                return
            if not (0 <= x <= MAP_W and 0 <= y <= MAP_H):
                self._json({"ok": False, "error": "position out of bounds"}, 400)
                return
            with state_lock:
                if mac not in state["devices"]:
                    self._json({"ok": False, "error": "unknown device"}, 404)
                    return
                state["positions"][mac] = [round(x), round(y)]
                save_state()
            self._json({"ok": True})
        elif self.path == "/api/layout/reset":
            with state_lock:
                state["positions"] = {}
                save_state()
            self._json({"ok": True})
        elif self.path == "/api/settings/scan-interval":
            body = self._read_json()
            secs = _valid_interval(body.get("seconds"))
            if secs is None:
                self._json({"ok": False,
                            "error": "seconds must be an integer between 60 and 86400"}, 400)
                return
            with state_lock:
                state["scan_interval"] = secs
                save_state()
                last = state["last_scan"]
            self._json({"ok": True, "scan_interval": secs,
                        "last_scan": last,
                        "next_scan": (last + secs) if last is not None else None})
        else:
            self._json({"error": "not found"}, 404)


def main():
    load_state()
    threading.Thread(target=scan_loop, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("uFinger listening on port %d, subnet %s" % (PORT, SUBNET), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
