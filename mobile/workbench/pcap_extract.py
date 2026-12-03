"""纯 Python PCAP 流量解析器：提取 DNS 域名映射、TLS SNI、HTTP 明文请求与敏感线索。"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import struct
import subprocess
from decimal import Decimal
from pathlib import Path

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")
_SYSTEM_NOISE_HOSTS = frozenset({
    "digitalassetlinks.googleapis.com", "android.googleapis.com", "update.googleapis.com",
    "connectivitycheck.gstatic.com", "clients3.google.com", "mtalk.google.com",
    "play.googleapis.com", "youtubei.googleapis.com", "time.android.com", "ota.googlezip.net",
})
SENSITIVE_HINTS = tuple(
    (name, re.compile(r"(?:^|[?&;,{\"'\s])(?:" + keys + r")(?:[\"']?\s*[:=]\s*[\"']?[^\s&,\"'\}]{2,})", re.I))
    for name, keys in (
        ("device_id", "imei|imsi|oaid|android_id|device_id|deviceid|udid|aaid"),
        ("location", "lat|lng|lon|latitude|longitude|gps|coord|location"),
        ("phone_info", "phone|mobile|msisdn|iccid|mac|bssid|ssid"),
        ("account", "token|session|cookie|userid|uid|email|auth"),
    )
)
DOMAIN_CATEGORIES = (
    ("广告追踪", re.compile(r"(?:doubleclick\.net|googlesyndication|adservice|admob|ads\.|ad\.|pangolin|gdt\.qq\.com|openx|criteo)", re.I)),
    ("统计埋点", re.compile(r"(?:matomo|google-analytics|umeng\.com|sensorsdata|appsflyer|adjust\.com|crashlytics|bugly|analytics|telemetry|metrics\.|log\.)", re.I)),
    ("地图定位", re.compile(r"(?:openstreetmap\.org|geopf\.fr|cartes-ign|geomobileservices|amap\.com|map\.baidu\.com|mapbox\.com)", re.I)),
)


def classify_flow(host: str, path: str = "", extra_text: str = "") -> list[str]:
    """对域名、请求路径与明文载荷做通用的敏感线索与外联类型标注。"""
    tags: list[str] = []
    h_str = host or ""
    for label, pat in DOMAIN_CATEGORIES:
        if pat.search(h_str):
            tags.append(label)
    hay = f"{path or ''} {extra_text or ''}"
    if hay.strip():
        for name, pat in SENSITIVE_HINTS:
            if pat.search(hay) and name not in tags:
                tags.append(name)
    return tags


def _iter_pcap(path: Path):
    data = path.read_bytes()
    if len(data) < 24:
        return
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return
    _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHiIII", data[:24])
    pos = 24
    while pos + 16 <= len(data):
        ts_sec, ts_usec, incl_len, _ = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        if pos + incl_len > len(data):
            break
        yield int(ts_sec * 1000 + ts_usec // 1000), linktype, data[pos:pos + incl_len]
        pos += incl_len


def _strip_link(linktype: int, pkt: bytes) -> tuple[int, bytes] | None:
    if linktype == 1 and len(pkt) >= 14:  # Ethernet
        eth = struct.unpack("!H", pkt[12:14])[0]
        return eth, pkt[14:]
    if linktype == 113 and len(pkt) >= 16:  # Linux SLL
        proto = struct.unpack("!H", pkt[14:16])[0]
        return proto, pkt[16:]
    if linktype == 276 and len(pkt) >= 20:  # Linux SLL2
        proto = struct.unpack("!H", pkt[0:2])[0]
        return proto, pkt[20:]
    if linktype in (101, 12) and len(pkt) >= 1:  # Raw IP
        ver = pkt[0] >> 4
        return (0x0800 if ver == 4 else 0x86DD), pkt
    return None


def _parse_ip(eth: int, payload: bytes):
    if eth == 0x0800 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        if ihl < 20 or len(payload) < ihl:
            return None
        proto = payload[9]
        src = str(ipaddress.IPv4Address(payload[12:16]))
        dst = str(ipaddress.IPv4Address(payload[16:20]))
        return src, dst, proto, payload[ihl:]
    if eth == 0x86DD and len(payload) >= 40:
        proto = payload[6]
        src = str(ipaddress.IPv6Address(payload[8:24]))
        dst = str(ipaddress.IPv6Address(payload[24:40]))
        return src, dst, proto, payload[40:]
    return None


def _dns_name(buf: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    labels, jumped, orig = [], False, offset
    while offset < len(buf) and depth < 12:
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                orig = offset + 2
                jumped = True
            offset = ptr
            depth += 1
            continue
        offset += 1
        labels.append(buf[offset:offset + length].decode("ascii", "ignore"))
        offset += length
    return ".".join(l for l in labels if l), (orig if jumped else offset)


def _parse_dns(udp_payload: bytes, ip_to_domain: dict[str, str]) -> list[str]:
    if len(udp_payload) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", udp_payload[4:8])
    pos = 12
    queried = []
    for _ in range(min(qdcount, 8)):
        name, pos = _dns_name(udp_payload, pos)
        pos += 4
        if name:
            queried.append(name.lower())
    for _ in range(min(ancount, 32)):
        if pos >= len(udp_payload):
            break
        name, pos = _dns_name(udp_payload, pos)
        if pos + 10 > len(udp_payload):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", udp_payload[pos:pos + 10])
        pos += 10
        rdata = udp_payload[pos:pos + rdlen]
        pos += rdlen
        domain = (name or (queried[0] if queried else "")).lower()
        if not domain:
            continue
        if rtype == 1 and rdlen == 4:
            ip_to_domain[str(ipaddress.IPv4Address(rdata))] = domain
        elif rtype == 28 and rdlen == 16:
            ip_to_domain[str(ipaddress.IPv6Address(rdata))] = domain
    return queried


def _extract_tls_sni(payload: bytes) -> str | None:
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    pos = 43
    if pos >= len(payload):
        return None
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > len(payload):
        return None
    cs_len = struct.unpack("!H", payload[pos:pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > len(payload):
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return None
    ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
    pos += 2
    end = min(len(payload), pos + ext_total)
    while pos + 4 <= end:
        etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
        pos += 4
        if etype == 0 and pos + 5 <= end:
            slen = struct.unpack("!H", payload[pos + 3:pos + 5])[0]
            host = payload[pos + 5:pos + 5 + slen].decode("ascii", "ignore").strip().lower()
            return host or None
        pos += elen
    return None


def _extract_http(payload: bytes) -> tuple[str, str, str, list[str]] | None:
    if not any(payload.startswith(m) for m in HTTP_METHODS):
        return None
    text = payload[:4096].decode("utf-8", "ignore")
    lines = text.splitlines()
    if not lines:
        return None
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    method, path = parts[0], parts[1]
    host = ""
    for line in lines[1:30]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip().split(":")[0].lower()
            break
    tags = [name for name, pat in SENSITIVE_HINTS if pat.search(text)]
    return method, host, path[:240], tags


def _registered_wireshark_dirs():
    import winreg

    uninstall = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, uninstall, 0, winreg.KEY_READ | view) as root:
                    for i in range(winreg.QueryInfoKey(root)[0]):
                        try:
                            with winreg.OpenKey(root, winreg.EnumKey(root, i)) as app:
                                name, _ = winreg.QueryValueEx(app, "DisplayName")
                                if name.startswith("Wireshark"):
                                    location, _ = winreg.QueryValueEx(app, "InstallLocation")
                                    if location:
                                        yield Path(os.path.expandvars(location))
                        except FileNotFoundError:
                            continue
            except FileNotFoundError:
                continue


def _find_tshark() -> str | None:
    if configured := os.environ.get("VSCAN_TSHARK_BIN"):
        if Path(configured).is_file():
            return configured
    if os.name == "nt":
        for directory in _registered_wireshark_dirs():
            candidate = directory / "tshark.exe"
            if candidate.is_file():
                return str(candidate)
    installed = shutil.which("tshark")
    if installed:
        return installed
    windows_path = Path(r"C:\Program Files\Wireshark\tshark.exe")
    return str(windows_path) if windows_path.is_file() else None


def _body_preview(payload: str) -> str:
    hex_payload = payload.replace(":", "")
    if hex_payload and len(hex_payload) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", hex_payload, re.I):
        payload = bytes.fromhex(hex_payload[:4096]).decode("utf-8", "replace")
    return payload[:512]


def _parse_with_tshark(path: Path, keylog_path: Path, tshark_bin: str) -> list[dict]:
    fields = (
        "frame.time_epoch", "ip.dst", "ipv6.dst", "tcp.dstport", "udp.dstport",
        "http.host", "http.request.method", "http.request.uri",
        "http2.headers.authority", "http2.headers.method", "http2.headers.path",
        "http3.headers.authority", "http3.headers.method", "http3.headers.path",
        "http.file_data",
    )
    cmd = [
        tshark_bin, "-r", str(path), "-o", f"tls.keylog_file:{keylog_path}",
        "-Y", "(http.request || http2.headers.path || http3.headers.path || http3) && (tls || quic || http3)",
        "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
    ]
    for field in fields:
        cmd.extend(("-e", field))
    result = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace",
                            check=True, timeout=60)
    flows = []
    for line in result.stdout.splitlines():
        ts, ipv4, ipv6, tcp_port, udp_port, *headers, payload = line.split("\t", len(fields) - 1)
        dst = ipv4 or ipv6
        for version, port, (authority, method, req_path) in zip(
            ("1.1", "2", "3"), (tcp_port, tcp_port, udp_port),
            (headers[:3], headers[3:6], headers[6:]),
        ):
            if not (dst and port and method and req_path):
                continue
            host = dst
            if authority:
                host = (authority[1:].partition("]")[0] if authority.startswith("[")
                        else authority.partition(":")[0]).lower()
            if host.rstrip(".") in _SYSTEM_NOISE_HOSTS:
                continue
            body = _body_preview(payload) if version == "1.1" else ""
            flows.append({
                "dst_ip": dst, "dst_port": int(port), "scheme": "https", "http_version": version,
                "method": method, "host": host, "path": req_path, "ts": int(Decimal(ts) * 1000),
                "intercepted_tls": True, "attribution": "tshark + TLS Keylog",
                "body_preview": body,
                "request_tags": classify_flow(host, req_path, body),
            })
    return flows


def parse_pcap(path: Path, keylog_path: Path | None = None) -> tuple[list[dict], dict[str, str]]:
    """解析 pcap 文件，返回 (flows 列表, ip->domain 映射)。"""
    if not path.is_file():
        return [], {}
    ip_to_domain: dict[str, str] = {}
    agg: dict[tuple, dict] = {}
    for ts_ms, linktype, pkt in _iter_pcap(path):
        stripped = _strip_link(linktype, pkt)
        if not stripped:
            continue
        parsed = _parse_ip(*stripped)
        if not parsed:
            continue
        src, dst, proto, l4 = parsed
        if proto == 17 and len(l4) >= 8:  # UDP
            sport, dport = struct.unpack("!HH", l4[:4])
            body = l4[8:]
            if sport == 53 or dport == 53:
                _parse_dns(body, ip_to_domain)
                continue
            if dst.startswith(("127.", "::1")) or ipaddress.ip_address(dst).is_multicast:
                continue
            key = (dst, dport, "udp")
            row = agg.setdefault(key, {
                "dst_ip": dst, "dst_port": dport, "scheme": "udp", "method": "UDP",
                "host": "", "path": "", "ts": ts_ms, "packets": 0, "bytes": 0,
                "request_tags": [], "intercepted_tls": False,
                "attribution": "tcpdump / PCAP",
            })
            row["packets"] += 1
            row["bytes"] += len(body)
        elif proto == 6 and len(l4) >= 20:  # TCP
            sport, dport = struct.unpack("!HH", l4[:4])
            off = ((l4[12] >> 4) & 0x0F) * 4
            if off < 20 or len(l4) < off:
                continue
            if dst.startswith(("127.", "10.0.2.", "::1", "fe80:", "ff")) or ipaddress.ip_address(dst).is_multicast:
                continue
            body = l4[off:]
            sni = _extract_tls_sni(body)
            http = _extract_http(body) if not sni else None
            named_host = sni or (http[1] if http else "")
            if named_host:
                ip_to_domain[dst] = named_host
            host = named_host or ip_to_domain.get(dst, "")
            if host.lower().rstrip(".") in _SYSTEM_NOISE_HOSTS:
                continue
            scheme = "https" if (sni or dport == 443) else ("http" if http or dport == 80 else "tcp")
            key = (dst, dport, scheme)
            row = agg.setdefault(key, {
                "dst_ip": dst, "dst_port": dport, "scheme": scheme,
                "method": http[0] if http else ("TLS" if scheme == "https" else "TCP"),
                "host": "", "path": "", "ts": ts_ms, "packets": 0, "bytes": 0,
                "request_tags": [], "intercepted_tls": False,
                "attribution": "tcpdump / PCAP",
            })
            row["packets"] += 1
            row["bytes"] += len(body)
            if sni:
                row["host"] = sni
            elif http:
                method, host, req_path, tags = http
                row["method"] = method
                if host:
                    row["host"] = host
                if req_path and not row["path"]:
                    row["path"] = req_path
                for t in tags:
                    if t not in row["request_tags"]:
                        row["request_tags"].append(t)

    flows = []
    for row in agg.values():
        row["host"] = row["host"] or ip_to_domain.get(row["dst_ip"]) or row["dst_ip"]
        if row["host"].lower().rstrip(".") in _SYSTEM_NOISE_HOSTS:
            continue
        for tag in classify_flow(row["host"], row.get("path", "")):
            if tag not in row["request_tags"]:
                row["request_tags"].append(tag)
        flows.append(row)
    if keylog_path is not None and (tshark_bin := _find_tshark()):
        try:
            flows.extend(_parse_with_tshark(path, keylog_path, tshark_bin))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            logging.getLogger(__name__).warning("tshark 解密解析失败，保留原始 PCAP 证据：%s", exc)
    flows.sort(key=lambda row: row["ts"])
    for idx, row in enumerate(flows, 1):
        row["evidence_id"] = f"PCAP-{idx}"
    return flows, ip_to_domain
