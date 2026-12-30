"""Minimal zero-dependency UDP 5353 mDNS responder advertising copyfi.local and <device>.local."""

from __future__ import annotations

import re
import socket
import struct
import threading
from typing import Callable, Optional

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353


def sanitize_mdns_label(name: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", (name or "copyfi").lower()).strip("-")
    return (slug[:48] or "copyfi")


def _encode_dns_name(hostname: str) -> bytes:
    out = bytearray()
    for label in hostname.strip(".").split("."):
        b = label.encode("ascii", errors="ignore")[:63]
        if not b:
            continue
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _decode_dns_name(pkt: bytes, offset: int) -> tuple[str, int]:
    labels = []
    pos = offset
    jumped = False
    end_pos = offset
    seen = set()
    while pos < len(pkt):
        if pos in seen:
            break
        seen.add(pos)
        length = pkt[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(pkt):
                break
            ptr = ((length & 0x3F) << 8) | pkt[pos + 1]
            if not jumped:
                end_pos = pos + 2
            pos = ptr
            jumped = True
            continue
        pos += 1
        labels.append(pkt[pos : pos + length].decode("ascii", errors="ignore").lower())
        pos += length
    return ".".join(labels), end_pos


def build_a_response(query_id: int, fqdn: str, ip_str: str, ttl: int = 120) -> bytes:
    ip_bytes = socket.inet_aton(ip_str)
    header = struct.pack("!HHHHHH", query_id, 0x8400, 0, 1, 0, 0)
    name = _encode_dns_name(fqdn)
    answer = name + struct.pack("!HHIH", 1, 0x8001, ttl, 4) + ip_bytes
    return header + answer


class MdnsResponder:
    """Lightweight mDNS responder answering A queries for copyfi.local & <device_name>.local."""

    def __init__(self, get_name: Callable[[], str], get_ip: Callable[[], str]) -> None:
        self._get_name = get_name
        self._get_ip = get_ip
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self.active = False
        self.last_error = ""

    def get_hostname(self) -> str:
        return f"{sanitize_mdns_label(self._get_name())}.local"

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", MDNS_PORT))
            mreq = struct.pack("4sL", socket.inet_aton(MDNS_ADDR), socket.INADDR_ANY)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.settimeout(1.0)
            self._sock = sock
            self.active = True
            self.last_error = ""
            self._thread = threading.Thread(target=self._serve, name="copyfi-mdns", daemon=True)
            self._thread.start()
        except OSError as exc:
            self.active = False
            self.last_error = str(exc)

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        self.active = False

    def _serve(self) -> None:
        while not self._stop.is_set() and self._sock:
            try:
                pkt, addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(pkt) < 12:
                continue
            try:
                qid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", pkt[:12])
                if flags & 0x8000:  # ignore responses
                    continue
                targets = {"copyfi.local", self.get_hostname()}
                pos = 12
                for _ in range(min(qdcount, 8)):
                    qname, pos = _decode_dns_name(pkt, pos)
                    if pos + 4 > len(pkt):
                        break
                    qtype, _qclass = struct.unpack("!HH", pkt[pos : pos + 4])
                    pos += 4
                    if qtype in (1, 255) and qname in targets:
                        ip_str = self._get_ip()
                        if not ip_str or ip_str.startswith("127."):
                            continue
                        resp = build_a_response(qid, qname, ip_str)
                        try:
                            self._sock.sendto(resp, (MDNS_ADDR, MDNS_PORT))
                        except OSError:
                            pass
            except Exception:
                continue
