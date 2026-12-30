"""UDP Multicast + Broadcast + Active Subnet CopyFi Probe + Full Wi-Fi/LAN Device Discovery."""

from __future__ import annotations

import concurrent.futures
import ctypes
import ipaddress
import json
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from ctypes import wintypes
from typing import Callable, Dict, List, Optional, Set, Tuple

from . import APP_NAME, APP_VERSION, MULTICAST_GROUP, PROTOCOL_VERSION
from .utils import get_primary_ip, list_network_interfaces

PEER_TTL_SECONDS = 18.0
LAN_DEVICE_TTL_SECONDS = 300.0
ANNOUNCE_INTERVAL_SECONDS = 3.5

# Standard NetBIOS Node Status (NBSTAT) query packet for UDP port 137
_NBSTAT_QUERY = (
    b"\x81\x00"  # transaction id
    b"\x00\x00"  # flags: query
    b"\x00\x01"  # questions: 1
    b"\x00\x00\x00\x00\x00\x00"
    b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
    b"\x00\x21"  # type: NBSTAT
    b"\x00\x01"  # class: IN
)


def _format_mac(raw_bytes: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw_bytes[:6])


def _is_valid_unicast_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local or ip_str.endswith(".255"))


def _is_randomized_mac(mac: str) -> bool:
    if not mac or len(mac) < 2:
        return False
    try:
        first = int(mac.split(":")[0], 16)
        return bool(first & 0x02) and not bool(first & 0x01)
    except ValueError:
        return False


def _read_windows_arp_table() -> Dict[str, str]:
    """Read Windows IPv4 ARP cache via iphlpapi.GetIpNetTable (no subprocess, <1ms)."""
    out: Dict[str, str] = {}
    if sys.platform != "win32":
        return out
    try:
        class MIB_IPNETROW(ctypes.Structure):
            _fields_ = [
                ("dwIndex", wintypes.DWORD),
                ("dwPhysAddrLen", wintypes.DWORD),
                ("bPhysAddr", ctypes.c_ubyte * 8),
                ("dwAddr", wintypes.DWORD),
                ("dwType", wintypes.DWORD),
            ]

        iphlpapi = ctypes.WinDLL("iphlpapi")
        GetIpNetTable = iphlpapi.GetIpNetTable
        GetIpNetTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
        GetIpNetTable.restype = wintypes.ULONG

        size = wintypes.ULONG(0)
        GetIpNetTable(None, ctypes.byref(size), False)
        if size.value <= 0:
            return out
        buf = ctypes.create_string_buffer(size.value + 4096)
        size.value = len(buf)
        res = GetIpNetTable(buf, ctypes.byref(size), False)
        if res != 0:
            return out
        count = struct.unpack_from("<I", buf.raw, 0)[0]
        row_size = ctypes.sizeof(MIB_IPNETROW)
        base_addr = ctypes.addressof(buf) + 4
        for i in range(min(count, 4096)):
            row = MIB_IPNETROW.from_address(base_addr + i * row_size)
            # dwType: 3=dynamic, 4=static (2=invalid)
            if row.dwType not in (3, 4) or row.dwPhysAddrLen != 6:
                continue
            mac_raw = bytes(row.bPhysAddr[:6])
            if mac_raw in (b"\x00" * 6, b"\xff" * 6):
                continue
            ip_str = socket.inet_ntoa(struct.pack("<I", row.dwAddr))
            if not _is_valid_unicast_ip(ip_str):
                continue
            out[ip_str] = _format_mac(mac_raw)
    except Exception:
        return out
    return out


def _get_windows_gateways() -> Set[str]:
    """Read default IPv4 gateway IP(s) via iphlpapi.GetIpForwardTable."""
    gws: Set[str] = set()
    if sys.platform != "win32":
        return gws
    try:
        class MIB_IPFORWARDROW(ctypes.Structure):
            _fields_ = [
                ("dwForwardDest", wintypes.DWORD),
                ("dwForwardMask", wintypes.DWORD),
                ("dwForwardPolicy", wintypes.DWORD),
                ("dwForwardNextHop", wintypes.DWORD),
                ("dwForwardIfIndex", wintypes.DWORD),
                ("dwForwardType", wintypes.DWORD),
                ("dwForwardProto", wintypes.DWORD),
                ("dwForwardAge", wintypes.DWORD),
                ("dwForwardNextHopAS", wintypes.DWORD),
                ("dwForwardMetric1", wintypes.DWORD),
                ("dwForwardMetric2", wintypes.DWORD),
                ("dwForwardMetric3", wintypes.DWORD),
                ("dwForwardMetric4", wintypes.DWORD),
                ("dwForwardMetric5", wintypes.DWORD),
            ]

        iphlpapi = ctypes.WinDLL("iphlpapi")
        GetIpForwardTable = iphlpapi.GetIpForwardTable
        GetIpForwardTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
        GetIpForwardTable.restype = wintypes.ULONG

        size = wintypes.ULONG(0)
        GetIpForwardTable(None, ctypes.byref(size), False)
        if size.value <= 0:
            return gws
        buf = ctypes.create_string_buffer(size.value + 4096)
        size.value = len(buf)
        if GetIpForwardTable(buf, ctypes.byref(size), False) != 0:
            return gws
        count = struct.unpack_from("<I", buf.raw, 0)[0]
        row_size = ctypes.sizeof(MIB_IPFORWARDROW)
        base_addr = ctypes.addressof(buf) + 4
        for i in range(min(count, 2048)):
            row = MIB_IPFORWARDROW.from_address(base_addr + i * row_size)
            if row.dwForwardDest == 0 and row.dwForwardMask == 0:
                gw = socket.inet_ntoa(struct.pack("<I", row.dwForwardNextHop))
                if _is_valid_unicast_ip(gw):
                    gws.add(gw)
    except Exception:
        pass
    return gws


def _send_arp_windows(ip_str: str) -> Optional[str]:
    """Send a Layer-2 ARP Who-Has on Windows (finds phones/PCs even when ICMP & TCP are blocked)."""
    if sys.platform != "win32":
        return None
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")
        SendARP = iphlpapi.SendARP
        SendARP.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        SendARP.restype = ctypes.c_ulong

        dest = struct.unpack("I", socket.inet_aton(ip_str))[0]
        mac = (ctypes.c_ubyte * 6)()
        mac_len = ctypes.c_ulong(6)
        if SendARP(dest, 0, ctypes.byref(mac), ctypes.byref(mac_len)) == 0 and mac_len.value == 6:
            raw = bytes(mac[:6])
            if raw not in (b"\x00" * 6, b"\xff" * 6):
                return _format_mac(raw)
    except Exception:
        pass
    return None


def _query_netbios_name(ip_str: str, timeout: float = 0.35) -> str:
    """Ask Windows / Samba / NAS hosts for their computer name over UDP 137."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(_NBSTAT_QUERY, (ip_str, 137))
        data, _ = sock.recvfrom(4096)
        if len(data) < 57:
            return ""
        num_names = data[56]
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset:offset + 15]
            suffix = data[offset + 15]
            flags = struct.unpack_from(">H", data, offset + 16)[0]
            offset += 18
            # Unique (non-group) Workstation/Server service name
            if suffix in (0x00, 0x20) and not (flags & 0x8000):
                name = raw_name.decode("ascii", errors="ignore").strip()
                if name:
                    return name
    except OSError:
        pass
    finally:
        sock.close()
    return ""


def _resolve_device_name(ip_str: str, mac: str, is_router: bool) -> Tuple[str, str]:
    """Return (friendly_name, device_hint) for a LAN device without CopyFi running."""
    nb = _query_netbios_name(ip_str)
    if nb:
        return nb, "Windows / SMB Computer"
    try:
        rdns = socket.gethostbyaddr(ip_str)[0].strip().rstrip(".")
        if rdns and rdns != ip_str:
            short = rdns.split(".")[0] if rdns.endswith(".local") or rdns.endswith(".lan") else rdns
            return short[:64], ("Wi-Fi Router / Gateway" if is_router else "Network Device")
    except (OSError, socket.herror, socket.gaierror):
        pass
    if is_router:
        return f"Router ({ip_str})", "Wi-Fi Router / Gateway"
    if _is_randomized_mac(mac):
        return f"Mobile / Wi-Fi Device ({ip_str})", "Phone / Tablet / Wi-Fi"
    return f"LAN Device ({ip_str})", "Wi-Fi / LAN Device"


class DiscoveryService:
    """Discovers CopyFi peers AND all live devices on the same Wi-Fi/LAN subnet."""

    def __init__(
        self,
        get_self_info: Callable[[], dict],
        discovery_port: int,
        on_change: Optional[Callable[[List[dict]], None]] = None,
        on_peer_shares_change: Optional[Callable[[dict], None]] = None,
        on_lan_change: Optional[Callable[[List[dict]], None]] = None,
        bind_interface: str = "auto",
    ) -> None:
        self._get_self_info = get_self_info
        self.discovery_port = int(discovery_port)
        self._bind_interface = bind_interface
        self._on_change = on_change
        self._on_peer_shares_change = on_peer_shares_change
        self._on_lan_change = on_lan_change
        self._peers: Dict[str, dict] = {}
        self._lan_devices: Dict[str, dict] = {}  # keyed by IPv4 address
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._threads: List[threading.Thread] = []
        self._scanning = False
        self.status = "starting"
        self.last_scan_ts = 0.0
        self.last_scan_subnet = ""

    @property
    def is_scanning(self) -> bool:
        return self._scanning

    def start(self) -> None:
        self._stop.clear()
        self._setup_socket()
        t_listen = threading.Thread(target=self._listen_loop, name="copyfi-disc-listen", daemon=True)
        t_bcast = threading.Thread(target=self._announce_loop, name="copyfi-disc-announce", daemon=True)
        t_prune = threading.Thread(target=self._prune_loop, name="copyfi-disc-prune", daemon=True)
        self._threads = [t_listen, t_bcast, t_prune]
        for t in self._threads:
            t.start()
        # Run a quick initial ARP + subnet discovery in background shortly after startup
        threading.Thread(target=self._startup_scan, name="copyfi-disc-initscan", daemon=True).start()

    def _startup_scan(self) -> None:
        self._seed_from_arp_cache()
        if not self._stop.wait(0.8):
            self.scan_subnet()

    def stop(self) -> None:
        if self._stop.is_set():
            return
        try:
            self._send_beacon("bye")
        except Exception:
            pass
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        self.status = "stopped"

    def update_config(self, discovery_port: Optional[int] = None, bind_interface: Optional[str] = None) -> None:
        need_restart = False
        if discovery_port is not None and int(discovery_port) != self.discovery_port:
            self.discovery_port = int(discovery_port)
            need_restart = True
        if bind_interface is not None and bind_interface != self._bind_interface:
            self._bind_interface = bind_interface
            need_restart = True
        if need_restart:
            self.stop()
            self.start()
        else:
            self.announce_now()

    def _setup_socket(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        except OSError:
            pass

        try:
            sock.bind(("0.0.0.0", self.discovery_port))
        except OSError:
            sock.bind(("0.0.0.0", 0))
            self.status = "listen-ephemeral"
        else:
            self.status = "active"

        # Join multicast group on all active IPv4 interfaces
        for iface in list_network_interfaces():
            if iface.get("is_apipa"):
                continue
            ip = iface["ip"]
            try:
                mreq = socket.inet_aton(MULTICAST_GROUP) + socket.inet_aton(ip)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            except OSError:
                pass
        try:
            mreq = struct.pack("4s4s", socket.inet_aton(MULTICAST_GROUP), socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            pass

        sock.settimeout(1.0)
        self._sock = sock

    def _build_beacon(self, msg_type: str = "hello") -> bytes:
        info = dict(self._get_self_info())
        info.update({
            "magic": "COPYFI_DISC",
            "proto": PROTOCOL_VERSION,
            "type": msg_type,
            "app": APP_NAME,
            "version": APP_VERSION,
            "ts": time.time(),
        })
        return json.dumps(info, separators=(",", ":")).encode("utf-8")

    def _send_beacon(self, msg_type: str = "hello", unicast_ip: Optional[str] = None) -> None:
        sock = self._sock
        if not sock:
            return
        payload = self._build_beacon(msg_type)
        targets = set()
        if unicast_ip:
            targets.add(unicast_ip)
        else:
            targets.add(MULTICAST_GROUP)
            targets.add("255.255.255.255")
            for iface in list_network_interfaces():
                if iface.get("broadcast") and not iface.get("is_apipa"):
                    targets.add(iface["broadcast"])
        for host in targets:
            try:
                sock.sendto(payload, (host, self.discovery_port))
            except OSError:
                pass

    def announce_now(self) -> None:
        threading.Thread(target=self._send_beacon, args=("hello",), daemon=True).start()

    def _listen_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if not sock:
                break
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                time.sleep(0.2)
                continue
            try:
                msg = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(msg, dict) or msg.get("magic") != "COPYFI_DISC":
                continue
            self._handle_beacon(msg, addr[0])

    def _handle_beacon(self, msg: dict, sender_ip: str) -> None:
        self_info = self._get_self_info()
        device_id = str(msg.get("device_id") or "").strip()
        if not device_id or device_id == self_info.get("device_id"):
            return

        msg_type = msg.get("type", "hello")
        if msg_type == "bye":
            with self._lock:
                removed = self._peers.pop(device_id, None)
            if removed:
                self._emit_change()
                self._emit_lan_change()
            return

        host = sender_ip or str(msg.get("host") or "")
        if not host:
            return

        share_port = int(msg.get("share_port") or 38526)
        peer = {
            "device_id": device_id,
            "device_name": str(msg.get("device_name") or host)[:64],
            "avatar_color": str(msg.get("avatar_color") or "#0A84FF"),
            "host": host,
            "share_port": share_port,
            "os": str(msg.get("os") or "Unknown"),
            "version": str(msg.get("version") or "1.0"),
            "shared_count": int(msg.get("shared_count") or 0),
            "shares_rev": int(msg.get("shares_rev") or 0),
            "require_pin": bool(msg.get("require_pin", False)),
            "bt_addr": str(msg.get("bt_addr") or ""),
            "bt_channel": int(msg.get("bt_channel") or 0),
            "transport": "lan",
            "last_seen": time.time(),
            "manual": False,
        }

        changed = False
        shares_changed = False
        with self._lock:
            prev = self._peers.get(device_id)
            if prev is None:
                self._peers[device_id] = peer
                changed = True
            else:
                if prev.get("manual"):
                    peer["manual"] = True
                if prev.get("shared_count") != peer.get("shared_count") or prev.get("shares_rev") != peer.get("shares_rev"):
                    shares_changed = True
                for k in ("device_name", "host", "share_port", "shared_count", "shares_rev", "require_pin", "bt_addr", "bt_channel"):
                    if prev.get(k) != peer.get(k):
                        changed = True
                        break
                self._peers[device_id] = peer

        if msg_type == "hello" and not self._stop.is_set():
            threading.Thread(target=self._send_beacon, args=("reply", sender_ip), daemon=True).start()

        if changed:
            self._emit_change()
            self._emit_lan_change()
        if shares_changed and self._on_peer_shares_change:
            try:
                self._on_peer_shares_change(dict(peer))
            except Exception:
                pass

    def _announce_loop(self) -> None:
        for delay in (0.1, 0.5, 1.0):
            if self._stop.is_set():
                return
            self._send_beacon("hello")
            self._stop.wait(delay)

        while not self._stop.is_set():
            self._send_beacon("hello")
            self._stop.wait(ANNOUNCE_INTERVAL_SECONDS)

    def _prune_loop(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(4.0)
            now = time.time()
            removed_peer = False
            removed_lan = False
            with self._lock:
                stale = [
                    pid for pid, p in self._peers.items()
                    if not p.get("manual") and (now - p.get("last_seen", 0)) > PEER_TTL_SECONDS
                ]
                for pid in stale:
                    del self._peers[pid]
                    removed_peer = True
                stale_lan = [
                    ip for ip, d in self._lan_devices.items()
                    if (now - d.get("last_seen", 0)) > LAN_DEVICE_TTL_SECONDS
                ]
                for ip in stale_lan:
                    del self._lan_devices[ip]
                    removed_lan = True
            if removed_peer:
                self._emit_change()
            if removed_peer or removed_lan:
                self._emit_lan_change()

    def list_peers(self) -> List[dict]:
        with self._lock:
            peers = [dict(p) for p in self._peers.values()]
        peers.sort(key=lambda p: (p["device_name"].lower(), p["host"]))
        return peers

    def list_lan_devices(self) -> List[dict]:
        """Raw LAN/ARP discovered devices (merged with CopyFi/Web Drop inside engine)."""
        with self._lock:
            devs = [dict(d) for d in self._lan_devices.values()]
        devs.sort(key=lambda d: (d.get("is_router", False), _ip_sort_key(d["ip"])))
        return devs

    def get_peer(self, device_id: str) -> Optional[dict]:
        with self._lock:
            p = self._peers.get(device_id)
            return dict(p) if p else None

    def probe_host(self, host: str, port: Optional[int] = None, timeout: float = 0.9, manual: bool = False) -> Optional[dict]:
        """Directly probe a host:port for CopyFi /api/info (bypasses multicast blocks)."""
        clean_host = host.strip()
        if not clean_host:
            return None
        if ":" in clean_host and clean_host.count(":") == 1 and port is None:
            h, p_str = clean_host.rsplit(":", 1)
            clean_host = h.strip()
            try:
                port = int(p_str.strip())
            except ValueError:
                pass
        target_port = int(port or self._get_self_info().get("share_port") or 38526)
        url = f"http://{clean_host}:{target_port}/api/info"
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"{APP_NAME}/{APP_VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return None
                data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, json.JSONDecodeError, ValueError):
            return None
        if not isinstance(data, dict) or data.get("app") != APP_NAME:
            return None
        self_id = self._get_self_info().get("device_id")
        device_id = str(data.get("device_id") or "")
        if not device_id or device_id == self_id:
            return None
        peer = {
            "device_id": device_id,
            "device_name": str(data.get("device_name") or clean_host)[:64],
            "avatar_color": str(data.get("avatar_color") or "#0A84FF"),
            "host": clean_host,
            "share_port": int(data.get("share_port") or target_port),
            "os": str(data.get("os") or "Unknown"),
            "version": str(data.get("version") or "1.0"),
            "shared_count": int(data.get("shared_count") or 0),
            "require_pin": bool(data.get("require_pin", False)),
            "bt_addr": str(data.get("bt_addr") or ""),
            "bt_channel": int(data.get("bt_channel") or 0),
            "transport": "lan",
            "last_seen": time.time(),
            "manual": manual,
        }
        with self._lock:
            self._peers[device_id] = peer
        self._emit_change()
        self._emit_lan_change()
        return peer

    def _active_subnets(self) -> Tuple[List[ipaddress.IPv4Network], Set[str]]:
        ifaces = list_network_interfaces()
        self_ips = {i["ip"] for i in ifaces}
        self_ips.add(get_primary_ip(self._bind_interface))
        nets: List[ipaddress.IPv4Network] = []
        seen_nets: Set[str] = set()
        preferred = self._bind_interface if (self._bind_interface and self._bind_interface != "auto") else ""
        for iface in ifaces:
            ip = iface["ip"]
            if preferred and ip != preferred:
                continue
            if not preferred and (iface.get("is_apipa") or iface.get("is_virtual")):
                continue
            try:
                prefix = int(iface.get("prefix") or 24)
                # Cap sweep size at /22 (1022 hosts) so corporate /16 networks don't stall
                prefix = max(22, min(30, prefix))
                net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
                ns = str(net)
                if ns not in seen_nets:
                    seen_nets.add(ns)
                    nets.append(net)
            except ValueError:
                pass
        return nets, self_ips

    def _record_lan_device(self, ip: str, mac: str, gateways: Set[str], emit: bool = False) -> bool:
        now = time.time()
        is_router = ip in gateways
        with self._lock:
            prev = self._lan_devices.get(ip)
            if prev:
                prev["last_seen"] = now
                if mac:
                    prev["mac"] = mac
                prev["is_router"] = is_router or prev.get("is_router", False)
                return False
            hint = "Wi-Fi Router / Gateway" if is_router else ("Phone / Tablet / Wi-Fi" if _is_randomized_mac(mac) else "Wi-Fi / LAN Device")
            default_name = f"Router ({ip})" if is_router else (f"Mobile / Wi-Fi Device ({ip})" if _is_randomized_mac(mac) else f"LAN Device ({ip})")
            self._lan_devices[ip] = {
                "ip": ip,
                "mac": mac,
                "name": default_name,
                "device_hint": hint,
                "is_router": is_router,
                "name_resolved": False,
                "last_seen": now,
            }
        if emit:
            self._emit_lan_change()
        return True

    def _seed_from_arp_cache(self) -> int:
        nets, self_ips = self._active_subnets()
        if not nets:
            return 0
        gateways = _get_windows_gateways()
        arp_map = _read_windows_arp_table()
        added = 0
        for ip, mac in arp_map.items():
            if ip in self_ips:
                continue
            try:
                addr = ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if not any(addr in n for n in nets):
                continue
            if self._record_lan_device(ip, mac, gateways, emit=False):
                added += 1
        if added:
            self._emit_lan_change()
        return added

    def scan_subnet(self, port: Optional[int] = None) -> int:
        """
        Discover ALL devices on the same Wi-Fi/LAN network:
          1) UDP multicast + broadcast CopyFi beacons
          2) Instant Windows ARP cache import
          3) Parallel TCP probe for CopyFi instances on share_port
          4) Parallel Windows Layer-2 SendARP sweep (finds Android/iOS/PCs even when ICMP/TCP blocked)
          5) NetBIOS + reverse-DNS friendly name resolution for discovered devices
        Returns number of newly found CopyFi peers.
        """
        if self._scanning:
            return 0
        self._scanning = True
        found_copyfi = 0
        try:
            self._send_beacon("hello")
            nets, self_ips = self._active_subnets()
            if nets:
                self.last_scan_subnet = ", ".join(str(n) for n in nets)
            target_port = int(port or self._get_self_info().get("share_port") or 38526)
            gateways = _get_windows_gateways()

            # Step 1: instant ARP cache pass (shows known Wi-Fi devices in <1ms)
            self._seed_from_arp_cache()

            # Collect candidate host IPs across active subnets (capped at 1024 total)
            candidate_ips: List[str] = []
            seen_ips: Set[str] = set(self_ips)
            for net in nets:
                for host in net.hosts():
                    hs = str(host)
                    if hs not in seen_ips:
                        seen_ips.add(hs)
                        candidate_ips.append(hs)
            candidate_ips = candidate_ips[:1024]

            if candidate_ips:
                # Step 2: parallel TCP probe for CopyFi app (350ms timeout handles sleepy Wi-Fi laptops)
                def _check_copyfi(ip_addr: str) -> Optional[dict]:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.35)
                    try:
                        if s.connect_ex((ip_addr, target_port)) != 0:
                            return None
                    except OSError:
                        return None
                    finally:
                        s.close()
                    return self.probe_host(ip_addr, target_port, timeout=0.8, manual=False)

                with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
                    for res in ex.map(_check_copyfi, candidate_ips):
                        if res:
                            found_copyfi += 1

                # Step 3: Windows Layer-2 SendARP sweep finds phones, tablets, laptops, TVs, printers
                if sys.platform == "win32":
                    with self._lock:
                        already_seen = set(self._lan_devices.keys()) | {p["host"] for p in self._peers.values()}
                    # Re-check already-known IPs quickly AND probe unseen IPs in parallel
                    arp_targets = [ip for ip in candidate_ips if ip not in already_seen]
                    # Also refresh existing LAN devices so offline ones eventually age out
                    refresh_targets = [ip for ip in list(already_seen) if ip not in self_ips and ip in seen_ips]
                    ordered = refresh_targets + arp_targets

                    def _arp_probe(ip_addr: str) -> Tuple[str, Optional[str]]:
                        return ip_addr, _send_arp_windows(ip_addr)

                    workers = min(128, max(8, len(ordered)))
                    any_new = False
                    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                        for ip_addr, mac in ex.map(_arp_probe, ordered):
                            if mac:
                                if self._record_lan_device(ip_addr, mac, gateways, emit=True):
                                    any_new = True
                    # One more ARP cache sweep to pick up any late responders
                    if self._seed_from_arp_cache() or any_new:
                        self._emit_lan_change()

            # Step 4: resolve friendly hostnames (NetBIOS + reverse DNS) for live LAN devices
            with self._lock:
                to_resolve = [
                    (ip, d.get("mac", ""), bool(d.get("is_router", False)))
                    for ip, d in self._lan_devices.items()
                    if not d.get("name_resolved")
                ]
            if to_resolve:
                def _do_resolve(item: Tuple[str, str, bool]) -> Tuple[str, str, str]:
                    ip_addr, mac, is_r = item
                    nm, hint = _resolve_device_name(ip_addr, mac, is_r)
                    return ip_addr, nm, hint

                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(to_resolve))) as ex:
                    resolved_any = False
                    for ip_addr, nm, hint in ex.map(_do_resolve, to_resolve):
                        with self._lock:
                            rec = self._lan_devices.get(ip_addr)
                            if rec:
                                rec["name"] = nm
                                rec["device_hint"] = hint
                                rec["name_resolved"] = True
                                resolved_any = True
                    if resolved_any:
                        self._emit_lan_change()

            self.last_scan_ts = time.time()
            return found_copyfi
        finally:
            self._scanning = False
            self._emit_lan_change()

    def remove_peer(self, device_id: str) -> None:
        with self._lock:
            removed = self._peers.pop(device_id, None)
        if removed:
            self._emit_change()
            self._emit_lan_change()

    def _emit_change(self) -> None:
        if self._on_change:
            try:
                self._on_change(self.list_peers())
            except Exception:
                pass

    def _emit_lan_change(self) -> None:
        if self._on_lan_change:
            try:
                self._on_lan_change(self.list_lan_devices())
            except Exception:
                pass


def _ip_sort_key(ip: str) -> Tuple[int, ...]:
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:
        return (999, 999, 999, 999)
