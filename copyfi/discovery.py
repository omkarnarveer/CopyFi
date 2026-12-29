"""UDP Multicast + Directed Broadcast + Active Subnet LAN Discovery for CopyFi."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Optional

from . import APP_NAME, APP_VERSION, MULTICAST_GROUP, PROTOCOL_VERSION
from .utils import get_primary_ip, list_network_interfaces

PEER_TTL_SECONDS = 18.0
ANNOUNCE_INTERVAL_SECONDS = 3.5


class DiscoveryService:
    """Discovers CopyFi peers on Wi-Fi/LAN via UDP multicast, broadcast, and subnet probe."""

    def __init__(
        self,
        get_self_info: Callable[[], dict],
        discovery_port: int,
        on_change: Optional[Callable[[List[dict]], None]] = None,
        on_peer_shares_change: Optional[Callable[[dict], None]] = None,
        bind_interface: str = "auto",
    ) -> None:
        self._get_self_info = get_self_info
        self.discovery_port = int(discovery_port)
        self._bind_interface = bind_interface
        self._on_change = on_change
        self._on_peer_shares_change = on_peer_shares_change
        self._peers: Dict[str, dict] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._threads: List[threading.Thread] = []
        self._scanning = False
        self.status = "starting"

    def start(self) -> None:
        self._stop.clear()
        self._setup_socket()
        t_listen = threading.Thread(target=self._listen_loop, name="copyfi-disc-listen", daemon=True)
        t_bcast = threading.Thread(target=self._announce_loop, name="copyfi-disc-announce", daemon=True)
        t_prune = threading.Thread(target=self._prune_loop, name="copyfi-disc-prune", daemon=True)
        self._threads = [t_listen, t_bcast, t_prune]
        for t in self._threads:
            t.start()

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
            # Fallback if another CopyFi instance occupies the port on the same machine
            sock.bind(("0.0.0.0", 0))
            self.status = "listen-ephemeral"
        else:
            self.status = "active"

        # Join multicast group on all active IPv4 interfaces
        for iface in list_network_interfaces():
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
            # Reply directly so sender discovers us quickly even if multicast is asymmetric
            threading.Thread(target=self._send_beacon, args=("reply", sender_ip), daemon=True).start()

        if changed:
            self._emit_change()
        if shares_changed and self._on_peer_shares_change:
            try:
                self._on_peer_shares_change(dict(peer))
            except Exception:
                pass

    def _announce_loop(self) -> None:
        # Rapid burst at startup for instant discovery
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
            self._stop.wait(3.0)
            now = time.time()
            removed = False
            with self._lock:
                stale = [
                    pid for pid, p in self._peers.items()
                    if not p.get("manual") and (now - p.get("last_seen", 0)) > PEER_TTL_SECONDS
                ]
                for pid in stale:
                    del self._peers[pid]
                    removed = True
            if removed:
                self._emit_change()

    def list_peers(self) -> List[dict]:
        with self._lock:
            peers = [dict(p) for p in self._peers.values()]
        peers.sort(key=lambda p: (p["device_name"].lower(), p["host"]))
        return peers

    def get_peer(self, device_id: str) -> Optional[dict]:
        with self._lock:
            p = self._peers.get(device_id)
            return dict(p) if p else None

    def probe_host(self, host: str, port: Optional[int] = None, timeout: float = 0.8, manual: bool = False) -> Optional[dict]:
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
        return peer

    def scan_subnet(self, port: Optional[int] = None) -> int:
        """Broadcast UDP beacons AND run a fast parallel HTTP /api/info scan across local /24."""
        if self._scanning:
            return 0
        self._scanning = True
        found = 0
        try:
            self._send_beacon("hello")
            primary = get_primary_ip(self._bind_interface)
            target_port = int(port or self._get_self_info().get("share_port") or 38526)
            candidate_ips: List[str] = []
            seen_ips = {primary}
            for iface in list_network_interfaces():
                ip = iface["ip"]
                if iface.get("is_apipa") or iface.get("is_virtual"):
                    continue
                seen_ips.add(ip)
                try:
                    net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                    for host in net.hosts():
                        hs = str(host)
                        if hs not in seen_ips:
                            seen_ips.add(hs)
                            candidate_ips.append(hs)
                except ValueError:
                    pass
            # Cap scan targets to avoid runaway loops on odd virtual nets
            candidate_ips = candidate_ips[:512]
            if candidate_ips:
                def _check(ip_addr: str) -> Optional[dict]:
                    # Fast TCP pre-check before HTTP request
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.18)
                    try:
                        if s.connect_ex((ip_addr, target_port)) != 0:
                            return None
                    except OSError:
                        return None
                    finally:
                        s.close()
                    return self.probe_host(ip_addr, target_port, timeout=0.6, manual=False)

                with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
                    for res in ex.map(_check, candidate_ips):
                        if res:
                            found += 1
            return found
        finally:
            self._scanning = False

    def remove_peer(self, device_id: str) -> None:
        with self._lock:
            removed = self._peers.pop(device_id, None)
        if removed:
            self._emit_change()

    def _emit_change(self) -> None:
        if self._on_change:
            try:
                self._on_change(self.list_peers())
            except Exception:
                pass
