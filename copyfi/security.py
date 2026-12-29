"""Secure Handshake (RFC 3526 DH-2048 + HKDF-SHA256 + 6-digit SAS), HMAC Session Auth & Windows CNG AES-256-GCM."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# RFC 3526 Group 14 (2048-bit MODP Group), generator = 2
_DH_PRIME_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
DH_P = int(_DH_PRIME_HEX, 16)
DH_G = 2
DH_MIN_PUB = 2
DH_MAX_PUB = DH_P - 2


def dh_generate_keypair() -> Tuple[int, int]:
    """Generate an ephemeral 256-bit Diffie-Hellman exponent & public key."""
    priv = int.from_bytes(secrets.token_bytes(32), "big") | (1 << 255)
    pub = pow(DH_G, priv, DH_P)
    return priv, pub


def dh_compute_shared(priv: int, peer_pub: int) -> bytes:
    """Validate peer public value and compute the shared secret."""
    if not (DH_MIN_PUB <= peer_pub <= DH_MAX_PUB):
        raise ValueError("Invalid Diffie-Hellman public key")
    shared_int = pow(peer_pub, priv, DH_P)
    return shared_int.to_bytes(256, "big")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def derive_session_secrets(shared_secret: bytes, nonce_a: bytes, nonce_b: bytes, id_a: str, id_b: str) -> dict:
    """Derive AES-256-GCM key, HMAC auth key, and human-verifiable 6-digit SAS code."""
    salt = hashlib.sha256(nonce_a + b"|" + nonce_b).digest()
    ids = "|".join(sorted([id_a, id_b])).encode("utf-8")
    material = hkdf_sha256(shared_secret, salt, b"CopyFi-v2-Handshake|" + ids, 68)
    enc_key = material[:32]
    mac_key = material[32:64]
    sas_int = int.from_bytes(material[64:68], "big") % 1_000_000
    sas_code = f"{sas_int // 1000:03d}-{sas_int % 1000:03d}"
    return {
        "enc_key": enc_key,
        "mac_key": mac_key,
        "sas_code": sas_code,
    }


def sign_request(mac_key: bytes, session_id: str, ts: str, method: str, path: str) -> str:
    msg = f"{session_id}|{ts}|{method.upper()}|{path}".encode("utf-8")
    return hmac.new(mac_key, msg, hashlib.sha256).hexdigest()


def verify_request(mac_key: bytes, session_id: str, ts: str, method: str, path: str, sig: str, max_skew: float = 600.0) -> bool:
    if not sig or not ts:
        return False
    try:
        ts_val = float(ts)
    except ValueError:
        return False
    if abs(time.time() - ts_val) > max_skew:
        return False
    expected = sign_request(mac_key, session_id, ts, method, path)
    return hmac.compare_digest(expected, sig.strip().lower())


# ---------------------------------------------------------------------------
# Native Windows CNG (bcrypt.dll) AES-256-GCM (zero external dependencies)
# ---------------------------------------------------------------------------

class _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.ULONG),
        ("dwInfoVersion", wintypes.ULONG),
        ("pbNonce", ctypes.c_void_p),
        ("cbNonce", wintypes.ULONG),
        ("pbAuthData", ctypes.c_void_p),
        ("cbAuthData", wintypes.ULONG),
        ("pbTag", ctypes.c_void_p),
        ("cbTag", wintypes.ULONG),
        ("pbMacContext", ctypes.c_void_p),
        ("cbMacContext", wintypes.ULONG),
        ("cbAAD", wintypes.ULONG),
        ("cbData", ctypes.c_uint64),
        ("dwFlags", wintypes.ULONG),
    ]


class _WindowsAesGcm:
    """Fast hardware-accelerated AES-256-GCM via Windows bcrypt.dll."""

    def __init__(self) -> None:
        self.available = False
        self._bcrypt = None
        self._alg = wintypes.HANDLE()
        if sys.platform != "win32":
            return
        try:
            bcrypt = ctypes.WinDLL("bcrypt")
            bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.ULONG]
            bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
            bcrypt.BCryptSetProperty.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG]
            bcrypt.BCryptSetProperty.restype = ctypes.c_long
            bcrypt.BCryptGenerateSymmetricKey.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p, wintypes.ULONG,
                ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
            ]
            bcrypt.BCryptGenerateSymmetricKey.restype = ctypes.c_long
            bcrypt.BCryptDestroyKey.argtypes = [wintypes.HANDLE]
            bcrypt.BCryptEncrypt.argtypes = [
                wintypes.HANDLE, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p,
                ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
                ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
            ]
            bcrypt.BCryptEncrypt.restype = ctypes.c_long
            bcrypt.BCryptDecrypt.argtypes = [
                wintypes.HANDLE, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p,
                ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
                ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
            ]
            bcrypt.BCryptDecrypt.restype = ctypes.c_long

            alg = wintypes.HANDLE()
            status = bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "AES", None, 0)
            if status != 0:
                return
            mode = ctypes.create_unicode_buffer("ChainingModeGCM")
            status = bcrypt.BCryptSetProperty(
                alg, "ChainingMode", ctypes.cast(mode, ctypes.c_void_p),
                ctypes.sizeof(mode), 0,
            )
            if status != 0:
                return
            self._bcrypt = bcrypt
            self._alg = alg
            self.available = True
        except OSError:
            self.available = False

    def _open_key(self, key: bytes) -> wintypes.HANDLE:
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key")
        h_key = wintypes.HANDLE()
        key_buf = ctypes.create_string_buffer(key, len(key))
        status = self._bcrypt.BCryptGenerateSymmetricKey(
            self._alg, ctypes.byref(h_key), None, 0,
            ctypes.cast(key_buf, ctypes.c_void_p), len(key), 0,
        )
        if status != 0:
            raise RuntimeError(f"BCryptGenerateSymmetricKey failed (0x{status & 0xFFFFFFFF:X})")
        return h_key

    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        """Returns (ciphertext, tag_16_bytes)."""
        if not self.available:
            raise RuntimeError("AES-256-GCM unavailable on this platform")
        h_key = self._open_key(key)
        try:
            nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
            aad_buf = ctypes.create_string_buffer(aad, len(aad)) if aad else None
            tag_buf = ctypes.create_string_buffer(16)

            info = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
            info.cbSize = ctypes.sizeof(info)
            info.dwInfoVersion = 1
            info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
            info.cbNonce = len(nonce)
            if aad_buf is not None:
                info.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p)
                info.cbAuthData = len(aad)
            info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
            info.cbTag = 16

            in_buf = ctypes.create_string_buffer(plaintext, len(plaintext)) if plaintext else None
            out_buf = ctypes.create_string_buffer(max(1, len(plaintext)))
            out_len = wintypes.ULONG(0)
            status = self._bcrypt.BCryptEncrypt(
                h_key,
                ctypes.cast(in_buf, ctypes.c_void_p) if in_buf else None,
                len(plaintext),
                ctypes.byref(info),
                None, 0,
                ctypes.cast(out_buf, ctypes.c_void_p),
                len(plaintext),
                ctypes.byref(out_len),
                0,
            )
            if status != 0:
                raise RuntimeError(f"BCryptEncrypt failed (0x{status & 0xFFFFFFFF:X})")
            return out_buf.raw[:out_len.value], tag_buf.raw[:16]
        finally:
            self._bcrypt.BCryptDestroyKey(h_key)

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        if not self.available:
            raise RuntimeError("AES-256-GCM unavailable on this platform")
        if len(tag) != 16:
            raise ValueError("Invalid GCM tag length")
        h_key = self._open_key(key)
        try:
            nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
            aad_buf = ctypes.create_string_buffer(aad, len(aad)) if aad else None
            tag_buf = ctypes.create_string_buffer(tag, 16)

            info = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
            info.cbSize = ctypes.sizeof(info)
            info.dwInfoVersion = 1
            info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
            info.cbNonce = len(nonce)
            if aad_buf is not None:
                info.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p)
                info.cbAuthData = len(aad)
            info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
            info.cbTag = 16

            in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext)) if ciphertext else None
            out_buf = ctypes.create_string_buffer(max(1, len(ciphertext)))
            out_len = wintypes.ULONG(0)
            status = self._bcrypt.BCryptDecrypt(
                h_key,
                ctypes.cast(in_buf, ctypes.c_void_p) if in_buf else None,
                len(ciphertext),
                ctypes.byref(info),
                None, 0,
                ctypes.cast(out_buf, ctypes.c_void_p),
                len(ciphertext),
                ctypes.byref(out_len),
                0,
            )
            if status != 0:
                raise ValueError("AES-256-GCM authentication/decryption failed (data tampered or wrong key)")
            return out_buf.raw[:out_len.value]
        finally:
            self._bcrypt.BCryptDestroyKey(h_key)


AES_GCM = _WindowsAesGcm()


def gcm_available() -> bool:
    return AES_GCM.available


def encrypt_block(key: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[str, str, bytes]:
    """Returns (nonce_hex, tag_hex, ciphertext)."""
    nonce = secrets.token_bytes(12)
    ct, tag = AES_GCM.encrypt(key, nonce, plaintext, aad)
    return nonce.hex(), tag.hex(), ct


def decrypt_block(key: bytes, nonce_hex: str, tag_hex: str, ciphertext: bytes, aad: bytes = b"") -> bytes:
    nonce = bytes.fromhex(nonce_hex)
    tag = bytes.fromhex(tag_hex)
    return AES_GCM.decrypt(key, nonce, ciphertext, tag, aad)


# ---------------------------------------------------------------------------
# Persistent Paired Session Store (survives power loss / restarts)
# ---------------------------------------------------------------------------

class SessionStore:
    """Stores paired secure-handshake sessions on disk so resumed transfers stay authenticated."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._sessions: Dict[str, dict] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if not self.path.exists():
                self._sessions = {}
                return
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self._sessions = data if isinstance(data, dict) else {}
            except (OSError, json.JSONDecodeError):
                self._sessions = {}

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            content = json.dumps(self._sessions, indent=2)
            with tmp.open("w", encoding="utf-8") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)

    def put(self, session: dict) -> dict:
        with self._lock:
            sid = session["session_id"]
            self._sessions[sid] = session
            self.save()
            return dict(session)

    def get(self, session_id: str) -> Optional[dict]:
        with self._lock:
            s = self._sessions.get(session_id)
            return dict(s) if s else None

    def find_by_peer(self, peer_id: str) -> Optional[dict]:
        with self._lock:
            matches = [s for s in self._sessions.values() if s.get("peer_id") == peer_id]
            if not matches:
                return None
            matches.sort(key=lambda x: x.get("updated_at", x.get("created_at", 0)), reverse=True)
            return dict(matches[0])

    def find_by_host(self, host: str, port: Optional[int] = None) -> Optional[dict]:
        with self._lock:
            matches = [
                s for s in self._sessions.values()
                if s.get("peer_host") == host and (port is None or int(s.get("peer_port") or 0) == int(port))
            ]
            if not matches:
                return None
            matches.sort(key=lambda x: x.get("updated_at", x.get("created_at", 0)), reverse=True)
            return dict(matches[0])

    def remove(self, session_id: str) -> bool:
        with self._lock:
            if session_id in self._sessions:
                del self._sessions[session_id]
                self.save()
                return True
            return False

    def list_public(self) -> List[dict]:
        with self._lock:
            out = []
            for s in self._sessions.values():
                out.append({
                    "session_id": s["session_id"],
                    "peer_id": s.get("peer_id", ""),
                    "peer_name": s.get("peer_name", ""),
                    "peer_host": s.get("peer_host", ""),
                    "peer_port": s.get("peer_port", 38526),
                    "sas_code": s.get("sas_code", ""),
                    "roles": s.get("roles", []),
                    "encrypted": bool(s.get("encrypted", False)),
                    "created_at": s.get("created_at", 0),
                })
            out.sort(key=lambda x: x["created_at"], reverse=True)
            return out

    @staticmethod
    def get_keys(session: dict) -> Tuple[bytes, bytes]:
        return (
            base64.b64decode(session["enc_key_b64"]),
            base64.b64decode(session["mac_key_b64"]),
        )
