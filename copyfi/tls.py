"""Optional local HTTPS (TLS) helper for CopyFi LAN server.

Uses existing PEM files under CopyFi_data/tls/ or generates a self-signed certificate
via `openssl` when available. Disabled by default so plain HTTP QR codes remain seamless.
"""

from __future__ import annotations

import shutil
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Optional, Tuple

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def ensure_local_tls_cert(data_dir: Path, hostname: str, ip: str) -> Tuple[Optional[Path], Optional[Path], str]:
    tls_dir = Path(data_dir) / "tls"
    cert = tls_dir / "cert.pem"
    key = tls_dir / "key.pem"
    if cert.exists() and key.exists():
        return cert, key, "Using existing local TLS certificate."

    openssl = shutil.which("openssl")
    if not openssl:
        return None, None, "OpenSSL not found on PATH. Place cert.pem and key.pem inside CopyFi_data/tls/ to enable local HTTPS."

    tls_dir.mkdir(parents=True, exist_ok=True)
    san_parts = ["DNS:localhost", "DNS:copyfi.local"]
    if hostname:
        safe_h = "".join(c for c in hostname.lower() if c.isalnum() or c == "-").strip("-")
        if safe_h:
            san_parts.append(f"DNS:{safe_h}.local")
    san_parts.append("IP:127.0.0.1")
    if ip and not ip.startswith("127."):
        san_parts.append(f"IP:{ip}")
    san = ",".join(san_parts)

    cmd = [
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert),
        "-days", "825",
        "-subj", f"/CN={hostname or 'CopyFi'}",
        "-addext", f"subjectAltName={san}",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, creationflags=CREATE_NO_WINDOW)
        if proc.returncode == 0 and cert.exists() and key.exists():
            return cert, key, "Generated self-signed local TLS certificate."
        return None, None, (proc.stderr or proc.stdout or "Failed to generate TLS certificate").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return None, None, str(exc)


def create_server_ssl_context(cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return ctx
