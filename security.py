"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

security.py: protections for the app itself

1. Secret storage  API keys are encrypted (Fernet: AES-128-CBC + HMAC-SHA256)
                   before they reach the database. The encryption key lives in
                   a separate file outside the project folder, so a copied or
                   accidentally shared geothreat.db does not reveal any key.
2. Host check      Only requests addressed to this computer (localhost) are
                   answered, which blocks DNS-rebinding attacks from websites.
                   Extra names can be allowed with ALLOWED_HOSTS.
3. Login           Optional. Set APP_PASSWORD to require a password (needed if
                   the app is ever reachable from other computers).
4. Headers         Content-Security-Policy and other browser protections.
5. Safe targets    Network checks only connect to public internet addresses.
"""

import base64
import hmac
import ipaddress
import os
import secrets
import socket
import stat
import sys

ENC_PREFIX = "enc:v1:"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


# ---------------------------------------------------------------- 1. secrets
def key_file_path():
    """Where the encryption key lives. Outside the project, so it is never pushed."""
    custom = os.getenv("GEOTHREAT_KEY_FILE")
    if custom:
        return custom
    if sys.platform == "win32":
        base = os.getenv("APPDATA") or os.path.expanduser("~")
    elif sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    else:
        base = os.getenv("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "GeoThreatLens", "secret.key")


_fernet = None


def _cipher():
    global _fernet
    if _fernet is None:
        from cryptography.fernet import Fernet
        path = key_file_path()
        if os.path.exists(path):
            with open(path, "rb") as fh:
                key = fh.read().strip()
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            key = Fernet.generate_key()
            # create with owner-only permissions where the system supports it
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
        _fernet = Fernet(key)
    return _fernet


def reset_cipher():
    """Forget the cached key (tests and key-file changes)."""
    global _fernet
    _fernet = None


def encrypt(text):
    if not text:
        return text
    return ENC_PREFIX + _cipher().encrypt(text.encode()).decode()


def decrypt(value):
    """Stored value -> plain text. Old plain values pass through; unreadable ones give ''."""
    if not value or not value.startswith(ENC_PREFIX):
        return value
    from cryptography.fernet import InvalidToken
    try:
        return _cipher().decrypt(value[len(ENC_PREFIX):].encode()).decode()
    except (InvalidToken, ValueError):
        return ""          # key file lost or replaced: the user re-enters the key


def is_encrypted(value):
    return bool(value) and value.startswith(ENC_PREFIX)


# ---------------------------------------------------------------- 2. host check
def allowed_hosts():
    extra = {h.strip().lower() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()}
    return LOCAL_HOSTS | extra


def host_allowed(host_header):
    """'localhost:5000' -> True. A rebinding page sends its own name -> False."""
    host = (host_header or "").strip().lower()
    if host.startswith("["):                      # [::1]:5000
        name = host.split("]")[0] + "]"
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    allowed = allowed_hosts()
    return "*" in allowed or name in allowed


# ---------------------------------------------------------------- 3. login
def password():
    return os.getenv("APP_PASSWORD", "")


def check_basic_auth(header):
    """'Basic dXNlcjpwYXNz' -> True when the password matches (any user name)."""
    expected = password()
    if not expected:
        return True
    if not header or not header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(header[6:]).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    _user, _sep, given = decoded.partition(":")
    return hmac.compare_digest(given.encode(), expected.encode())


def exposed(bind_host):
    """True when the server listens beyond this computer."""
    try:
        return not ipaddress.ip_address(bind_host).is_loopback
    except ValueError:
        return bind_host not in ("localhost",)


# ---------------------------------------------------------------- 4. headers
def new_nonce():
    return secrets.token_urlsafe(16)


def apply_headers(resp, nonce):
    h = resp.headers
    h.setdefault("Content-Security-Policy",
                 "default-src 'self'; "
                 f"script-src 'self' 'nonce-{nonce}'; "
                 "style-src 'self' 'unsafe-inline'; "
                 "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
                 "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "same-origin")   # "no-referrer" makes browsers send Origin: null on form posts
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    if resp.mimetype in ("text/html", "application/json"):
        h.setdefault("Cache-Control", "no-store")
    return resp


# ---------------------------------------------------------------- 5. safe targets
def public_addresses(host, port):
    """Resolve a host and keep only public internet addresses.

    Stops a hostile DNS record (e.g. portal.vendor.com -> 192.168.1.1) from
    making the tool connect into the user's own network.
    Returns [(family, sockaddr), ...]; empty if nothing public.
    """
    out = []
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return out
    for family, _type, _proto, _canon, sockaddr in infos:
        try:
            if ipaddress.ip_address(sockaddr[0]).is_global and (family, sockaddr) not in out:
                out.append((family, sockaddr))
        except ValueError:
            continue
    return out


def connect_public(host, port, timeout):
    """Open a TCP connection to the first public address of host.

    Connects to the checked IP itself, so DNS cannot change between the check
    and the connection. Raises PermissionError if the host is not public.
    """
    addrs = public_addresses(host, port)
    if not addrs:
        raise PermissionError("not a public internet address, skipped for safety")
    last = None
    for family, sockaddr in addrs[:3]:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as e:
            last = e
            sock.close()
    raise last
