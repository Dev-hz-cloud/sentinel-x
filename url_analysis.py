"""SSRF-safe URL, domain, phishing and website inspection for SENTINEL X.

Design goals
------------
* All network access is opt-in and bounded by timeouts, redirect limits and
  response-size limits.
* URLs may only use HTTP or HTTPS. Private, loopback, link-local, reserved,
  multicast and otherwise non-public destinations are rejected.
* Every DNS answer is validated once and the connection is pinned to one of
  the validated IP addresses, so a later DNS answer cannot redirect the socket
  to an internal address (DNS-rebinding / TOCTOU protection).
* Redirects are never followed automatically. Each Location is parsed,
  resolved and validated before a new pinned connection is made.
* Downloaded JavaScript is never executed. Forms are never submitted.
* Every result is explainable: each finding carries a check name, result,
  risk level, reason, evidence and suggested defensive action.

The module deliberately uses only the Python standard library plus the
existing rule constants from :mod:`detection`.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import unicodedata
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

import detection

MAX_URL_LENGTH = 2048
MAX_BODY_BYTES = 256 * 1024
MAX_REDIRECTS = 4
CONNECT_TIMEOUT = 4.0
READ_TIMEOUT = 5.0
REPUTATION_TIMEOUT = 6.0
MAX_REPUTATION_BYTES = 256 * 1024
USER_AGENT = "SentinelX-URLScanner/2.0 (+safe inspection; no scripts)"

ALLOWED_SCHEMES = {"http", "https"}
SAFE_FETCH_PORTS = {80, 443}
REDIRECT_CODES = {301, 302, 303, 307, 308}

EXECUTABLE_CONTENT_TYPES = {
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-executable",
    "application/vnd.android.package-archive",
    "application/zip",
    "application/x-zip-compressed",
    "application/java-archive",
    "application/x-sh",
    "text/x-shellscript",
}

RISK_WEIGHTS = {"low": 6, "medium": 18, "high": 35, "critical": 90}
RISK_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

MULTI_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.mx", "com.sg", "com.tr", "com.cn", "com.hk", "com.tw",
    "com.my", "com.ph", "com.pk", "com.ng", "com.eg", "com.sa",
    "com.ua", "com.ar", "com.co", "com.pe", "com.ve", "com.ec",
    "co.za", "co.kr", "co.id", "co.il", "co.th", "co.ke",
    "org.il", "net.il", "ac.il",
    "github.io", "appspot.com", "herokuapp.com", "netlify.app",
    "vercel.app", "pages.dev", "cloudfront.net", "azurewebsites.net",
}

# Small, transparent, editable list of popular brands and their official
# registrable domains. Extend by editing this dictionary.
BRAND_DOMAINS = {
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "google": ["google.com"],
    "gmail": ["gmail.com"],
    "youtube": ["youtube.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "twitter": ["twitter.com", "x.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com"],
    "dropbox": ["dropbox.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "chase": ["chase.com"],
    "bankofamerica": ["bankofamerica.com"],
    "wellsfargo": ["wellsfargo.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
}

# Character substitutions commonly used in look-alike domains.
LEET_MAP = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "9": "g", "@": "a", "$": "s", "!": "i", "|": "l",
}

CONFUSABLES = {
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u0451": "e", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u0501": "d", "\u04cf": "l", "\u04bb": "h", "\u0471": "w",
    "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u03f2": "c",
}

INTERNAL_SUFFIXES = (
    ".localhost", ".local", ".localdomain", ".internal", ".intranet",
    ".lan", ".home.arpa", ".corp", ".home", ".test", ".invalid", ".example",
)
INTERNAL_HOSTNAMES = {
    "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
    "metadata", "metadata.google.internal",
}

NON_PUBLIC_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
        "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
        "2001:db8::/32",
    )
)


class DnsFailure(Exception):
    """Raised when a hostname cannot be resolved."""


class BlockedDestination(Exception):
    """Raised when a destination is private, internal or otherwise unsafe."""


# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------

def _env_flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


def live_scan_enabled() -> bool:
    return not _env_flag("SENTINEL_DISABLE_LIVE_SCAN", False)


def reputation_enabled() -> bool:
    return not _env_flag("SENTINEL_DISABLE_REPUTATION", False)


def _safe_browsing_key() -> str:
    return (
        os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
        or os.environ.get("SAFE_BROWSING_API_KEY")
        or ""
    ).strip()


# ---------------------------------------------------------------------------
# URL normalisation and validation
# ---------------------------------------------------------------------------

def _to_ascii_host(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host.lower()
    except ValueError:
        pass
    try:
        return host.encode("idna").decode("ascii").lower()
    except (UnicodeError, UnicodeEncodeError) as exc:
        raise ValueError("The domain contains characters that cannot be encoded safely.") from exc


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _valid_domain(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if not re.fullmatch(r"[a-z0-9-]+", label):
            return False
    tld = labels[-1]
    if tld.isdigit():
        return False
    return True


def normalize_url(raw_url: str) -> dict:
    """Validate and normalise a submitted URL.

    Raises :class:`ValueError` for malformed input or unsupported schemes.
    Internal destinations are intentionally allowed through this stage so the
    analyser can report them as *blocked* rather than misclassifying them as
    malicious.
    """
    original = (raw_url or "").strip()
    if not original:
        raise ValueError("Enter a URL to analyse.")
    if len(original) > MAX_URL_LENGTH:
        raise ValueError(f"URL is too long (maximum {MAX_URL_LENGTH:,} characters).")
    if any(ord(character) < 32 or character.isspace() for character in original):
        raise ValueError("URLs cannot contain spaces or control characters.")

    scheme_supplied = bool(re.match(r"^[a-z][a-z0-9+.-]*://", original, re.IGNORECASE))
    candidate = original if scheme_supplied else "http://" + original
    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only http:// and https:// URLs are supported.")

    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        raise ValueError("The URL does not contain a valid hostname.")

    is_ip = _is_ip_literal(raw_host)
    ascii_host = _to_ascii_host(raw_host)
    if not is_ip and not _valid_domain(ascii_host):
        # Single-label hosts (for example "localhost" or "intranet") are
        # permitted here and rejected later as internal destinations.
        if "." in ascii_host or not re.fullmatch(r"[a-z0-9-]+", ascii_host):
            raise ValueError("The hostname is not a valid domain name.")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError("The URL contains an invalid port number.") from exc
    default_port = 443 if scheme == "https" else 80
    port = parsed_port if parsed_port is not None else default_port
    if port < 1 or port > 65535:
        raise ValueError("The URL contains an invalid port number.")

    host_for_netloc = f"[{ascii_host}]" if is_ip and ":" in ascii_host else ascii_host
    netloc = host_for_netloc
    if parsed_port is not None and parsed_port != default_port:
        netloc = f"{host_for_netloc}:{parsed_port}"
    normalized = urlunparse(
        (scheme, netloc, parsed.path or "/", "", parsed.query, "")
    )

    return {
        "original": original,
        "url": normalized,
        "scheme": scheme,
        "host": ascii_host,
        "display_host": raw_host,
        "port": port,
        "port_supplied": parsed_port is not None,
        "is_ip": is_ip,
        "single_label": (not is_ip and "." not in ascii_host),
        "has_userinfo": bool(parsed.username or parsed.password),
        "scheme_supplied": scheme_supplied,
        "path": parsed.path or "/",
        "query": parsed.query,
        "parsed": parsed,
    }


def _blocked_hostname(host: str) -> bool:
    lower = host.lower().rstrip(".")
    if lower in INTERNAL_HOSTNAMES:
        return True
    return any(lower == suffix[1:] or lower.endswith(suffix) for suffix in INTERNAL_SUFFIXES)


def is_public_ip(value: str) -> bool:
    """Return True only for globally routable unicast addresses."""
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    ):
        return False
    for network in NON_PUBLIC_NETWORKS:
        if address.version == network.version and address in network:
            return False
    return True


def resolve_host(host: str, port: int, is_ip: bool = False) -> dict:
    """Resolve a hostname and validate every returned address.

    If any answer is non-public the whole host is rejected. This prevents a
    rebinding attempt from mixing a public and an internal answer.
    """
    if is_ip:
        infos = [(socket.AF_INET6 if ":" in host else socket.AF_INET, host)]
    else:
        try:
            infos = [
                (family, sockaddr[0])
                for family, _type, _proto, _canon, sockaddr in socket.getaddrinfo(
                    host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
                )
            ]
        except socket.gaierror as exc:
            reason = getattr(exc, "strerror", None) or "name resolution failed"
            raise DnsFailure(f"DNS lookup failed: {reason}") from exc
        except OSError as exc:
            raise DnsFailure("DNS lookup failed due to a network error.") from exc

    a_records: list[str] = []
    aaaa_records: list[str] = []
    seen: set[str] = set()
    for family, ip in infos:
        if ip in seen:
            continue
        seen.add(ip)
        if not is_public_ip(ip):
            raise BlockedDestination(
                "The destination resolves to a private, loopback, link-local or "
                "reserved address, so the live connection was blocked."
            )
        if family == socket.AF_INET:
            a_records.append(ip)
        elif family == socket.AF_INET6:
            aaaa_records.append(ip)
        else:
            if ":" in ip:
                aaaa_records.append(ip)
            else:
                a_records.append(ip)

    if not a_records and not aaaa_records:
        raise DnsFailure("DNS lookup returned no usable address records.")

    return {
        "status": "resolved",
        "a": a_records,
        "aaaa": aaaa_records,
        "chosen": a_records[0] if a_records else aaaa_records[0],
        "family": socket.AF_INET if a_records else socket.AF_INET6,
    }


# ---------------------------------------------------------------------------
# Pinned outbound connections
# ---------------------------------------------------------------------------

class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip
        self._ssl_context = context
        self._peer_cert = None
        self._tls_version = None
        self._cipher = None

    def connect(self):
        raw_socket = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        # SNI and certificate verification still use the original hostname,
        # while the TCP connection is pinned to the validated address.
        self.sock = self._ssl_context.wrap_socket(raw_socket, server_hostname=self.host)
        try:
            self._peer_cert = self.sock.getpeercert()
        except (ValueError, OSError):
            self._peer_cert = None
        try:
            self._tls_version = self.sock.version()
            cipher_info = self.sock.cipher()
            self._cipher = cipher_info[0] if cipher_info else None
        except (AttributeError, OSError):
            self._tls_version = None
            self._cipher = None


def _header_map(pairs: list[tuple[str, str]]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for key, value in pairs:
        result.setdefault(key.lower(), []).append(value)
    return result


def _header_value(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name.lower())
    return values[0] if values else None


def _read_limited(response: http.client.HTTPResponse, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        try:
            chunk = response.read(min(32768, remaining))
        except (http.client.IncompleteRead, OSError):
            break
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _is_executable_response(path: str, headers: dict[str, list[str]]) -> bool:
    """Return True when the response looks like a downloadable executable.

    The scanner never downloads or executes such files; it only records that
    the body was intentionally skipped.
    """
    content_type = (_header_value(headers, "content-type") or "").split(";")[0].strip().lower()
    if content_type in EXECUTABLE_CONTENT_TYPES:
        return True
    disposition = (_header_value(headers, "content-disposition") or "").lower()
    path_only = unquote(path).split("?", 1)[0].lower()
    if any(path_only.endswith(extension) for extension in detection.EXECUTABLE_EXTENSIONS):
        return True
    if "attachment" in disposition and any(
        extension in disposition for extension in detection.EXECUTABLE_EXTENSIONS
    ):
        return True
    return False


def _request_once(target: dict, path: str, method: str = "GET") -> dict:
    context = ssl.create_default_context()
    if target["scheme"] == "https":
        connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
            target["host"], target["port"], target["ip"], READ_TIMEOUT, context
        )
    else:
        connection = _PinnedHTTPConnection(
            target["host"], target["port"], target["ip"], READ_TIMEOUT
        )

    started = time.monotonic()
    try:
        connection.request(
            method,
            path,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.5",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        pairs = response.getheaders()
        headers = _header_map(pairs)
        cert = None
        tls_version = None
        cipher = None
        if target["scheme"] == "https":
            cert = getattr(connection, "_peer_cert", None)
            tls_version = getattr(connection, "_tls_version", None)
            cipher = getattr(connection, "_cipher", None)
        skip_body = method == "GET" and _is_executable_response(path, headers)
        body = b"" if skip_body else (
            _read_limited(response, MAX_BODY_BYTES) if method == "GET" else b""
        )
        if method != "GET" or skip_body:
            _read_limited(response, 4096)
        return {
            "http_status": response.status,
            "reason": response.reason,
            "headers": headers,
            "header_pairs": pairs,
            "body": body,
            "body_truncated": len(body) >= MAX_BODY_BYTES,
            "body_skipped": skip_body,
            "certificate": cert,
            "tls_version": tls_version,
            "cipher": cipher,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    finally:
        try:
            connection.close()
        except OSError:
            pass


def _target_for(url_info: dict, resolved: dict) -> dict:
    return {
        "scheme": url_info["scheme"],
        "host": url_info["host"],
        "port": url_info["port"],
        "ip": resolved["chosen"],
    }


def _path_for(url_info: dict) -> str:
    path = url_info["path"] or "/"
    if not path.startswith("/"):
        path = "/" + path
    if url_info["query"]:
        path += "?" + url_info["query"]
    return path


def _safe_network_error(exc: Exception) -> str:
    if isinstance(exc, ConnectionRefusedError):
        return "The destination refused the connection."
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "The connection timed out."
    if isinstance(exc, ConnectionResetError):
        return "The destination reset the connection."
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in {101, 113}:
        return "The destination network is unreachable."
    return "The network connection could not be established."


def _tls_error_message(exc: ssl.SSLError) -> str:
    reason = getattr(exc, "verify_message", None) or getattr(exc, "reason", None)
    if reason:
        return f"TLS certificate verification failed: {reason}."
    return "TLS certificate verification failed."


def fetch_url(start: dict, max_redirects: int = MAX_REDIRECTS) -> dict:
    """Fetch a URL with manual, validated redirect following.

    The socket is always pinned to an IP address that has already been
    validated. Redirects are parsed and validated before the next connection.
    """
    started = time.monotonic()
    current = start
    redirects: list[dict] = []
    first_dns: dict | None = None

    for hop in range(max_redirects + 1):
        if current["single_label"] or _blocked_hostname(current["host"]):
            return {
                "status": "blocked",
                "dns": {
                    "status": "blocked",
                    "a": [],
                    "aaaa": [],
                    "error": "Hostname is an internal or single-label name.",
                },
                "error": "The destination is an internal or non-public hostname.",
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }
        if not current["is_ip"] and current["port"] not in SAFE_FETCH_PORTS:
            return {
                "status": "blocked",
                "dns": {"status": "not_checked", "a": [], "aaaa": [], "error": None},
                "error": "Live inspection only connects to ports 80 and 443.",
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }

        try:
            resolved = resolve_host(current["host"], current["port"], current["is_ip"])
        except DnsFailure as exc:
            return {
                "status": "dns_failure",
                "dns": {"status": "failed", "a": [], "aaaa": [], "error": str(exc)},
                "error": str(exc),
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }
        except BlockedDestination as exc:
            return {
                "status": "blocked",
                "dns": {"status": "blocked", "a": [], "aaaa": [], "error": str(exc)},
                "error": str(exc),
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }

        if first_dns is None:
            first_dns = resolved
        target = _target_for(current, resolved)

        try:
            response = _request_once(target, _path_for(current))
        except ssl.SSLCertVerificationError as exc:
            return {
                "status": "tls_error",
                "dns": resolved,
                "error": _tls_error_message(exc),
                "certificate": {"valid": False, "error": _tls_error_message(exc)},
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }
        except ssl.SSLError as exc:
            return {
                "status": "tls_error",
                "dns": resolved,
                "error": _tls_error_message(exc),
                "certificate": {"valid": False, "error": _tls_error_message(exc)},
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }
        except (socket.timeout, TimeoutError):
            return {
                "status": "timeout",
                "dns": resolved,
                "error": "The connection timed out.",
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }
        except (OSError, http.client.HTTPException) as exc:
            return {
                "status": "unreachable",
                "dns": resolved,
                "error": _safe_network_error(exc),
                "redirects": redirects,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }

        status = response["http_status"]
        location = _header_value(response["headers"], "location")
        if status in REDIRECT_CODES and location:
            try:
                next_info = normalize_url(urljoin(current["url"], location))
            except ValueError:
                return {
                    **response,
                    "status": "invalid_redirect",
                    "dns": resolved,
                    "error": "The destination sent a redirect to an unsupported or malformed URL.",
                    "final_url": current["url"],
                    "redirects": redirects,
                    "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
                }
            redirects.append(
                {
                    "from": current["url"],
                    "to": next_info["url"],
                    "status": status,
                }
            )
            if hop >= max_redirects:
                return {
                    **response,
                    "status": "too_many_redirects",
                    "dns": resolved,
                    "error": f"More than {max_redirects} redirects were refused.",
                    "final_url": current["url"],
                    "redirects": redirects,
                    "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
                }
            current = next_info
            continue

        return {
            **response,
            "status": "ok" if 200 <= status < 400 else "http_error",
            "dns": first_dns or resolved,
            "error": None,
            "final_url": current["url"],
            "redirects": redirects,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }

    return {
        "status": "too_many_redirects",
        "dns": first_dns,
        "error": "Redirect limit reached.",
        "redirects": redirects,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
    }


def probe_https(url_info: dict) -> dict:
    """Lightly probe whether an HTTP URL also serves HTTPS on port 443."""
    if url_info["scheme"] == "https":
        return {"checked": False, "available": None, "note": "The submitted URL already uses HTTPS."}
    if url_info["port"] != 80:
        return {
            "checked": False,
            "available": None,
            "note": "HTTPS availability was not probed for a non-default HTTP port.",
        }
    https_info = dict(url_info)
    https_host = f"[{url_info['host']}]" if ":" in url_info["host"] else url_info["host"]
    https_info.update(
        {
            "scheme": "https",
            "port": 443,
            "url": urlunparse(("https", https_host, url_info["path"], "", url_info["query"], "")),
        }
    )
    try:
        resolved = resolve_host(https_info["host"], 443, https_info["is_ip"])
    except (DnsFailure, BlockedDestination) as exc:
        return {"checked": True, "available": None, "note": str(exc)}
    try:
        response = _request_once(_target_for(https_info, resolved), _path_for(https_info), method="HEAD")
    except ssl.SSLCertVerificationError as exc:
        return {
            "checked": True,
            "available": True,
            "certificate_valid": False,
            "http_status": None,
            "note": _tls_error_message(exc),
        }
    except (ssl.SSLError, socket.timeout, TimeoutError, OSError, http.client.HTTPException) as exc:
        return {
            "checked": True,
            "available": False,
            "http_status": None,
            "note": _safe_network_error(exc),
        }
    return {
        "checked": True,
        "available": True,
        "certificate_valid": True,
        "http_status": response["http_status"],
        "certificate": response.get("certificate"),
        "tls_version": response.get("tls_version"),
        "cipher": response.get("cipher"),
        "note": "HTTPS responded to a HEAD request.",
    }


# ---------------------------------------------------------------------------
# Findings helpers
# ---------------------------------------------------------------------------

def _finding(
    category: str,
    check: str,
    result: str,
    risk_level: str,
    reason: str,
    evidence: str,
    action: str,
) -> dict:
    return {
        "category": category,
        "check": check,
        "result": result,
        "risk_level": risk_level if risk_level in RISK_RANK else "info",
        "reason": reason,
        "evidence": evidence,
        "action": action,
        "weight": RISK_WEIGHTS.get(risk_level, 0),
    }


def _registrable_domain(host: str) -> str:
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    suffix = ".".join(labels[-2:])
    if suffix in MULTI_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return suffix


def _subdomain_labels(host: str) -> list[str]:
    registrable_labels = _registrable_domain(host).split(".")
    labels = host.split(".")
    if len(labels) <= len(registrable_labels):
        return []
    return labels[: -len(registrable_labels)]


def _deleet(value: str) -> str:
    return "".join(LEET_MAP.get(character, character) for character in value.lower())


def _contains_brand_token(value: str, brand: str) -> bool:
    """Match a brand as a whole token, including leetspeak substitutions.

    This avoids false positives such as 'apple' inside 'pineapple'.
    """
    tokens = re.split(r"[^a-z0-9]+", _deleet(value))
    return brand in tokens


def _levenshtein(first: str, second: str) -> int:
    if first == second:
        return 0
    if not first:
        return len(second)
    if not second:
        return len(first)
    previous = list(range(len(second) + 1))
    for i, char_a in enumerate(first, start=1):
        current = [i]
        for j, char_b in enumerate(second, start=1):
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (char_a != char_b),
                )
            )
        previous = current
    return previous[-1]


def _distance_profile(candidate: str, official: str) -> list[str]:
    notes: list[str] = []
    if candidate == official:
        return notes
    distance = _levenshtein(candidate, official)
    if len(candidate) > len(official):
        notes.append(f"{len(candidate) - len(official)} additional character(s)")
    elif len(candidate) < len(official):
        notes.append(f"{len(official) - len(candidate)} missing character(s)")
    elif distance:
        substitutions = [
            f"'{a}' for '{b}'"
            for a, b in zip(candidate, official)
            if a != b
        ]
        if substitutions:
            notes.append("substituted " + ", ".join(substitutions[:4]))
    duplicates = sorted(
        {
            character
            for index, character in enumerate(candidate)
            if index and candidate[index - 1] == character
        }
    )
    if duplicates:
        notes.append("repeated character(s) " + ", ".join(repr(c) for c in duplicates))
    if distance == 2 and len(candidate) == len(official):
        for index in range(len(candidate) - 1):
            swapped = (
                candidate[:index]
                + candidate[index + 1]
                + candidate[index]
                + candidate[index + 2:]
            )
            if swapped == official:
                notes.append(
                    f"transposed characters '{candidate[index]}{candidate[index + 1]}'"
                )
                break
    return notes


def _decode_punycode_label(label: str) -> str | None:
    if not label.startswith("xn--"):
        return None
    try:
        return label[4:].encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return None


def _confusable_characters(value: str) -> list[str]:
    return sorted({character for character in value if character in CONFUSABLES})


def _mixed_script(value: str) -> bool:
    scripts: set[str] = set()
    for character in value:
        if not character.isalpha():
            continue
        name = unicodedata.name(character, "")
        if "CYRILLIC" in name:
            scripts.add("cyrillic")
        elif "GREEK" in name:
            scripts.add("greek")
        elif "LATIN" in name:
            scripts.add("latin")
    return len(scripts) > 1


def _brand_mentions(text: str) -> list[str]:
    lowered = text.lower()
    found: list[str] = []
    for brand in BRAND_DOMAINS:
        if re.search(r"\b" + re.escape(brand) + r"\b", lowered):
            found.append(brand)
    return sorted(found)


# ---------------------------------------------------------------------------
# Structural + similarity analysis
# ---------------------------------------------------------------------------

def _structural_findings(info: dict) -> list[dict]:
    findings: list[dict] = []
    host = info["host"]
    labels = host.split(".")
    registrable = _registrable_domain(host) if not info["is_ip"] else ""
    query_pairs = parse_qs(info["query"] or "", keep_blank_values=True)

    if not info["scheme_supplied"]:
        findings.append(
            _finding(
                "url", "URL scheme", "Scheme omitted",
                "low",
                "No http:// or https:// prefix was supplied, so an unencrypted "
                "HTTP connection was assumed.",
                f"Submitted value: {info['original'][:120]}",
                "Use a full https:// address and verify the domain before opening it.",
            )
        )

    if info["scheme"] == "http":
        findings.append(
            _finding(
                "url", "Transport encryption", "Unencrypted HTTP",
                "medium",
                "The URL uses http://, so any content or credentials sent over "
                "this connection would not be protected by TLS.",
                f"Scheme: {info['scheme']}",
                "Prefer the organisation's HTTPS address and never enter credentials over HTTP.",
            )
        )

    if info["has_userinfo"]:
        findings.append(
            _finding(
                "url", "Credential-style URL", "Embedded user information",
                "high",
                "The URL contains user information before the hostname. Text "
                "before '@' can be used to make a link look like it points to a "
                "different site.",
                "The authority section contains an '@' character.",
                "Do not open the link; navigate to the organisation's website manually.",
            )
        )

    if info["is_ip"]:
        findings.append(
            _finding(
                "url", "Host type", "Raw IP address host",
                "low",
                "The destination is a raw IP address rather than a named domain. "
                "Legitimate public services normally use domain names.",
                f"Host: {host}",
                "Confirm the IP address belongs to the expected service before proceeding.",
            )
        )

    if "xn--" in host:
        findings.append(
            _finding(
                "url", "Unicode hostname", "Punycode present",
                "medium",
                "The hostname uses punycode (xn--). This is legitimate for many "
                "international domains but is also used to disguise look-alike "
                "characters.",
                f"Host: {host}",
                "Decode the punycode value and compare it character by character "
                "with the official domain.",
            )
        )

    subdomains = _subdomain_labels(host) if not info["is_ip"] else []
    if len(subdomains) >= 3:
        findings.append(
            _finding(
                "url", "Subdomain depth", "Deeply nested subdomains",
                "low",
                f"The host has {len(subdomains)} subdomain labels. Long subdomain "
                "chains can hide the real registrable domain.",
                f"Registrable domain: {registrable or 'not applicable'}",
                "Focus on the registrable domain (the last two labels unless a "
                "public suffix applies) when verifying the site.",
            )
        )

    hyphen_count = host.count("-")
    if not info["is_ip"] and hyphen_count >= 2:
        findings.append(
            _finding(
                "url", "Hostname composition", "Hyphenated hostname",
                "low",
                f"The hostname contains {hyphen_count} hyphens. Hyphenated names "
                "are common in impersonation domains such as 'secure-login'.",
                f"Host: {host}",
                "Check whether the name is an official domain rather than a "
                "combination of security words and a brand.",
            )
        )

    if not info["is_ip"] and re.search(r"\d", registrable or host):
        findings.append(
            _finding(
                "url", "Hostname composition", "Digits in registrable domain",
                "low",
                "The registrable domain mixes numbers with a brand-like name, "
                "which can indicate a generated look-alike domain.",
                f"Registrable domain: {registrable or host}",
                "Compare the domain with the official brand domain; do not rely "
                "on visual similarity.",
            )
        )

    tld = labels[-1] if labels else ""
    if tld in detection.SUSPICIOUS_TLDS:
        findings.append(
            _finding(
                "url", "Top-level domain", "High-abuse top-level domain",
                "low",
                f".{tld} is frequently observed in low-cost phishing campaigns. "
                "A top-level domain alone is not proof of malice.",
                f"Domain: {registrable or host}",
                "Treat the domain as unverified and confirm it through an "
                "independent, trusted channel.",
            )
        )

    if host in detection.SHORTENERS or any(
        host.endswith("." + item) for item in detection.SHORTENERS
    ):
        findings.append(
            _finding(
                "url", "URL shortener", "Shortened link",
                "medium",
                f"{host} hides the final destination. The scanner follows "
                "redirects safely, but a shortener still obscures the link's origin.",
                f"Host: {host}",
                "Expand the link through a trusted service and verify the final "
                "domain before opening it.",
            )
        )

    if info["port_supplied"] and info["port"] not in {80, 443}:
        findings.append(
            _finding(
                "url", "Network port", "Non-standard port",
                "medium",
                f"The URL specifies port {info['port']} instead of the usual 80 "
                "or 443. Live inspection is restricted to standard web ports.",
                f"Port: {info['port']}",
                "Confirm with the service owner that the non-standard port is expected.",
            )
        )

    redirect_keys = [key for key in query_pairs if key.lower() in detection.REDIRECT_PARAMS]
    if redirect_keys:
        findings.append(
            _finding(
                "url", "Redirect parameter", "Redirect-style parameter",
                "low",
                "The URL carries a redirect-style parameter, which may forward "
                "users to a different site.",
                "Parameters: " + ", ".join(sorted(redirect_keys)[:5]),
                "Open the destination directly instead of relying on the redirect.",
            )
        )

    path_and_query = unquote((info["parsed"].path or "") + "?" + info["query"]).lower()
    matched_keywords = sorted(
        keyword for keyword in detection.PATH_KEYWORDS if keyword in path_and_query
    )
    if matched_keywords:
        findings.append(
            _finding(
                "url", "Sensitive keywords", "Account-related words in path",
                "low",
                "The path or query mentions security or account terms. This is "
                "common on legitimate sites but is also used in phishing links.",
                "Matched: " + ", ".join(matched_keywords[:5]),
                "Verify the domain before entering any account information.",
            )
        )

    encoded_count = info["original"].count("%")
    if encoded_count >= 4:
        findings.append(
            _finding(
                "url", "URL encoding", "Heavy percent-encoding",
                "low",
                f"The URL contains {encoded_count} percent-encoded sequences, "
                "which can obscure its real structure.",
                f"Percent signs: {encoded_count}",
                "Decode the URL before trusting what it appears to display.",
            )
        )
    if "%00" in info["original"].lower():
        findings.append(
            _finding(
                "url", "URL encoding", "Null-byte encoding",
                "high",
                "A %00 sequence can be used to confuse naive URL parsers.",
                "Sequence: %00",
                "Do not open the link; report it if it came from an unsolicited message.",
            )
        )

    if len(info["original"]) > 200:
        findings.append(
            _finding(
                "url", "URL length", "Very long URL",
                "low",
                f"The address is {len(info['original'])} characters long, which "
                "can hide malicious sections.",
                f"Length: {len(info['original'])}",
                "Inspect the registrable domain at the start of the address rather "
                "than the trailing text.",
            )
        )
    elif len(info["original"]) > 120:
        findings.append(
            _finding(
                "url", "URL length", "Long URL",
                "low",
                f"The address is {len(info['original'])} characters long; review "
                "the hostname carefully.",
                f"Length: {len(info['original'])}",
                "Confirm the domain with the organisation before opening the link.",
            )
        )

    if len(host) > 40:
        findings.append(
            _finding(
                "url", "Hostname length", "Long hostname",
                "low",
                f"The hostname is {len(host)} characters long, making the real "
                "domain harder to spot.",
                f"Host length: {len(host)}",
                "Identify the registrable domain and compare it with the expected site.",
            )
        )

    if "//" in (info["parsed"].path or ""):
        findings.append(
            _finding(
                "url", "Path structure", "Double slash in path",
                "low",
                "Repeated slashes in the path can be used to confuse the displayed destination.",
                "The path contains '//'.",
                "Check the actual host rather than the text after the scheme.",
            )
        )

    path_lower = (info["parsed"].path or "").lower()
    if any(path_lower.endswith(ext) for ext in detection.EXECUTABLE_EXTENSIONS):
        findings.append(
            _finding(
                "url", "File download", "Executable file path",
                "high",
                "The path ends with a file type commonly used to deliver malware.",
                f"Path: {path_lower[:160]}",
                "Do not download or run the file. Verify the publisher through an "
                "independent channel.",
            )
        )

    return findings


def _similarity_analysis(info: dict) -> tuple[dict, list[dict]]:
    host = info["host"]
    section = {
        "registrable_domain": None if info["is_ip"] else _registrable_domain(host),
        "is_official": False,
        "official_matches": [],
        "candidates": [],
        "punycode": {
            "present": "xn--" in host,
            "decoded_labels": [],
            "confusable_characters": [],
            "mixed_script": False,
        },
        "lookalike_characters": [],
    }
    findings: list[dict] = []
    if info["is_ip"]:
        return section, findings

    labels = host.split(".")
    registrable = section["registrable_domain"]
    subdomains = _subdomain_labels(host)
    decoded_labels = []
    confusables: set[str] = set()
    mixed = False
    for label in labels:
        decoded = _decode_punycode_label(label)
        if decoded:
            decoded_labels.append({"label": label, "decoded": decoded})
            confusables.update(_confusable_characters(decoded))
            mixed = mixed or _mixed_script(decoded)
    section["punycode"]["decoded_labels"] = decoded_labels
    section["punycode"]["confusable_characters"] = sorted(confusables)
    section["punycode"]["mixed_script"] = mixed
    section["lookalike_characters"] = sorted(confusables)

    if confusables or mixed:
        findings.append(
            _finding(
                "similarity", "Look-alike Unicode", "Confusable Unicode characters",
                "high",
                "The hostname contains Unicode characters that resemble Latin "
                "letters (or mixes scripts). This is a common brand-impersonation "
                "technique.",
                "Characters: " + ", ".join(sorted(confusables)) if confusables
                else "The decoded hostname mixes multiple scripts.",
                "Open the official site by typing its address; do not trust the "
                "visual appearance of this link.",
            )
        )

    for brand, official_domains in BRAND_DOMAINS.items():
        for official in official_domains:
            if host == official or host.endswith("." + official):
                section["is_official"] = True
                section["official_matches"].append(
                    {"brand": brand, "official_domain": official}
                )
                findings.append(
                    _finding(
                        "similarity", "Brand domain verification", "Official domain",
                        "info",
                        f"{host} is (or is a subdomain of) the official {brand} "
                        f"domain {official}.",
                        f"Official domain: {official}",
                        "Still verify the page content and never enter credentials "
                        "from an unsolicited link.",
                    )
                )

    if section["is_official"]:
        return section, findings

    candidate_brands: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()

    for brand, official_domains in BRAND_DOMAINS.items():
        for official in official_domains:
            if (brand, official) in seen_pairs:
                continue
            seen_pairs.add((brand, official))
            distance = _levenshtein(registrable, official)
            deleet_distance = _levenshtein(_deleet(registrable), official)
            threshold = 1 if len(official) <= 12 else 2
            kind = None
            explanation = ""
            if registrable == official:
                continue
            if deleet_distance <= threshold and _deleet(registrable) != registrable:
                kind = "leetspeak"
                explanation = (
                    f"{registrable} becomes {official} when common digit and "
                    "symbol substitutions are reversed."
                )
                note = _distance_profile(_deleet(registrable), official)
            elif distance <= threshold:
                kind = "typosquat"
                note = _distance_profile(registrable, official)
                explanation = (
                    f"{registrable} is edit-distance {distance} from the official "
                    f"domain {official}."
                )
            else:
                note = []

            in_registrable = _contains_brand_token(registrable, brand)
            in_subdomain = any(
                _contains_brand_token(label, brand) for label in subdomains
            )
            if kind is None and in_registrable:
                kind = "brand_in_domain"
                explanation = (
                    f"The registrable domain {registrable} contains the brand name "
                    f"'{brand}' but is not the official domain {official}."
                )
                note = []
            elif kind is None and in_subdomain:
                kind = "brand_in_subdomain"
                explanation = (
                    f"The hostname uses the brand name '{brand}' in a subdomain, "
                    f"but the registrable domain is {registrable}, not {official}. "
                    "This is a common way to make a fake URL look official."
                )
                note = []

            if kind is None:
                continue
            if note:
                explanation += " " + "; ".join(note) + "."
            candidate_brands.append(
                {
                    "brand": brand,
                    "official_domain": official,
                    "candidate": registrable,
                    "distance": distance,
                    "kind": kind,
                    "explanation": explanation,
                }
            )
            risk = "high" if kind in {"typosquat", "leetspeak", "brand_in_domain", "brand_in_subdomain"} else "medium"
            findings.append(
                _finding(
                    "similarity",
                    "Typosquatting / brand impersonation",
                    kind.replace("_", " ").title(),
                    risk,
                    explanation,
                    f"Candidate: {registrable or host}; official: {official}; "
                    f"edit distance: {distance}",
                    "Do not open the link or enter credentials. Navigate to the "
                    f"official {brand} website through a bookmark or manual search.",
                )
            )
            if len(candidate_brands) >= 6:
                break
        if len(candidate_brands) >= 6:
            break

    section["candidates"] = candidate_brands
    return section, findings


# ---------------------------------------------------------------------------
# Page, certificate, header and cookie inspection
# ---------------------------------------------------------------------------

class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self.metadata: dict[str, str] = {}
        self.forms: list[dict] = []
        self._current_form: dict | None = None
        self.password_fields = 0
        self.scripts = 0
        self.iframes = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = values.get("name") or values.get("property") or values.get("http-equiv")
            content = values.get("content")
            if key and content and len(self.metadata) < 25:
                self.metadata[key.lower()[:80]] = content[:300]
        elif tag == "form":
            self._current_form = {
                "action": values.get("action", ""),
                "method": (values.get("method") or "get").lower(),
                "has_password": False,
            }
            if len(self.forms) < 20:
                self.forms.append(self._current_form)
        elif tag == "input":
            input_type = (values.get("type") or "text").lower()
            name = (values.get("name") or "").lower()
            looks_secret = input_type == "password" or any(
                token in name for token in ("pass", "pwd", "secret")
            )
            if input_type == "password":
                self.password_fields += 1
            if looks_secret and self._current_form is not None:
                self._current_form["has_password"] = True
        elif tag == "script":
            self.scripts += 1
        elif tag == "iframe":
            self.iframes += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self.title_parts) < 30:
            self.title_parts.append(data)

    @property
    def title(self) -> str:
        return " ".join(" ".join(self.title_parts).split())[:240]


def _charset(headers: dict[str, list[str]]) -> str:
    content_type = _header_value(headers, "content-type") or ""
    match = re.search(r"charset=([a-zA-Z0-9._-]+)", content_type, re.IGNORECASE)
    return match.group(1) if match else "utf-8"


def _meta_description(metadata: dict[str, str]) -> str:
    for key in ("description", "og:description", "twitter:description"):
        if metadata.get(key):
            return metadata[key]
    return ""


def inspect_page(body: bytes, headers: dict[str, list[str]], final_url: str, info: dict) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    content_type = _header_value(headers, "content-type") or ""
    section = {
        "attempted": True,
        "fetched": bool(body),
        "inspected": False,
        "content_type": content_type[:120],
        "title": "",
        "description": "",
        "metadata": {},
        "password_fields": 0,
        "login_form": False,
        "form_actions": [],
        "external_form": False,
        "scripts": 0,
        "iframes": 0,
        "body_bytes": len(body),
        "note": "",
    }
    if not body:
        section["note"] = "No HTML body was retrieved."
        return section, findings

    lowered_type = content_type.lower()
    if lowered_type and "html" not in lowered_type and "xml" not in lowered_type:
        section["note"] = "The response is not HTML, so page metadata was not inspected."
        return section, findings

    try:
        text = body.decode(_charset(headers), errors="replace")
    except LookupError:
        text = body.decode("utf-8", errors="replace")

    parser = _PageParser()
    try:
        parser.feed(text[: MAX_BODY_BYTES * 2])
    except Exception:  # HTMLParser is resilient, but never fail a scan on markup
        pass

    section.update(
        {
            "inspected": True,
            "title": parser.title,
            "description": _meta_description(parser.metadata)[:240],
            "metadata": parser.metadata,
            "password_fields": parser.password_fields,
            "login_form": parser.password_fields > 0,
            "scripts": parser.scripts,
            "iframes": parser.iframes,
        }
    )

    final_host = (urlparse(final_url).hostname or "").lower()
    form_actions: list[str] = []
    external_form = False
    for form in parser.forms:
        action = form.get("action") or ""
        if not action or action.startswith("#"):
            action_display = "(same page)"
            action_host = final_host
        elif action.lower().startswith(("javascript:", "data:", "mailto:")):
            action_display = action.split(":", 1)[0] + ":"
            action_host = ""
            external_form = True
        else:
            resolved = urlparse(urljoin(final_url, action))
            action_host = (resolved.hostname or "").lower()
            action_display = f"{resolved.scheme}://{action_host}{resolved.path or '/'}"
            if action_host and action_host != final_host:
                external_form = True
        form_actions.append(action_display[:200])
    section["form_actions"] = form_actions[:10]
    section["external_form"] = external_form

    if parser.title:
        findings.append(
            _finding(
                "content", "Page title", "Title retrieved",
                "info", "The page title was read from the HTML document.",
                f"Title: {parser.title}",
                "Use the title together with the domain, not as proof of identity.",
            )
        )

    if parser.password_fields:
        findings.append(
            _finding(
                "content", "Login form", "Password field observed",
                "info",
                "The page contains at least one password input. The scanner does "
                "not submit forms or enter credentials.",
                f"Password fields: {parser.password_fields}",
                "Only enter credentials if the domain is the expected official site "
                "and the connection uses HTTPS.",
            )
        )
        if urlparse(final_url).scheme != "https":
            findings.append(
                _finding(
                    "content", "Credential protection", "Password form over HTTP",
                    "high",
                    "A password form was observed on an unencrypted HTTP page. "
                    "Credentials could be exposed in transit.",
                    f"Final URL scheme: {urlparse(final_url).scheme}",
                    "Do not enter credentials. Use the official HTTPS site instead.",
                )
            )

    if external_form:
        findings.append(
            _finding(
                "content", "Form destination", "Form submits to another host",
                "medium",
                "At least one form action points to a different host or a "
                "non-HTTP scheme. This can send entered data somewhere unexpected.",
                "Actions: " + ", ".join(form_actions[:4]),
                "Inspect the form destination and avoid entering credentials unless "
                "it is the official domain.",
            )
        )

    mention_text = " ".join(
        part for part in (parser.title, _meta_description(parser.metadata)) if part
    )
    mentions = _brand_mentions(mention_text)
    if mentions and not info["is_ip"]:
        registrable = _registrable_domain(info["host"])
        official_for_mentions = any(
            registrable in BRAND_DOMAINS.get(brand, []) for brand in mentions
        )
        if not official_for_mentions:
            if parser.password_fields:
                findings.append(
                    _finding(
                        "content", "Brand / domain mismatch",
                        "Credential page mentions a brand on an unrelated domain",
                        "high",
                        "The page title or description mentions "
                        + ", ".join(mentions[:3])
                        + " and contains a password field, but the registrable "
                        "domain is not an official brand domain.",
                        f"Domain: {registrable}; brands mentioned: {', '.join(mentions[:3])}",
                        "Do not enter credentials. Close the page and open the "
                        "official website through a bookmark or manual search.",
                    )
                )
            else:
                findings.append(
                    _finding(
                        "content", "Brand / domain mismatch",
                        "Brand mentioned on an unrelated domain",
                        "low",
                        "The page title or description mentions "
                        + ", ".join(mentions[:3])
                        + ", but the registrable domain is not an official brand domain.",
                        f"Domain: {registrable}; brands mentioned: {', '.join(mentions[:3])}",
                        "Confirm the site's ownership through an independent, "
                        "trusted channel.",
                    )
                )

    return section, findings


def _certificate_section(cert: dict | None, tls_version: str | None, cipher: str | None, error: str | None = None) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    section = {
        "checked": cert is not None or bool(error),
        "valid": False,
        "expires_at": None,
        "days_remaining": None,
        "issuer": "",
        "subject": "",
        "tls_version": tls_version,
        "cipher": cipher,
        "error": error,
    }
    if error:
        findings.append(
            _finding(
                "certificate", "TLS certificate", "Certificate validation failed",
                "high",
                "The scanner could not establish a trusted TLS connection to the "
                "site. Certificates that fail validation may be expired, "
                "self-signed, or issued for a different host.",
                f"TLS version: {tls_version or 'unknown'}; error: {error}",
                "Do not enter credentials. Verify the site's certificate through "
                "a trusted browser before proceeding.",
            )
        )
        return section, findings
    if not cert:
        section["error"] = "No certificate was presented."
        return section, findings

    section["valid"] = True
    issuer = cert.get("issuer") or []
    subject = cert.get("subject") or []
    section["issuer"] = ", ".join(
        f"{key}={value}" for group in issuer for key, value in group
    )[:240]
    section["subject"] = ", ".join(
        f"{key}={value}" for group in subject for key, value in group
    )[:240]
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(not_after), tz=timezone.utc
            )
            section["expires_at"] = expiry.isoformat(timespec="seconds")
            section["days_remaining"] = (expiry - datetime.now(timezone.utc)).days
        except (ValueError, OverflowError, OSError):
            pass

    if section["days_remaining"] is not None:
        if section["days_remaining"] < 0:
            findings.append(
                _finding(
                    "certificate", "TLS certificate", "Certificate expired",
                    "high",
                    "The certificate's notAfter date is in the past.",
                    f"Expired at: {section['expires_at']}",
                    "Do not enter credentials; contact the site owner or use the official site.",
                )
            )
        elif section["days_remaining"] <= 14:
            findings.append(
                _finding(
                    "certificate", "TLS certificate", "Certificate expires soon",
                    "medium",
                    "The certificate is close to its expiry date, which can cause "
                    "interruptions or indicate poor maintenance.",
                    f"Expires at: {section['expires_at']} ({section['days_remaining']} days)",
                    "Verify the certificate in a browser and avoid sensitive actions "
                    "if it expires.",
                )
            )
        elif section["days_remaining"] <= 30:
            findings.append(
                _finding(
                    "certificate", "TLS certificate", "Certificate expiring",
                    "low",
                    "The certificate expires within 30 days.",
                    f"Expires at: {section['expires_at']} ({section['days_remaining']} days)",
                    "Monitor the certificate and re-check the site closer to expiry.",
                )
            )
        else:
            findings.append(
                _finding(
                    "certificate", "TLS certificate", "Valid certificate",
                    "info",
                    "A trusted certificate was presented and the expiry date is in the future.",
                    f"Expires at: {section['expires_at']} ({section['days_remaining']} days)",
                    "Continue to confirm the domain; HTTPS alone is not proof of legitimacy.",
                )
            )

    if tls_version and tls_version not in {"TLSv1.2", "TLSv1.3"}:
        findings.append(
            _finding(
                "certificate", "TLS protocol", "Outdated TLS version",
                "medium",
                "The site negotiated an outdated TLS version.",
                f"TLS version: {tls_version}",
                "Avoid sensitive actions until the site supports TLS 1.2 or newer.",
            )
        )

    return section, findings


def _analyze_cookies(headers: dict[str, list[str]]) -> tuple[dict, list[dict]]:
    cookies = headers.get("set-cookie", [])
    section = {
        "observed": len(cookies),
        "secure": 0,
        "httponly": 0,
        "samesite": 0,
        "issues": [],
    }
    findings: list[dict] = []
    if not cookies:
        section["issues"].append("No cookies were set on this response.")
        return section, findings

    for cookie in cookies:
        parts = [part.strip() for part in cookie.split(";")]
        attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
        if "secure" in attributes:
            section["secure"] += 1
        if "httponly" in attributes:
            section["httponly"] += 1
        if any(part.startswith("samesite") for part in attributes):
            section["samesite"] += 1

    total = section["observed"]
    if section["secure"] < total:
        section["issues"].append(
            f"{total - section['secure']} of {total} cookie(s) were set without the Secure attribute."
        )
        findings.append(
            _finding(
                "headers", "Cookie security", "Cookies without Secure",
                "low",
                "One or more cookies were set without the Secure attribute, so a "
                "browser could send them over an unencrypted connection.",
                f"Secure cookies: {section['secure']} of {total}",
                "Site owners should set Secure on all cookies. Do not rely on these "
                "cookies for sensitive sessions.",
            )
        )
    if section["httponly"] < total:
        section["issues"].append(
            f"{total - section['httponly']} of {total} cookie(s) were set without HttpOnly."
        )
        findings.append(
            _finding(
                "headers", "Cookie security", "Cookies without HttpOnly",
                "low",
                "One or more cookies were set without HttpOnly, so client-side "
                "scripts could read them if the page has an XSS flaw.",
                f"HttpOnly cookies: {section['httponly']} of {total}",
                "Site owners should set HttpOnly on session cookies.",
            )
        )
    return section, findings


def _inspect_security_headers(headers: dict[str, list[str]], is_https: bool) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    csp = _header_value(headers, "content-security-policy") or ""
    x_frame = _header_value(headers, "x-frame-options") or ""
    hsts = _header_value(headers, "strict-transport-security") or ""
    xcto = _header_value(headers, "x-content-type-options") or ""
    referrer = _header_value(headers, "referrer-policy") or ""

    section = {
        "available": True,
        "headers": {
            "strict_transport_security": {
                "present": bool(hsts),
                "value": hsts[:200],
                "applicable": is_https,
            },
            "content_security_policy": {
                "present": bool(csp),
                "value": csp[:200],
                "frame_ancestors": "frame-ancestors" in csp.lower(),
            },
            "x_content_type_options": {"present": bool(xcto), "value": xcto[:120]},
            "x_frame_options": {"present": bool(x_frame), "value": x_frame[:120]},
            "referrer_policy": {"present": bool(referrer), "value": referrer[:120]},
        },
        "cookies": {},
    }

    if is_https and not hsts:
        findings.append(
            _finding(
                "headers", "HSTS", "Strict-Transport-Security missing",
                "low",
                "The HTTPS response does not advertise HSTS, so browsers may still "
                "attempt an unencrypted HTTP connection on later visits.",
                "Strict-Transport-Security header not present.",
                "Site owners should send HSTS after confirming HTTPS works everywhere.",
            )
        )
    if not csp:
        findings.append(
            _finding(
                "headers", "Content Security Policy", "CSP missing",
                "low",
                "No Content-Security-Policy header was observed. CSP reduces the "
                "impact of injected scripts and framing.",
                "Content-Security-Policy header not present.",
                "Site owners should deploy a restrictive CSP. Users should not treat "
                "the absence of CSP as proof of malice.",
            )
        )
    if not xcto:
        findings.append(
            _finding(
                "headers", "MIME sniffing", "X-Content-Type-Options missing",
                "low",
                "Without 'X-Content-Type-Options: nosniff', browsers may guess "
                "content types in ways that enable some attacks.",
                "X-Content-Type-Options header not present.",
                "Site owners should send 'X-Content-Type-Options: nosniff'.",
            )
        )
    if not x_frame and "frame-ancestors" not in csp.lower():
        findings.append(
            _finding(
                "headers", "Clickjacking protection", "Framing protection missing",
                "low",
                "Neither X-Frame-Options nor a CSP frame-ancestors directive was "
                "observed, so the page may be embeddable in another site.",
                "X-Frame-Options missing and CSP has no frame-ancestors directive.",
                "Site owners should use frame-ancestors in CSP or X-Frame-Options.",
            )
        )
    if not referrer:
        findings.append(
            _finding(
                "headers", "Referrer policy", "Referrer-Policy missing",
                "low",
                "No Referrer-Policy was observed, so full URLs may leak to other "
                "sites through the Referer header.",
                "Referrer-Policy header not present.",
                "Site owners should set an explicit Referrer-Policy such as no-referrer "
                "or strict-origin-when-cross-origin.",
            )
        )

    cookie_section, cookie_findings = _analyze_cookies(headers)
    section["cookies"] = cookie_section
    findings.extend(cookie_findings)

    if findings:
        # A compact informational row so the UI can show that checks ran.
        pass
    else:
        findings.append(
            _finding(
                "headers", "Security headers", "Observable headers present",
                "info",
                "The main security headers checked by this scanner were present.",
                "HSTS, CSP, X-Content-Type-Options, framing protection and Referrer-Policy observed.",
                "Header presence improves defence in depth but does not prove the "
                "site is trustworthy.",
            )
        )
    return section, findings


# ---------------------------------------------------------------------------
# Optional reputation provider
# ---------------------------------------------------------------------------

def check_reputation(url: str) -> tuple[dict, list[dict]]:
    key = _safe_browsing_key()
    section = {
        "provider": "Google Safe Browsing",
        "source": "Google Safe Browsing v4 threatMatches API",
        "checked": False,
        "status": "not_checked",
        "matches": [],
        "error": None,
    }
    findings: list[dict] = []
    if not key:
        section.update(
            {
                "status": "not_configured",
                "error": "GOOGLE_SAFE_BROWSING_API_KEY is not configured.",
            }
        )
        findings.append(
            _finding(
                "reputation", "Threat intelligence", "Reputation check not configured",
                "info",
                "No Safe Browsing API key is set, so no external reputation lookup "
                "was performed. This is not a clean result.",
                "Provider: Google Safe Browsing (not called)",
                "Configure GOOGLE_SAFE_BROWSING_API_KEY server-side to enable this optional check.",
            )
        )
        return section, findings

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find?key="
        + key
    )
    payload = {
        "client": {"clientId": "sentinel-x", "clientVersion": "2.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    request = Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=REPUTATION_TIMEOUT) as response:
            if response.status != 200:
                raise URLError(f"provider returned HTTP {response.status}")
            raw = response.read(MAX_REPUTATION_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except HTTPError as exc:
        section.update(
            {
                "status": "unavailable",
                "error": f"Provider returned HTTP {exc.code}.",
            }
        )
    except (URLError, socket.timeout, TimeoutError, ssl.SSLError):
        section.update(
            {
                "status": "unavailable",
                "error": "The reputation provider could not be reached or timed out.",
            }
        )
    except (ValueError, UnicodeDecodeError):
        section.update(
            {
                "status": "inconclusive",
                "error": "The reputation provider returned an unreadable response.",
            }
        )
    else:
        section["checked"] = True
        matches = data.get("matches") or []
        if matches:
            cleaned = []
            threat_types = set()
            for match in matches[:10]:
                threat_type = str(match.get("threatType") or "UNKNOWN")
                threat_types.add(threat_type)
                cleaned.append(
                    {
                        "threat_type": threat_type,
                        "platform_type": str(match.get("platformType") or "ANY_PLATFORM"),
                        "url": str(match.get("threat", {}).get("url") or url)[:300],
                    }
                )
            section.update(
                {
                    "status": "malicious",
                    "matches": cleaned,
                    "error": None,
                }
            )
            findings.append(
                _finding(
                    "reputation", "Threat intelligence", "Reputation match found",
                    "critical",
                    "Google Safe Browsing reported a threat match for this URL.",
                    "Threat type(s): " + ", ".join(sorted(threat_types)),
                    "Do not open the link. Report it and check whether any credentials "
                    "were entered.",
                )
            )
        else:
            section.update({"status": "clean", "matches": [], "error": None})
            findings.append(
                _finding(
                    "reputation", "Threat intelligence", "No reputation match",
                    "info",
                    "Google Safe Browsing returned no threat match for this exact URL. "
                    "A clean lookup is not proof that the site is safe.",
                    "Provider: Google Safe Browsing",
                    "Still verify the domain and page content; reputation lists are incomplete.",
                )
            )

    if section["status"] in {"unavailable", "inconclusive"} and section["error"]:
        findings.append(
            _finding(
                "reputation", "Threat intelligence", "Reputation check unavailable",
                "info",
                "The external reputation provider could not provide a usable result. "
                "This is not a clean result and no finding is fabricated.",
                section["error"],
                "Retry later or rely on the local structural and live-inspection findings.",
            )
        )
    return section, findings


# ---------------------------------------------------------------------------
# Scoring and orchestration
# ---------------------------------------------------------------------------

def _score(findings: list[dict], insufficient: bool) -> tuple[int, str]:
    score = 0
    top_rank = 0
    for finding in findings:
        risk = finding.get("risk_level", "info")
        score += int(finding.get("weight", RISK_WEIGHTS.get(risk, 0)))
        top_rank = max(top_rank, RISK_RANK.get(risk, 0))
    score = max(0, min(100, score))

    if top_rank >= RISK_RANK["critical"] or score >= 95:
        classification = "Critical Risk"
    elif top_rank >= RISK_RANK["high"] or score >= 75:
        classification = "High Risk"
    elif top_rank >= RISK_RANK["medium"] or score >= 40:
        classification = "Medium Risk"
    elif insufficient:
        classification = "Unknown"
    else:
        classification = "Low Risk"
    return score, classification


def _build_explanation(classification: str, findings: list[dict], fetch_status: str, dns_status: str) -> str:
    high = sum(1 for item in findings if item["risk_level"] in {"high", "critical"})
    medium = sum(1 for item in findings if item["risk_level"] == "medium")

    if classification == "Critical Risk":
        lead = (
            f"Critical-risk indicators were detected, including {high} high or "
            "critical finding(s). "
        )
    elif classification == "High Risk":
        lead = f"High-risk indicators were detected ({high} high or critical finding(s)). "
    elif classification == "Medium Risk":
        lead = (
            f"{medium} medium-risk and {high} high-risk indicator(s) were detected. "
        )
    elif classification == "Low Risk":
        lead = "No strong phishing, impersonation or transport indicators were detected. "
    else:
        lead = (
            "There is not enough information for a confident verdict. "
        )

    if fetch_status in {"ok", "http_error"}:
        live = (
            "The domain resolved and the website responded to a safe, SSRF-protected "
            "request. "
        )
    elif dns_status == "failed":
        live = (
            "The domain did not resolve, so no website was contacted. An unavailable "
            "domain is not, by itself, evidence of malicious activity. "
        )
    elif dns_status == "blocked":
        live = (
            "The destination was blocked by the scanner's private/internal address "
            "protection, so no connection was made. "
        )
    elif fetch_status in {"timeout", "unreachable"}:
        live = (
            "The domain resolved but the server could not be reached within the "
            "timeout. An unreachable server is not, by itself, evidence of malice. "
        )
    else:
        live = "Live website inspection was not performed or was unavailable. "

    tail = (
        "Findings are transparent heuristics and observable configuration checks, "
        "not proof that the site is malicious or safe. HTTPS alone does not prove "
        "legitimacy."
    )
    return lead + live + tail


def analyze_url(raw_url: str, *, perform_live: bool | None = None, check_reputation_flag: bool | None = None) -> dict:
    """Run the full URL analysis and return an explainable result."""
    info = normalize_url(raw_url)
    if perform_live is None:
        perform_live = live_scan_enabled()
    if check_reputation_flag is None:
        check_reputation_flag = reputation_enabled()

    findings: list[dict] = []
    findings.extend(_structural_findings(info))
    similarity_section, similarity_findings = _similarity_analysis(info)
    findings.extend(similarity_findings)

    domain_section = {
        "host": info["host"],
        "registrable_domain": None if info["is_ip"] else _registrable_domain(info["host"]),
        "scheme": info["scheme"],
        "port": info["port"],
        "is_ip": info["is_ip"],
        "subdomain_count": 0 if info["is_ip"] else len(_subdomain_labels(info["host"])),
        "normalized": info["url"],
    }

    dns_section = {"status": "not_checked", "a": [], "aaaa": [], "error": None}
    reachability = {
        "status": "not_checked",
        "http_status": None,
        "reason": None,
        "final_url": None,
        "redirects": [],
        "elapsed_ms": None,
        "error": None,
    }
    https_section = {
        "scheme_used": info["scheme"],
        "available": None,
        "checked": False,
        "note": "",
        "certificate_valid": None,
    }
    certificate_section = {
        "checked": False,
        "valid": False,
        "expires_at": None,
        "days_remaining": None,
        "issuer": "",
        "subject": "",
        "tls_version": None,
        "cipher": None,
        "error": None,
    }
    inspection_section = {
        "attempted": False,
        "fetched": False,
        "inspected": False,
        "content_type": "",
        "title": "",
        "description": "",
        "metadata": {},
        "password_fields": 0,
        "login_form": False,
        "form_actions": [],
        "external_form": False,
        "scripts": 0,
        "iframes": 0,
        "body_bytes": 0,
        "note": "Live inspection was not performed.",
    }
    headers_section = {
        "available": False,
        "headers": {},
        "cookies": {"observed": 0, "secure": 0, "httponly": 0, "samesite": 0, "issues": []},
    }
    reputation_section = {
        "provider": "Google Safe Browsing",
        "source": "Google Safe Browsing v4 threatMatches API",
        "checked": False,
        "status": "not_checked",
        "matches": [],
        "error": None,
    }

    fetch_result: dict | None = None
    blocked = False

    if not perform_live:
        reachability["status"] = "not_checked"
        reachability["error"] = "Live inspection disabled by configuration."
        https_section["note"] = "Live inspection disabled by configuration."
        inspection_section["note"] = "Live inspection disabled by configuration."
        findings.append(
            _finding(
                "dns", "Live inspection", "Not performed",
                "info",
                "Live DNS, HTTP, TLS and content checks were disabled by the "
                "server configuration. Only structural analysis was performed.",
                "SENTINEL_DISABLE_LIVE_SCAN is enabled.",
                "Enable live inspection on the server if you need DNS, TLS and "
                "website checks.",
            )
        )
    elif info["single_label"] or _blocked_hostname(info["host"]):
        blocked = True
        dns_section.update(
            {
                "status": "blocked",
                "error": "The hostname is an internal or single-label name.",
            }
        )
        reachability.update(
            {
                "status": "blocked",
                "error": "The scanner blocked an internal or non-public hostname.",
            }
        )
        findings.append(
            _finding(
                "dns", "Destination safety", "Internal hostname blocked",
                "info",
                "The hostname is an internal, single-label or reserved name. The "
                "scanner did not connect to it. Blocking is a safety measure, not "
                "a finding that the site is malicious.",
                f"Host: {info['host']}",
                "Use a public domain if you intended to inspect a public website.",
            )
        )
    elif info["is_ip"] and not is_public_ip(info["host"]):
        blocked = True
        dns_section.update(
            {
                "status": "blocked",
                "error": "The IP address is private, loopback, link-local or reserved.",
            }
        )
        reachability.update(
            {
                "status": "blocked",
                "error": "The scanner blocked a non-public IP address.",
            }
        )
        findings.append(
            _finding(
                "dns", "Destination safety", "Non-public IP address blocked",
                "info",
                "The destination is a private, loopback, link-local or reserved IP "
                "address. The scanner did not connect to it. Internal addresses are "
                "not scanned even when a user submits them.",
                f"IP: {info['host']}",
                "Use a public domain if you intended to inspect a public website.",
            )
        )
    elif info["port_supplied"] and info["port"] not in SAFE_FETCH_PORTS:
        # Resolve only to report DNS state; never connect to a non-web port.
        try:
            resolved = resolve_host(info["host"], info["port"], info["is_ip"])
            dns_section = {**resolved, "duration_ms": None}
        except DnsFailure as exc:
            dns_section = {"status": "failed", "a": [], "aaaa": [], "error": str(exc)}
        except BlockedDestination as exc:
            dns_section = {"status": "blocked", "a": [], "aaaa": [], "error": str(exc)}
            blocked = True
        reachability.update(
            {
                "status": "blocked",
                "error": "Live inspection is limited to ports 80 and 443.",
            }
        )
        https_section["note"] = "Live inspection was skipped for a non-standard port."
        inspection_section["note"] = "Live inspection was skipped for a non-standard port."
        findings.append(
            _finding(
                "dns", "Live inspection", "Skipped for non-standard port",
                "info",
                "The URL uses a non-standard port, so the scanner did not connect "
                "to it. This is a safety restriction, not proof of malice.",
                f"Port: {info['port']}",
                "Use the standard HTTPS port 443 if the service is publicly available.",
            )
        )
    else:
        fetch_result = fetch_url(info)
        dns_section = fetch_result.get("dns") or dns_section
        status = fetch_result.get("status")
        reachability.update(
            {
                "status": {
                    "ok": "reachable",
                    "http_error": "http_error",
                    "dns_failure": "dns_failure",
                    "blocked": "blocked",
                    "tls_error": "tls_error",
                    "timeout": "timeout",
                    "unreachable": "unreachable",
                    "invalid_redirect": "invalid_redirect",
                    "too_many_redirects": "too_many_redirects",
                }.get(status, "unreachable"),
                "http_status": fetch_result.get("http_status"),
                "reason": fetch_result.get("reason"),
                "final_url": fetch_result.get("final_url"),
                "redirects": fetch_result.get("redirects", []),
                "elapsed_ms": fetch_result.get("elapsed_ms"),
                "error": fetch_result.get("error"),
            }
        )

        if status == "dns_failure":
            blocked = False
            findings.append(
                _finding(
                    "dns", "DNS resolution", "Domain did not resolve",
                    "info",
                    "No A or AAAA address could be resolved for the domain. The "
                    "website may not exist, may be misconfigured, or the resolver "
                    "may be unavailable. This does not prove malicious intent.",
                    fetch_result.get("error") or "DNS lookup returned no records.",
                    "Check the spelling of the domain and try again from a trusted "
                    "network before drawing conclusions.",
                )
            )
        elif status == "blocked":
            blocked = True
            findings.append(
                _finding(
                    "dns", "Destination safety", "Non-public destination blocked",
                    "info",
                    "The destination resolved to a private, loopback, link-local or "
                    "reserved address, or used an internal hostname. The scanner did "
                    "not connect to it.",
                    fetch_result.get("error") or "Blocked by SSRF protection.",
                    "Use a public domain if you intended to inspect a public website.",
                )
            )
        elif status == "tls_error":
            certificate_section.update(
                {
                    "checked": True,
                    "valid": False,
                    "error": fetch_result.get("error"),
                }
            )
            cert_findings = _certificate_section(
                None, None, None, fetch_result.get("error")
            )[1]
            findings.extend(cert_findings)
            findings.append(
                _finding(
                    "https", "HTTPS connection", "Trusted TLS connection failed",
                    "high",
                    "The scanner could not establish a trusted HTTPS connection. "
                    "The site may have an invalid certificate or may not serve HTTPS "
                    "correctly.",
                    fetch_result.get("error") or "TLS validation failed.",
                    "Do not enter credentials. Verify the certificate in a browser.",
                )
            )
            https_section.update(
                {
                    "available": False,
                    "checked": True,
                    "certificate_valid": False,
                    "note": fetch_result.get("error"),
                }
            )
        elif status in {"timeout", "unreachable"}:
            findings.append(
                _finding(
                    "reachability", "Website reachability", "Server unreachable",
                    "info",
                    "The domain resolved but the server did not respond within the "
                    "timeout. The site may be down, blocking automated clients, or "
                    "protected by a firewall. This does not prove malice.",
                    fetch_result.get("error") or "Connection failed.",
                    "Try again later or verify the site manually in a browser.",
                )
            )
        elif status == "invalid_redirect":
            findings.append(
                _finding(
                    "reachability", "Redirect safety", "Unsafe redirect blocked",
                    "medium",
                    "The server redirected to a URL that is unsupported or malformed. "
                    "The scanner did not follow it.",
                    fetch_result.get("error") or "Invalid Location header.",
                    "Do not rely on this link; navigate to the intended site manually.",
                )
            )
        elif status == "too_many_redirects":
            findings.append(
                _finding(
                    "reachability", "Redirect safety", "Redirect limit reached",
                    "low",
                    "The server sent more redirects than the scanner is willing to follow.",
                    f"Redirects: {len(fetch_result.get('redirects', []))}",
                    "Inspect the redirect chain in a browser if you trust the destination.",
                )
            )
        else:
            # A response was received (2xx/3xx or an HTTP error such as 404/500).
            status_code = fetch_result.get("http_status")
            if status == "http_error":
                findings.append(
                    _finding(
                        "reachability", "HTTP response", f"HTTP {status_code} response",
                        "info",
                        "The website was reachable but returned an HTTP error status. "
                        "A 404 or 5xx response does not indicate that the site is malicious.",
                        f"HTTP status: {status_code} {fetch_result.get('reason') or ''}".strip(),
                        "Verify the URL and try the site's home page if you expected it to load.",
                    )
                )
            else:
                findings.append(
                    _finding(
                        "reachability", "Website reachability", "Website reachable",
                        "info",
                        "The domain resolved and the server returned an HTTP response.",
                        f"HTTP status: {status_code} {fetch_result.get('reason') or ''}".strip(),
                        "Reachability does not prove safety; review the other findings.",
                    )
                )

            if fetch_result.get("redirects"):
                chain = fetch_result["redirects"]
                cross_domain = any(
                    _registrable_domain(urlparse(hop["from"]).hostname or "")
                    != _registrable_domain(urlparse(hop["to"]).hostname or "")
                    for hop in chain
                )
                findings.append(
                    _finding(
                        "reachability", "Redirect chain", f"{len(chain)} redirect(s)",
                        "low" if cross_domain else "info",
                        "The server redirected the request. Each redirect destination "
                        "was resolved and validated before it was followed."
                        + (" At least one redirect changed the registrable domain." if cross_domain else ""),
                        " → ".join(
                            [chain[0]["from"]] + [hop["to"] for hop in chain]
                        )[:300],
                        "Confirm that the final destination is expected before trusting "
                        "the original link.",
                    )
                )

            headers = fetch_result.get("headers") or {}
            is_https = (urlparse(fetch_result.get("final_url") or info["url"]).scheme == "https")
            headers_section, header_findings = _inspect_security_headers(headers, is_https)
            findings.extend(header_findings)

            if is_https:
                cert_findings = _certificate_section(
                    fetch_result.get("certificate"),
                    fetch_result.get("tls_version"),
                    fetch_result.get("cipher"),
                    None,
                )
                certificate_section, cert_findings = cert_findings
                findings.extend(cert_findings)
                https_section.update(
                    {
                        "available": True,
                        "checked": True,
                        "certificate_valid": certificate_section.get("valid"),
                        "note": "The final response was served over HTTPS.",
                    }
                )
            else:
                probe = probe_https(info)
                https_section.update(
                    {
                        "available": probe.get("available"),
                        "checked": probe.get("checked", False),
                        "certificate_valid": probe.get("certificate_valid"),
                        "note": probe.get("note") or "",
                    }
                )
                if probe.get("certificate"):
                    certificate_section, cert_findings = _certificate_section(
                        probe.get("certificate"),
                        probe.get("tls_version"),
                        probe.get("cipher"),
                        None,
                    )
                    findings.extend(cert_findings)
                if probe.get("checked") and probe.get("available") is True:
                    findings.append(
                        _finding(
                            "https", "HTTPS availability", "HTTPS is available",
                            "info",
                            "The same host responded to an HTTPS probe, so an "
                            "encrypted version of the site appears to be available.",
                            f"HTTPS probe HTTP status: {probe.get('http_status')}",
                            "Use the HTTPS address instead of the submitted HTTP link.",
                        )
                    )
                elif probe.get("checked") and probe.get("available") is False:
                    findings.append(
                        _finding(
                            "https", "HTTPS availability", "HTTPS unavailable",
                            "low",
                            "An HTTPS probe to port 443 failed. The site may only "
                            "offer unencrypted HTTP, or may be temporarily unavailable.",
                            probe.get("note") or "HTTPS probe failed.",
                            "Avoid entering sensitive information; contact the site owner "
                            "if HTTPS is expected.",
                        )
                    )

            inspection_section, content_findings = inspect_page(
                fetch_result.get("body") or b"",
                headers,
                fetch_result.get("final_url") or info["url"],
                info,
            )
            findings.extend(content_findings)
            if fetch_result.get("body_skipped"):
                inspection_section["note"] = (
                    "The response looked like an executable or binary download, so "
                    "the body was not downloaded or inspected."
                )
                findings.append(
                    _finding(
                        "content", "File download", "Body download skipped",
                        "info",
                        "The response appeared to be an executable or binary file. "
                        "The scanner did not download it.",
                        "Executable or binary content type / file path detected.",
                        "Do not download or run files from links you did not expect.",
                    )
                )

    # Optional reputation lookup. Only the submitted public URL is sent.
    reputation_allowed = (
        perform_live
        and check_reputation_flag
        and not blocked
        and not (info["is_ip"] and not is_public_ip(info["host"]))
    )
    if reputation_allowed:
        reputation_section, reputation_findings = check_reputation(info["url"])
        findings.extend(reputation_findings)
    elif check_reputation_flag and not perform_live:
        reputation_section.update(
            {
                "status": "unavailable",
                "error": "Reputation lookup skipped because live inspection is disabled.",
            }
        )
        findings.append(
            _finding(
                "reputation", "Threat intelligence", "Reputation check skipped",
                "info",
                "Live inspection is disabled, so the optional reputation lookup was "
                "not performed. This is not a clean result.",
                "Live inspection disabled.",
                "Enable live inspection to use the optional reputation provider.",
            )
        )
    elif check_reputation_flag and blocked:
        reputation_section.update(
            {
                "status": "unavailable",
                "error": "Reputation lookup skipped for a blocked internal destination.",
            }
        )
        findings.append(
            _finding(
                "reputation", "Threat intelligence", "Reputation check skipped",
                "info",
                "The URL points to an internal or blocked destination, so it was not "
                "sent to an external reputation provider.",
                "Blocked destination.",
                "Use a public domain if you intended an external reputation lookup.",
            )
        )

    insufficient = reachability["status"] not in {"reachable", "http_error"}
    score, classification = _score(findings, insufficient)
    if blocked and classification not in {"High Risk", "Critical Risk"}:
        # A blocked internal destination has no live evidence. Structural
        # observations (for example, plain HTTP) must not turn it into a
        # confident verdict about the site.
        classification = "Unknown"
    explanation = _build_explanation(
        classification,
        findings,
        reachability.get("status", ""),
        dns_section.get("status", ""),
    )

    if classification == "Critical Risk":
        precautions = [
            "Do not open the link, enter credentials, or download files from it.",
            "If credentials or payment details were entered, change passwords and contact the provider.",
            "Report the URL to your IT/security team and to the impersonated organisation.",
        ]
    elif classification == "High Risk":
        precautions = [
            "Avoid opening the link; navigate to the official website manually.",
            "Do not enter passwords, one-time codes, or payment details.",
            "Report the link to your security team or the affected brand.",
        ]
    elif classification == "Medium Risk":
        precautions = [
            "Verify the domain and the final destination before interacting with the site.",
            "Prefer a bookmarked or manually typed official address.",
            "Do not enter credentials unless you independently trust the site.",
        ]
    elif classification == "Low Risk":
        precautions = [
            "The scan found no strong indicators, but no online check can guarantee safety.",
            "Confirm the domain belongs to the expected organisation before entering data.",
            "Keep the browser and TLS certificate warnings enabled.",
        ]
    else:
        precautions = [
            "The scan could not gather enough information for a confident verdict.",
            "Check the domain spelling and try again, or verify the site manually.",
            "Do not treat an unreachable or unresolvable site as either safe or malicious.",
        ]

    if reachability["status"] in {"dns_failure", "timeout", "unreachable", "blocked"}:
        precautions.append(
            "Availability and DNS results describe reachability only, not whether the site is malicious."
        )

    verdict = {
        "Critical Risk": "Critical phishing or threat indicators detected",
        "High Risk": "High-risk indicators detected",
        "Medium Risk": "Some risk indicators require review",
        "Low Risk": "No strong phishing indicators detected",
        "Unknown": "Insufficient information for a confident verdict",
    }[classification]

    findings.sort(
        key=lambda item: (
            -RISK_RANK.get(item.get("risk_level", "info"), 0),
            item.get("category", ""),
            item.get("check", ""),
        )
    )

    scan_status = "completed"
    if blocked:
        scan_status = "blocked"
    elif not perform_live:
        scan_status = "limited"
    elif reachability["status"] == "dns_failure":
        scan_status = "dns_failure"
    elif reachability["status"] in {"timeout", "unreachable"}:
        scan_status = "unreachable"
    elif reachability["status"] == "http_error":
        scan_status = "http_error"
    elif reachability["status"] not in {"reachable"}:
        scan_status = "limited"

    return {
        "module": "url",
        "risk_score": score,
        "classification": classification,
        "risk_level": classification,
        "verdict": verdict,
        "confidence": "limited" if insufficient else "high",
        "scan_status": scan_status,
        "findings": findings,
        "explanation": explanation,
        "precautions": precautions,
        "sections": {
            "domain": domain_section,
            "similarity": similarity_section,
            "dns": dns_section,
            "reachability": reachability,
            "https": https_section,
            "certificate": certificate_section,
            "inspection": inspection_section,
            "security_headers": headers_section,
            "reputation": reputation_section,
        },
        "meta": {
            "host": info["host"],
            "scheme": info["scheme"],
            "port": info["port"],
            "is_ip": info["is_ip"],
            "normalized": info["url"],
            "registrable_domain": domain_section["registrable_domain"],
            "live_inspection": reachability["status"] in {"reachable", "http_error"},
            "live_inspection_attempted": perform_live,
            "dns_status": dns_section.get("status"),
            "reachability_status": reachability.get("status"),
            "reputation_status": reputation_section.get("status"),
        },
    }
