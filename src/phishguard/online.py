"""Optional network look-ups (``--online`` / ``--tls``).

Privacy and safety notes:

* The suspicious page is never fetched: no HTTP request is ever sent to it.
* ``--online`` resolves the host through your normal DNS resolver and asks the
  public RDAP bootstrap service (rdap.org) when the domain was registered. Both
  learn which domain you are investigating.
* ``--tls`` additionally performs a TLS handshake (nothing more) with the host,
  which reveals your IP address to it. It only connects to public IP addresses
  and connects to the address it resolved itself.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ._version import __version__
from .config import Options
from .domain_analyzer import parse_ip_host, split_host, to_ascii
from .models import Finding, Severity
from .textutil import sanitize

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)
_MAX_RDAP_BYTES = 1_000_000


def _utcnow(opts: Options) -> datetime:
    return opts.now() if opts.now else datetime.now(timezone.utc)


def _is_global(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------


def default_resolve(host: str, timeout: float) -> Optional[List[str]]:
    """Resolve ``host`` with a hard timeout; ``None`` when it does not resolve."""
    result: Dict[str, Optional[List[str]]] = {}

    def work() -> None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            result["ips"] = sorted({info[4][0] for info in infos})
        except (OSError, UnicodeError):
            result["ips"] = None

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout)
    return result.get("ips")


# --------------------------------------------------------------------------
# RDAP
# --------------------------------------------------------------------------


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("refusing a non-HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def parse_datetime(value: str) -> Optional[datetime]:
    """Parse the ISO-8601 timestamps used by RDAP (including a trailing Z)."""
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        match = re.match(r"^(\d{4})-(\d{2})-(\d{2})", text)
        if not match:
            return None
        try:
            parsed = datetime(*(int(g) for g in match.groups()))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def parse_rdap_creation(document: Any) -> Optional[datetime]:
    """Extract the registration date from an RDAP domain document."""
    if not isinstance(document, dict):
        return None
    for event in document.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            value = event.get("eventDate")
            if isinstance(value, str):
                return parse_datetime(value)
    return None


def rdap_creation_date(domain: str, timeout: float) -> Optional[datetime]:
    """Ask rdap.org when ``domain`` was registered (``None`` if unknown)."""
    if not _DOMAIN_RE.match(domain):
        return None
    request = urllib.request.Request(
        "https://rdap.org/domain/" + domain,
        headers={
            "Accept": "application/rdap+json",
            "User-Agent": "phishguard/%s" % __version__,
        },
    )
    opener = urllib.request.build_opener(_HttpsOnlyRedirects())
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(_MAX_RDAP_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if len(body) > _MAX_RDAP_BYTES:
        return None
    try:
        return parse_rdap_creation(json.loads(body.decode("utf-8", "replace")))
    except ValueError:
        return None


# --------------------------------------------------------------------------
# TLS (handshake only)
# --------------------------------------------------------------------------


def default_tls_probe(host: str, ip: str, timeout: float) -> Dict[str, Any]:
    """Handshake with ``ip`` on port 443 and inspect the certificate."""
    info: Dict[str, Any] = {"verified": False, "error": None, "not_before": None}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                info["verified"] = True
                not_before = cert.get("notBefore")
                if isinstance(not_before, str):
                    info["not_before"] = datetime.fromtimestamp(
                        ssl.cert_time_to_seconds(not_before), tz=timezone.utc
                    )
    except ssl.SSLCertVerificationError as exc:
        info["error"] = exc.verify_message or "certificate verification failed"
    except (OSError, ssl.SSLError) as exc:
        info["error"] = "connection failed (%s)" % type(exc).__name__
        info["unreachable"] = True
    return info


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------


def online_findings(host: str, opts: Options) -> List[Finding]:
    """DNS, domain-age and (optionally) TLS findings for ``host``."""
    host = to_ascii(host.strip().strip(".").lower())
    if not host or parse_ip_host(host) is not None:
        return []
    key = ("online", host, opts.tls)
    if key in opts._cache:
        return list(opts._cache[key])

    findings: List[Finding] = []
    resolver = opts.resolver or (lambda h: default_resolve(h, opts.timeout))
    ips = resolver(host)
    if not ips:
        findings.append(
            Finding(
                "dns-unresolved",
                Severity.INFO,
                "the host does not resolve (it may have been taken down)",
                "host: %s" % sanitize(host, 120),
            )
        )
    else:
        private = [ip for ip in ips if not _is_global(ip)]
        if private:
            findings.append(
                Finding(
                    "resolves-to-private-ip",
                    Severity.MEDIUM,
                    "resolves to a non-public address, which a public link should never do",
                    "addresses: %s" % ", ".join(sanitize(ip, 50) for ip in private[:4]),
                )
            )

    parts = split_host(host)
    if parts.suffix and not parts.shared:
        lookup = opts.rdap_lookup or (lambda d: rdap_creation_date(d, opts.timeout))
        domain = parts.registered
        if ("rdap", domain) not in opts._cache:
            opts._cache[("rdap", domain)] = lookup(domain)
        created = opts._cache[("rdap", domain)]
        if created is None:
            findings.append(
                Finding(
                    "domain-age-unknown",
                    Severity.INFO,
                    "could not determine when the domain was registered",
                    "domain: %s" % sanitize(domain, 120),
                )
            )
        else:
            age = (_utcnow(opts) - created).days
            when = created.date().isoformat()
            if age < 7:
                severity = Severity.HIGH
            elif age < 30:
                severity = Severity.MEDIUM
            elif age < 90:
                severity = Severity.LOW
            else:
                severity = None
            if severity is not None:
                findings.append(
                    Finding(
                        "new-domain",
                        severity,
                        "the domain was registered only %d day(s) ago" % max(age, 0),
                        "registered: %s" % when,
                    )
                )

    if opts.tls and ips:
        public = [ip for ip in ips if _is_global(ip)]
        if public:
            probe = opts.tls_probe or (lambda h, ip: default_tls_probe(h, ip, opts.timeout))
            result = probe(host, public[0])
            if result.get("unreachable"):
                findings.append(
                    Finding("tls-unreachable", Severity.INFO,
                            "no TLS handshake on port 443: %s" % sanitize(result.get("error"), 120))
                )
            elif not result.get("verified"):
                findings.append(
                    Finding(
                        "tls-invalid",
                        Severity.MEDIUM,
                        "the TLS certificate is not trusted: %s"
                        % sanitize(result.get("error") or "unknown error", 160),
                        "host: %s" % sanitize(host, 120),
                    )
                )
            else:
                issued = result.get("not_before")
                if isinstance(issued, datetime) and (_utcnow(opts) - issued).days < 7:
                    findings.append(
                        Finding(
                            "tls-new-certificate",
                            Severity.LOW,
                            "the TLS certificate was issued less than a week ago",
                            "issued: %s" % issued.date().isoformat(),
                        )
                    )

    opts._cache[key] = list(findings)
    return findings
