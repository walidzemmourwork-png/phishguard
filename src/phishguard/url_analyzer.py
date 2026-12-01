"""URL analysis."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .brands import lookup_known
from .config import Options
from .data import REDIRECT_PARAMS, URL_SENSITIVE_WORDS
from .domain_analyzer import analyze_domain, parse_ip_host, split_host
from .models import Report, Severity
from .textutil import has_unsafe_chars, refang, sanitize

_OPAQUE_SCHEME = re.compile(r"^([a-z][a-z0-9+.\-]*):", re.IGNORECASE)
_DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file", "blob"}
_HARMLESS_SCHEMES = {"mailto", "tel", "sms"}
_EMAIL_IN_URL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+\.[A-Za-z0-9.\-]+")
_HOST_CHARS = re.compile(r"[^\w.\-]", re.UNICODE)
MAX_ANALYSED_CHARS = 8192


def _registered(host: str) -> str:
    return split_host(host).registered


def analyze_url(raw: str, opts: Options) -> Report:
    """Analyse one URL without ever requesting it."""
    original = str(raw)
    report = Report("url", sanitize(original, 500))
    original_length = len(original.strip())
    if len(original) > MAX_ANALYSED_CHARS:
        # Bound the work done on hostile input (the host always comes first).
        original = original[:MAX_ANALYSED_CHARS]
        report.notes.append(
            "the URL is %d characters long; only the first %d were analysed"
            % (original_length, MAX_ANALYSED_CHARS)
        )

    if has_unsafe_chars(original.strip()):
        report.add(
            "hidden-characters",
            Severity.MEDIUM,
            "the URL contains control or invisible characters",
            sanitize(original.strip(), 120),
        )

    text = re.sub(r"[\t\r\n]", "", refang(original))
    if not text:
        report.add("empty-url", Severity.LOW, "the URL is empty")
        return report

    opaque = _OPAQUE_SCHEME.match(text)
    if opaque:
        rest = text[opaque.end():]
        scheme = opaque.group(1).lower()
        host_and_port = bool(re.match(r"\d+(?:[/?#]|$)", rest))  # "example.org:8080/x"
        if scheme in _DANGEROUS_SCHEMES and not host_and_port:
            report.add(
                "dangerous-scheme",
                Severity.HIGH,
                "'%s:' links run code or open local content instead of a web page" % scheme,
                sanitize(text, 120),
            )
            return report
        if not rest.startswith("//") and not host_and_port:
            if scheme in _HARMLESS_SCHEMES:
                report.add("non-web-link", Severity.INFO, "'%s:' link, not a web page" % scheme)
            else:
                report.add(
                    "non-web-scheme",
                    Severity.LOW,
                    "uses the unusual '%s:' scheme" % scheme,
                    sanitize(text, 120),
                )
            return report

    assumed_scheme = False
    if text.startswith("//"):
        text = "http:" + text
        assumed_scheme = True
    elif "://" not in text:
        text = "http://" + text
        assumed_scheme = True
        report.add("assumed-scheme", Severity.INFO, "no scheme given, assuming http://")

    # Browsers read "\" as "/" in http(s) URLs; other parsers do not. Attackers
    # use the difference to make a link appear to point somewhere else.
    authority = text.split("://", 1)[1]
    for delimiter in ("/", "?", "#"):
        authority = authority.split(delimiter, 1)[0]
    if "\\" in authority:
        report.add(
            "backslash-in-host",
            Severity.HIGH if "@" in authority else Severity.MEDIUM,
            "a backslash in the host part makes browsers and parsers disagree about the destination",
            sanitize(authority, 120),
        )
    head, sep, tail = text.partition("?")
    text = head.replace("\\", "/") + sep + tail

    try:
        parts = urlsplit(text)
        hostname = parts.hostname
    except ValueError:
        report.add("unparseable-url", Severity.MEDIUM, "the URL is malformed", sanitize(text, 120))
        return report
    if not hostname:
        report.add("no-host", Severity.MEDIUM, "the URL has no host name", sanitize(text, 120))
        return report

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        report.add("non-web-scheme", Severity.LOW, "uses the '%s:' scheme" % scheme)

    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0]
        if "." in userinfo or "/" in userinfo:
            report.add(
                "userinfo-spoof",
                Severity.HIGH,
                "text before the '@' looks like a domain, but the link really goes to %s"
                % sanitize(hostname, 100),
                "userinfo: %s" % sanitize(userinfo, 100),
            )
        else:
            report.add(
                "userinfo-in-url",
                Severity.MEDIUM,
                "the URL embeds credentials before the host",
                "userinfo: %s" % sanitize(userinfo, 100),
            )

    try:
        port = parts.port
    except ValueError:
        report.add("invalid-port", Severity.MEDIUM, "the URL has an invalid port number")
        port = None
    if port is not None and port not in (80, 443):
        report.add(
            "non-standard-port", Severity.LOW,
            "points at the unusual port %d" % port,
        )

    decoded_host = unquote(hostname)
    if decoded_host != hostname:
        report.add(
            "encoded-host",
            Severity.MEDIUM,
            "the host name is percent-encoded to hide its real value",
            sanitize(hostname, 120),
        )
    host = decoded_host.lower().strip(".")
    if parse_ip_host(host) is None and _HOST_CHARS.search(host):
        report.add(
            "odd-host-characters",
            Severity.LOW,
            "the host name contains unusual characters",
            sanitize(host, 120),
        )

    known = lookup_known(host, opts.index)
    report.extend(analyze_domain(host, opts))

    path_and_query = unquote(parts.path + " " + parts.query)
    lowered = (host + " " + path_and_query).lower()

    if scheme == "http" and not assumed_scheme:
        words = set(re.findall(r"[a-z][a-z\-]+", lowered)) & URL_SENSITIVE_WORDS
        if words:
            report.add(
                "no-tls-sensitive",
                Severity.MEDIUM,
                "unencrypted HTTP link to what looks like a login or payment page",
                "keywords: %s" % ", ".join(sorted(words)),
            )
        else:
            report.add("insecure-scheme", Severity.LOW, "uses unencrypted HTTP")

    sensitive = set(re.findall(r"[a-z][a-z\-]+", lowered)) & URL_SENSITIVE_WORDS
    if len(sensitive) >= 2:
        report.add(
            "sensitive-keywords",
            Severity.LOW,
            "contains several account/credential keywords",
            "keywords: %s" % ", ".join(sorted(sensitive)),
        )

    if original_length > 200:
        report.add(
            "long-url", Severity.LOW,
            "very long URL (%d characters)" % original_length,
        )

    try:
        params = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=100)
    except ValueError:
        params = []
    for key, value in params:
        value = value.strip()
        if key.lower() in REDIRECT_PARAMS and re.match(r"(?i)^(https?:)?//", value):
            try:
                target = urlsplit(value if value.lower().startswith("http") else "http:" + value)
                target_host = (target.hostname or "").lower()
            except ValueError:
                continue
            if target_host and _registered(target_host) != _registered(host):
                report.add(
                    "open-redirect-param",
                    Severity.MEDIUM,
                    "a query parameter sends the visitor on to a different site (%s)"
                    % sanitize(target_host, 100),
                    "%s=%s" % (sanitize(key, 30), sanitize(value, 120)),
                )
                break

    if _EMAIL_IN_URL.search(unquote(parts.query + "#" + parts.fragment)):
        report.add(
            "email-in-url",
            Severity.LOW,
            "an e-mail address is embedded in the link (victim pre-fill is common in credential phishing)",
        )

    if known is None:
        haystack = (parts.path + " " + parts.query).lower()
        for brand in opts.brands:
            hit = next((lb for lb in brand.labels if len(lb) >= 5 and lb in haystack), None)
            if hit:
                report.add(
                    "brand-in-path",
                    Severity.LOW,
                    "mentions %s in the path but is not hosted on its domains" % brand.name,
                    "host: %s" % sanitize(host, 100),
                )
                break

    if opts.online and known is None:
        from .online import online_findings

        report.extend(online_findings(host, opts))
    return report
