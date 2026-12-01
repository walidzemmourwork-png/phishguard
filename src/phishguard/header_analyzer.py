"""E-mail header analysis: spoofing, authentication results and routing."""

from __future__ import annotations

import dataclasses
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime
from typing import List, Optional, Tuple

from .brands import lookup_known
from .config import Options
from .data import FREE_MAIL_DOMAINS, URGENCY_PATTERNS
from .domain_analyzer import analyze_domain, skeleton_variants, split_host
from .models import Finding, Report, Severity
from .textutil import sanitize

_DOMAIN_OK = re.compile(r"^[\w.\-]+\.[\w\-]{2,}$", re.UNICODE)
_EMAIL_IN_TEXT = re.compile(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)", re.UNICODE)
_DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9\-]+\.)+[a-z]{2,})\b", re.IGNORECASE)
_SINGLETON_HEADERS = ("From", "Sender", "Reply-To", "To", "Subject", "Date", "Message-ID")

# Hostile input must not be able to make the regexes below run for long.
MAX_HEADER_CHARS = 10_000
MAX_DISPLAY_NAME_CHARS = 512
MAX_SUBJECT_CHARS = 1_000


def decode_value(value: object) -> str:
    """Decode RFC 2047 encoded words; never raise."""
    if value is None:
        return ""
    text = str(value)[:MAX_HEADER_CHARS]
    try:
        return str(make_header(decode_header(text)))
    except (HeaderParseError, UnicodeError, LookupError, ValueError):
        return text


def parse_address(value: object) -> Tuple[str, str, str]:
    """Return ``(display name, address, domain)`` of the first mailbox."""
    decoded = decode_value(value)
    try:
        addresses = getaddresses([decoded])
    except (TypeError, ValueError):
        addresses = []
    name, address = addresses[0] if addresses else ("", "")
    address = address.strip().strip("<>").lower()
    domain = address.rpartition("@")[2].strip().strip(".") if "@" in address else ""
    if not _DOMAIN_OK.match(domain):
        domain = ""
    return name.strip(), address, domain


def _registered(domain: str) -> str:
    return split_host(domain).registered


def _with_role(findings: List[Finding], role: str) -> List[Finding]:
    return [
        dataclasses.replace(f, message="%s domain: %s" % (role, f.message)) for f in findings
    ]


def _to_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _parse_date(value: str) -> Optional[datetime]:
    try:
        return _to_utc(parsedate_to_datetime(value))
    except (TypeError, ValueError, IndexError):
        return None


@dataclasses.dataclass
class HeaderInfo:
    from_domain: str = ""


# --------------------------------------------------------------------------
# Sender identity
# --------------------------------------------------------------------------


def _display_name_checks(
    name: str, domain: str, opts: Options, report: Report
) -> None:
    if not name:
        return
    name = name[:MAX_DISPLAY_NAME_CHARS]
    own = _registered(domain) if domain else ""
    for match in _EMAIL_IN_TEXT.finditer(name):
        shown = match.group(1).lower()
        if domain and _registered(shown) != own:
            report.add(
                "display-name-email-mismatch",
                Severity.HIGH,
                "the display name shows an address at %s but the mail comes from %s"
                % (sanitize(shown, 80), sanitize(domain, 80)),
                "display name: %s" % sanitize(name, 120),
            )
            break
    else:
        for match in _DOMAIN_IN_TEXT.finditer(name):
            shown = match.group(1).lower()
            if domain and _registered(shown) != own:
                report.add(
                    "display-name-domain-mismatch",
                    Severity.MEDIUM,
                    "the display name mentions %s but the mail comes from %s"
                    % (sanitize(shown, 80), sanitize(domain, 80)),
                    "display name: %s" % sanitize(name, 120),
                )
                break

    lowered = name.lower()
    words = re.findall(r"\w+", lowered, re.UNICODE)
    squashed = "".join(words)
    owner = lookup_known(domain, opts.index) if domain else None
    free_mail = bool(domain) and own in FREE_MAIL_DOMAINS
    reported = 0
    for brand in opts.brands:
        for label in brand.labels:
            if len(label) < 4:
                hit = label in words
            else:
                hit = (
                    label in words
                    or any(label in skeleton_variants(w) for w in words)
                    or (len(label) >= 6 and label in squashed)
                )
            if not hit:
                continue
            if owner is brand and not free_mail:
                break  # genuine sender for this brand
            report.add(
                "display-name-brand-mismatch",
                Severity.HIGH,
                "the display name impersonates %s but the mail comes from %s"
                % (brand.name, sanitize(domain or "an unknown domain", 80)),
                "display name: %s" % sanitize(name, 120),
            )
            reported += 1
            break
        if reported >= 2:
            break


def _sender_checks(msg: Message, opts: Options, report: Report) -> str:
    raw_from = msg.get("From")
    if raw_from is None:
        report.add("from-missing", Severity.MEDIUM, "the message has no From header")
        return ""
    name, address, domain = parse_address(raw_from)
    try:
        count = len(getaddresses([decode_value(raw_from)]))
    except (TypeError, ValueError):
        count = 1
    if count > 1:
        report.add(
            "multiple-from-addresses",
            Severity.MEDIUM,
            "the From header lists %d addresses" % count,
        )
    if not domain:
        report.add(
            "from-invalid",
            Severity.MEDIUM,
            "the From header has no valid sender domain",
            "From: %s" % sanitize(decode_value(raw_from), 120),
        )
        return ""

    report.extend(_with_role(analyze_domain(domain, opts), "sender"))
    _display_name_checks(name, domain, opts, report)

    reply_to = msg.get("Reply-To")
    if reply_to is not None:
        _, _, reply_domain = parse_address(reply_to)
        if reply_domain and _registered(reply_domain) != _registered(domain):
            reply_registered = _registered(reply_domain)
            free = reply_registered in FREE_MAIL_DOMAINS and _registered(domain) not in FREE_MAIL_DOMAINS
            report.add(
                "reply-to-mismatch",
                Severity.HIGH if free else Severity.MEDIUM,
                "replies go to %s, not to the sender's domain %s"
                % (sanitize(reply_domain, 80), sanitize(domain, 80)),
                "Reply-To: %s" % sanitize(decode_value(reply_to), 120),
            )
            report.extend(_with_role(analyze_domain(reply_domain, opts), "Reply-To"))

    return_path = msg.get("Return-Path")
    if return_path is not None:
        _, _, rp_domain = parse_address(return_path)
        if rp_domain and _registered(rp_domain) != _registered(domain):
            report.add(
                "return-path-mismatch",
                Severity.LOW,
                "the envelope sender (%s) differs from the From domain (%s)"
                % (sanitize(rp_domain, 80), sanitize(domain, 80)),
            )
            report.extend(_with_role(analyze_domain(rp_domain, opts), "Return-Path"))
    return domain


# --------------------------------------------------------------------------
# Authentication results (SPF / DKIM / DMARC)
# --------------------------------------------------------------------------


def _domain_of(value: str) -> str:
    value = value.strip().strip("<>;").lower()
    return value.rpartition("@")[2] if "@" in value else value


def _authentication_checks(msg: Message, from_domain: str, report: Report) -> None:
    headers = msg.get_all("Authentication-Results") or []
    spf = dmarc = None
    dkim: List[str] = []
    mailfrom = dkim_d = ""
    if headers:
        # Only the topmost header was added by the receiving server; lower ones
        # can be forged by the sender.
        text = decode_value(headers[0])
        for mech, result in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", text, re.I):
            mech, result = mech.lower(), result.lower()
            if mech == "spf" and spf is None:
                spf = result
            elif mech == "dkim":
                dkim.append(result)
            elif mech == "dmarc" and dmarc is None:
                dmarc = result
        m = re.search(r"smtp\.mailfrom\s*=\s*([^\s;]+)", text, re.I)
        mailfrom = _domain_of(m.group(1)) if m else ""
        m = re.search(r"header\.d\s*=\s*([^\s;]+)", text, re.I)
        dkim_d = _domain_of(m.group(1)) if m else ""
    if spf is None:
        received_spf = msg.get("Received-SPF")
        if received_spf:
            m = re.match(
                r"\s*(pass|fail|softfail|neutral|none|permerror|temperror)",
                decode_value(received_spf), re.I,
            )
            if m:
                spf = m.group(1).lower()

    if not headers and spf is None:
        report.add(
            "auth-results-missing",
            Severity.LOW,
            "no SPF/DKIM/DMARC results are present, so the sender cannot be verified",
        )
        return

    if spf == "fail":
        report.add("spf-fail", Severity.MEDIUM, "SPF failed: the sending server is not authorised for the domain")
    elif spf == "softfail":
        report.add("spf-softfail", Severity.LOW, "SPF soft-failed: the sending server is probably not authorised")
    elif spf in ("none", "neutral", "permerror", "temperror"):
        report.add("spf-inconclusive", Severity.LOW, "SPF gave no usable result (%s)" % spf)

    dkim_result = "pass" if "pass" in dkim else (dkim[0] if dkim else None)
    if dkim_result == "fail":
        report.add("dkim-fail", Severity.MEDIUM, "the DKIM signature is invalid")
    elif dkim_result in ("none", "neutral", "policy", "permerror", "temperror"):
        report.add("dkim-inconclusive", Severity.LOW, "DKIM gave no usable result (%s)" % dkim_result)

    if dmarc == "fail":
        report.add("dmarc-fail", Severity.HIGH, "DMARC failed: the message is not aligned with the From domain")
    elif dmarc in ("none", "bestguesspass", "permerror", "temperror"):
        report.add("dmarc-inconclusive", Severity.LOW, "DMARC gave no usable result (%s)" % dmarc)

    if from_domain and dmarc != "pass":
        own = _registered(from_domain)
        if spf == "pass" and mailfrom and _registered(mailfrom) != own:
            report.add(
                "spf-misaligned",
                Severity.LOW,
                "SPF passes for %s, which is not the From domain" % sanitize(mailfrom, 80),
            )
        if dkim_result == "pass" and dkim_d and _registered(dkim_d) != own:
            report.add(
                "dkim-misaligned",
                Severity.LOW,
                "the DKIM signature belongs to %s, not to the From domain" % sanitize(dkim_d, 80),
            )


# --------------------------------------------------------------------------
# Routing and timestamps
# --------------------------------------------------------------------------

_IPV4 = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
_IPV6 = re.compile(r"\[IPv6:([0-9a-fA-F:.]+)\]")


def _routing_checks(msg: Message, report: Report) -> None:
    received = [decode_value(v) for v in (msg.get_all("Received") or [])]

    for header in reversed(received):  # oldest hop first
        found = None
        for text in _IPV4.findall(header) + _IPV6.findall(header):
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            if address.is_global:
                found = address
                break
        if found is not None:
            report.add(
                "origin-ip",
                Severity.INFO,
                "earliest public hop in the Received chain: %s (look it up in a reputation service)"
                % found,
            )
            break

    times = []
    for header in received:
        _, _, stamp = header.rpartition(";")
        parsed = _parse_date(stamp.strip()) if stamp.strip() else None
        if parsed is not None:
            times.append(parsed)
    for newer, older in zip(times, times[1:]):
        if newer < older - timedelta(minutes=5):
            report.add(
                "received-out-of-order",
                Severity.LOW,
                "the Received timestamps run backwards, which suggests forged or tampered headers",
            )
            break

    date_value = msg.get("Date")
    if date_value is None:
        report.add("date-missing", Severity.LOW, "the message has no Date header")
    else:
        sent = _parse_date(decode_value(date_value))
        if sent is None:
            report.add(
                "date-invalid", Severity.LOW, "the Date header cannot be parsed",
                sanitize(decode_value(date_value), 80),
            )
        elif times and abs(times[0] - sent) > timedelta(days=2):
            report.add(
                "date-skew",
                Severity.LOW,
                "the Date header differs from the delivery time by more than two days",
                "Date: %s" % sanitize(decode_value(date_value), 80),
            )

    if msg.get("Message-ID") is None:
        report.add("message-id-missing", Severity.LOW, "the message has no Message-ID")


# --------------------------------------------------------------------------
# Subject and structure
# --------------------------------------------------------------------------


def _subject_checks(msg: Message, report: Report) -> None:
    subject = decode_value(msg.get("Subject")).strip()[:MAX_SUBJECT_CHARS]
    if not subject:
        return
    lowered = subject.lower()
    hits = [p for p in URGENCY_PATTERNS if re.search(p, lowered)]
    if len(hits) >= 2:
        report.add(
            "urgent-subject", Severity.MEDIUM,
            "the subject uses several pressure phrases", sanitize(subject, 120),
        )
    elif hits:
        report.add(
            "urgent-subject", Severity.LOW,
            "the subject uses pressure language", sanitize(subject, 120),
        )
    letters = [c for c in subject if c.isalpha()]
    if len(letters) >= 8 and sum(c.isupper() for c in letters) / len(letters) > 0.7:
        report.add("shouting-subject", Severity.LOW, "the subject is written in capitals", sanitize(subject, 120))
    if re.match(r"(?i)^\s*(re|fw|fwd|rv)\s*:", subject) and not (
        msg.get("In-Reply-To") or msg.get("References")
    ):
        report.add(
            "fake-reply-subject",
            Severity.LOW,
            "the subject pretends to be part of a thread, but the message is not a reply",
            sanitize(subject, 120),
        )


def _duplicate_checks(msg: Message, report: Report) -> None:
    for name in _SINGLETON_HEADERS:
        count = len(msg.get_all(name) or [])
        if count > 1:
            if name == "From":
                report.add(
                    "duplicate-from",
                    Severity.HIGH,
                    "the message has %d From headers, a known spoofing trick" % count,
                )
            else:
                report.add(
                    "duplicate-header",
                    Severity.MEDIUM,
                    "the %s header appears %d times" % (name, count),
                )


def analyze_message_headers(msg: Message, opts: Options, report: Report) -> HeaderInfo:
    """Run every header check, adding findings to ``report``."""
    _duplicate_checks(msg, report)
    from_domain = _sender_checks(msg, opts, report)
    _authentication_checks(msg, from_domain, report)
    _routing_checks(msg, report)
    _subject_checks(msg, report)
    if opts.online and from_domain and lookup_known(from_domain, opts.index) is None:
        from .online import online_findings

        report.extend(_with_role(online_findings(from_domain, opts), "sender"))
    return HeaderInfo(from_domain=from_domain)
