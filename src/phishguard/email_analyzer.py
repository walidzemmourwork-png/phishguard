"""Whole-message analysis: headers, body, links and attachments."""

from __future__ import annotations

import email
import hashlib
import re
from email.message import Message
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit

from .config import Options
from .data import (
    ARCHIVE_EXTENSIONS,
    CREDENTIAL_PHRASES,
    EXECUTABLE_EXTENSIONS,
    RISKY_EXTENSIONS,
    TRACKER_DOMAINS,
    URGENCY_PATTERNS,
)
from .domain_analyzer import split_host
from .header_analyzer import analyze_message_headers, decode_value
from .models import Report, Severity
from .textutil import has_unsafe_chars, refang, sanitize
from .url_analyzer import analyze_url

_TOO_DEEP_MESSAGE = (
    "the MIME structure is nested too deeply to analyse fully, a way to evade scanners"
)
MAX_PARTS = 500
MAX_PART_BYTES = 5 * 1024 * 1024
MAX_TEXT_CHARS = 400_000

# A URL body may contain defanged dots ("[.]") even though "]" normally ends a URL.
_URL_BODY = r"(?:\[\.\]|\(\.\)|[^\s<>\"'\)\]])+"
_PLAIN_URL = re.compile(r"(?i)\b(?:https?|hxxps?)://" + _URL_BODY + r"|\bwww\." + _URL_BODY)
_TEXT_LOOKS_LIKE_URL = re.compile(
    r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,24})(?:[/:?#]\S*)?$"
)
_FILE_EXTENSIONS = {
    "html", "htm", "php", "asp", "aspx", "pdf", "jpg", "jpeg", "png", "gif", "txt",
    "js", "css", "doc", "docx", "xls", "xlsx", "zip", "csv", "json", "xml",
}
_DOUBLE_EXTENSION = re.compile(
    r"(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv)\s*\.(exe|scr|js|vbs|bat|cmd|com|lnk|jar|hta|ps1|msi|pif)$"
)


class _HtmlCollector(HTMLParser):
    """Collects links, forms and visible text from an HTML body."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: List[Tuple[str, str]] = []
        self.form_actions: List[str] = []
        self.hrefs: List[str] = []
        self.password_inputs = 0
        self.scripts = 0
        self.iframes = 0
        self.meta_refresh: List[str] = []
        self.text: List[str] = []
        self._anchor_href: Optional[str] = None
        self._anchor_text: List[str] = []
        self._hidden_depth = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        values = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style"):
            self._hidden_depth += 1
            if tag == "script":
                self.scripts += 1
        elif tag == "a" and values.get("href"):
            if len(self.anchors) < 1000:
                self._anchor_href = values["href"]
                self._anchor_text = []
        elif tag == "form" and values.get("action"):
            self.form_actions.append(values["action"])
        elif tag == "input" and values.get("type", "").lower() == "password":
            self.password_inputs += 1
        elif tag in ("iframe", "frame"):
            self.iframes += 1
            if values.get("src"):
                self.hrefs.append(values["src"])
        elif tag == "meta" and values.get("http-equiv", "").lower() == "refresh":
            match = re.search(r"url\s*=\s*['\"]?([^'\";]+)", values.get("content", ""), re.I)
            if match:
                self.meta_refresh.append(match.group(1).strip())
        elif tag == "area" and values.get("href"):
            self.hrefs.append(values["href"])

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._hidden_depth:
            self._hidden_depth -= 1
        elif tag == "a" and self._anchor_href is not None:
            self.anchors.append((self._anchor_href, " ".join("".join(self._anchor_text).split())))
            self._anchor_href = None
            self._anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._hidden_depth:
            return
        self.text.append(data)
        if self._anchor_href is not None:
            self._anchor_text.append(data)


def _decode_part(part: Message, notes: List[str]) -> str:
    payload = part.get_payload(decode=True)
    if not isinstance(payload, (bytes, bytearray)):
        return ""
    if len(payload) > MAX_PART_BYTES:
        notes.append("a message part larger than %d MB was truncated" % (MAX_PART_BYTES // 1048576))
        payload = payload[:MAX_PART_BYTES]
    charset = part.get_content_charset() or "utf-8"
    try:
        return bytes(payload).decode(charset, "replace")
    except (LookupError, ValueError):
        return bytes(payload).decode("utf-8", "replace")


def _attachment_findings(part: Message, filename: str, report: Report) -> None:
    name = decode_value(filename).strip()
    payload = part.get_payload(decode=True)
    data = bytes(payload) if isinstance(payload, (bytes, bytearray)) else b""
    shown = sanitize(name, 120)
    digest = hashlib.sha256(data).hexdigest()
    report.add(
        "attachment-info",
        Severity.INFO,
        "attachment '%s' (%d bytes)" % (shown, len(data)),
        "sha256: %s" % digest,
    )
    if has_unsafe_chars(name):
        report.add(
            "attachment-hidden-characters",
            Severity.HIGH,
            "the attachment name contains invisible or direction-changing characters",
            shown,
        )
    extension = name.lower().rsplit(".", 1)[-1].strip() if "." in name else ""
    if _DOUBLE_EXTENSION.search(name):
        report.add(
            "attachment-double-extension",
            Severity.HIGH,
            "the attachment hides an executable behind a document extension",
            shown,
        )
    elif extension in EXECUTABLE_EXTENSIONS:
        report.add(
            "attachment-executable", Severity.HIGH,
            "the attachment is an executable or script (.%s)" % extension, shown,
        )
    elif extension in RISKY_EXTENSIONS:
        report.add(
            "attachment-risky-type", Severity.MEDIUM,
            "the attachment type (.%s) is commonly used to deliver phishing or malware" % extension,
            shown,
        )
    elif extension in ARCHIVE_EXTENSIONS:
        report.add(
            "attachment-archive", Severity.LOW,
            "the attachment is an archive (.%s); inspect its contents before opening" % extension,
            shown,
        )


def _text_host(text: str) -> Optional[str]:
    text = text.strip()
    if len(text) > 300:  # not a URL-like label; also bounds regex work
        return None
    match = _TEXT_LOOKS_LIKE_URL.match(text)
    if not match:
        return None
    host = match.group(1).lower()
    if host.rsplit(".", 1)[-1] in _FILE_EXTENSIONS:
        return None
    return host


def _link_text_mismatch(href: str, text: str, report: Report) -> None:
    shown = _text_host(text)
    if not shown:
        return
    try:
        target = urlsplit(refang(href) if "://" in href else "http://" + href.lstrip("/"))
        real = (target.hostname or "").lower()
    except ValueError:
        return
    if not real:
        return
    shown_reg, real_reg = split_host(shown).registered, split_host(real).registered
    if shown_reg == real_reg:
        return
    evidence = "text '%s' -> %s" % (sanitize(text, 80), sanitize(href, 120))
    if real_reg in TRACKER_DOMAINS:
        report.add(
            "link-tracker", Severity.LOW,
            "the link text shows %s but goes through the tracking service %s" % (shown_reg, real_reg),
            evidence,
        )
    else:
        report.add(
            "link-text-mismatch", Severity.HIGH,
            "the link text shows %s but the link goes to %s" % (shown_reg, real_reg),
            evidence,
        )


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:!?")


def analyze_message(msg: Message, opts: Options, name: str = "email") -> Report:
    """Analyse a parsed message."""
    report = Report("email", sanitize(name, 200))
    analyze_message_headers(msg, opts, report)

    plain: List[str] = []
    html_parts: List[_HtmlCollector] = []
    urls: Dict[str, None] = {}
    seen_parts = 0

    try:
        for part in msg.walk():
            seen_parts += 1
            if seen_parts > MAX_PARTS:
                report.notes.append("only the first %d MIME parts were analysed" % MAX_PARTS)
                break
            if part.is_multipart():
                continue
            filename = part.get_filename()
            disposition = part.get_content_disposition()
            content_type = part.get_content_type()
            if filename or disposition == "attachment":
                _attachment_findings(part, filename or "(unnamed)", report)
            elif content_type == "text/plain":
                plain.append(_decode_part(part, report.notes)[:MAX_TEXT_CHARS])
            elif content_type == "text/html":
                collector = _HtmlCollector()
                try:
                    collector.feed(_decode_part(part, report.notes)[:MAX_TEXT_CHARS])
                    collector.close()
                except Exception:  # noqa: BLE001 - HTMLParser must never abort the analysis
                    report.notes.append("an HTML part could not be fully parsed")
                html_parts.append(collector)
    except RecursionError:
        report.add("mime-too-deep", Severity.MEDIUM, _TOO_DEEP_MESSAGE)

    body_text = [t for t in plain]
    for collector in html_parts:
        body_text.append(" ".join(collector.text))
        for href, text in collector.anchors:
            href = href.strip()
            if not href or href.startswith("#") or re.match(r"(?i)^(mailto|tel|cid):", href):
                continue
            urls.setdefault(href)
            _link_text_mismatch(href, text, report)
        for target in collector.hrefs + collector.form_actions + collector.meta_refresh:
            target = target.strip()
            if target and not target.startswith("#") and not re.match(r"(?i)^(mailto|tel|cid):", target):
                urls.setdefault(target)
        if collector.password_inputs:
            report.add(
                "html-password-form", Severity.HIGH,
                "the message body contains a password field (credential harvesting form)",
            )
        elif collector.form_actions:
            report.add(
                "html-form", Severity.MEDIUM,
                "the message body contains a form; legitimate mail rarely does",
            )
        if collector.scripts:
            report.add(
                "html-script", Severity.MEDIUM,
                "the message body contains JavaScript; legitimate mail rarely does",
            )
        if collector.iframes:
            report.add("html-iframe", Severity.MEDIUM, "the message body embeds a frame")
        if collector.meta_refresh:
            report.add(
                "html-meta-refresh", Severity.MEDIUM,
                "the message body redirects the reader automatically",
            )

    combined = "\n".join(body_text)[:MAX_TEXT_CHARS]
    for match in _PLAIN_URL.finditer(combined):
        urls.setdefault(_clean_url(match.group(0)))

    lowered = combined.lower()
    credential_hits = {p for p in CREDENTIAL_PHRASES if re.search(p, lowered)}
    urgency_hits = {p for p in URGENCY_PATTERNS if re.search(p, lowered)}
    if credential_hits and urgency_hits:
        report.add(
            "social-engineering-language", Severity.MEDIUM,
            "the text pressures the reader and asks for credentials or personal data",
        )
    elif credential_hits:
        report.add(
            "credential-request", Severity.LOW,
            "the text asks the reader to confirm or enter credentials or personal data",
        )
    elif len(urgency_hits) >= 3:
        report.add("urgent-language", Severity.LOW, "the text relies on urgency and pressure")

    ordered = list(urls)
    if len(ordered) > opts.max_urls:
        report.notes.append(
            "%d links found; only the first %d were analysed" % (len(ordered), opts.max_urls)
        )
        ordered = ordered[: opts.max_urls]
    children = [analyze_url(u, opts) for u in ordered]
    children.sort(key=lambda r: -r.score)
    report.children.extend(children)
    return report


def _parse(data: Union[bytes, str]) -> Message:
    if isinstance(data, str):
        return email.message_from_string(data)
    return email.message_from_bytes(data)


def analyze_email(data: Union[bytes, str], opts: Options, name: str = "email") -> Report:
    """Analyse a raw RFC 5322 message (the contents of an ``.eml`` file)."""
    try:
        msg = _parse(data)
    except RecursionError:
        report = Report("email", sanitize(name, 200))
        report.add("mime-too-deep", Severity.MEDIUM, _TOO_DEEP_MESSAGE)
        return report
    return analyze_message(msg, opts, name)


def analyze_headers(data: Union[bytes, str], opts: Options, name: str = "headers") -> Report:
    """Analyse only a block of raw headers (no body)."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    msg = email.message_from_bytes(data.rstrip() + b"\n\n")
    report = Report("headers", sanitize(name, 200))
    analyze_message_headers(msg, opts, report)
    return report
