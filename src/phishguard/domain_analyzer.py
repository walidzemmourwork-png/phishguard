"""Domain-level analysis: look-alikes, IDN tricks and other host heuristics."""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import FrozenSet, List, Optional, Set, Tuple

from .brands import EXACT_ONLY_LABELS, Brand, lookup_known
from .config import Options
from .data import (
    COMBO_KEYWORDS,
    MULTI_LABEL_SUFFIXES,
    SHARED_HOSTING,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)
from .models import Finding, Report, Severity
from .textutil import sanitize

# --------------------------------------------------------------------------
# Host splitting
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class HostParts:
    host: str
    subdomain: str
    label: str
    suffix: str
    shared: bool

    @property
    def registered(self) -> str:
        return "%s.%s" % (self.label, self.suffix) if self.suffix else self.label


def split_host(host: str) -> HostParts:
    """Split ``host`` into sub-domain, registrable label and public suffix."""
    host = host.lower().strip(".")
    labels = host.split(".")
    for n in (4, 3, 2):
        if len(labels) <= n:
            continue
        suffix = ".".join(labels[-n:])
        shared = suffix in SHARED_HOSTING
        if shared or suffix in MULTI_LABEL_SUFFIXES:
            return HostParts(host, ".".join(labels[: -n - 1]), labels[-n - 1], suffix, shared)
    if len(labels) == 1:
        return HostParts(host, "", labels[0], "", False)
    return HostParts(host, ".".join(labels[:-2]), labels[-2], labels[-1], False)


# --------------------------------------------------------------------------
# IDN / confusables
# --------------------------------------------------------------------------


def to_unicode(host: str) -> str:
    """Decode punycode labels (``xn--``) to Unicode; leave bad ones untouched."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                label = label
        out.append(label)
    return ".".join(out)


def to_ascii(host: str) -> str:
    out = []
    for label in host.split("."):
        if label and not label.isascii():
            try:
                label = "xn--" + label.encode("punycode").decode("ascii")
            except UnicodeError:
                pass
        out.append(label)
    return ".".join(out)


# Non-ASCII characters that are visually (near-)identical to ASCII letters.
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i",
    "ј": "j", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "ѵ": "v",
    # Greek
    "α": "a", "γ": "y", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "η": "n", "μ": "u",
    # Latin look-alikes
    "ı": "i", "ɩ": "i", "ɑ": "a", "ɡ": "g", "ɢ": "g", "ʜ": "h", "ɪ": "i",
    "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ꜱ": "s",
    "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ᴢ": "z", "ƒ": "f", "ø": "o",
    "đ": "d", "ł": "l", "ħ": "h", "ŧ": "t", "ǀ": "l",
}

# ASCII digits and letter pairs that imitate other letters.
_DIGIT_SUBS = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t"}
_PAIR_SUBS = (("rn", "m"), ("vv", "w"), ("cl", "d"))

_MAX_VARIANTS = 32


@lru_cache(maxsize=8192)
def skeleton_variants(label: str) -> FrozenSet[str]:
    """Every plausible ASCII reading of ``label`` (homoglyphs, 0/o, rn/m...)."""
    text = unicodedata.normalize("NFKD", label.lower())
    text = "".join(
        _CONFUSABLES.get(ch, ch) for ch in text if not unicodedata.combining(ch)
    )
    bases = {text}
    # "1" can be an "l" or an "i".
    if "1" in text:
        bases = {text.replace("1", "l"), text.replace("1", "i")}
    variants: Set[str] = set()
    for base in bases:
        base = "".join(_DIGIT_SUBS.get(ch, ch) for ch in base)
        variants.add(base)
    for base in list(variants):
        for old, new in _PAIR_SUBS:
            if old in base:
                variants.add(base.replace(old, new))
    for base in list(variants):
        if "-" in base:
            variants.add(base.replace("-", ""))
    if len(variants) > _MAX_VARIANTS:
        variants = set(sorted(variants)[:_MAX_VARIANTS])
    return frozenset(variants)


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent swaps)."""
    if a == b:
        return 0
    rows = len(a) + 1
    cols = len(b) + 1
    d = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        d[i][0] = i
    for j in range(cols):
        d[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _script(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    for script in (
        "LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC",
        "DEVANAGARI", "THAI", "HANGUL", "HIRAGANA", "KATAKANA", "CJK", "GEORGIAN",
    ):
        if name.startswith(script):
            return script
    return name.split()[0]


# --------------------------------------------------------------------------
# IP literals
# --------------------------------------------------------------------------


def parse_ip_host(host: str) -> Optional[Tuple[ipaddress._BaseAddress, bool]]:
    """Parse ``host`` as an IP address the way browsers do.

    Returns ``(address, obfuscated)`` or ``None``. ``obfuscated`` is true for
    forms such as ``0x7f.1``, ``0177.0.0.1`` or ``3232235777``.
    """
    try:
        return ipaddress.ip_address(host), False
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        if not part:
            return None
        if re.fullmatch(r"0[xX][0-9a-fA-F]*", part):
            number = int(part, 16) if len(part) > 2 else 0
        elif re.fullmatch(r"0[0-7]+", part):
            number = int(part, 8)
        elif re.fullmatch(r"[0-9]+", part):
            number = int(part)
        else:
            return None
        numbers.append(number)
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = 0
    for n in numbers[:-1]:
        value = (value << 8) | n
    value = (value << (8 * (5 - len(numbers)))) | numbers[-1]
    return ipaddress.IPv4Address(value), True


# --------------------------------------------------------------------------
# Brand look-alike matching
# --------------------------------------------------------------------------

_LabelMatch = Tuple[str, Severity, str]


def _reads_as(text: str, brand_label: str) -> bool:
    """Can ``text`` be read as ``brand_label`` (and is not it)? Compares the
    ASCII readings of both, so brand names containing digits ("1password")
    are covered too."""
    if text == brand_label:
        return False
    return bool(skeleton_variants(text) & (skeleton_variants(brand_label) | {brand_label}))


def _match_label(label: str, brand_label: str, shared: bool) -> Optional[_LabelMatch]:
    """How does ``label`` imitate ``brand_label``? ``None`` if it does not."""
    if label == brand_label:
        return (
            "lookalike-same-name",
            Severity.HIGH if shared else Severity.MEDIUM,
            "uses the brand name '%s' on a domain that is not one of its known domains"
            % brand_label,
        )
    if _reads_as(label, brand_label):
        return (
            "lookalike-homoglyph",
            Severity.HIGH,
            "'%s' reads as '%s' (look-alike characters)" % (label, brand_label),
        )
    if (
        len(brand_label) >= 6
        and len(label) >= 5
        and abs(len(label) - len(brand_label)) <= 2
        and brand_label not in EXACT_ONLY_LABELS
    ):
        distance = osa_distance(label, brand_label)
        if distance == 1:
            return (
                "lookalike-typosquat",
                Severity.HIGH,
                "'%s' is one edit away from '%s' (typosquatting)" % (label, brand_label),
            )
        if distance == 2 and len(brand_label) >= 9:
            return (
                "lookalike-typosquat",
                Severity.MEDIUM,
                "'%s' is two edits away from '%s' (typosquatting)" % (label, brand_label),
            )
    tokens = [t for t in re.split(r"[-_]", label) if t]
    if len(tokens) > 1:
        for token in tokens:
            if token == brand_label or _reads_as(token, brand_label):
                others = [t for t in tokens if t != token]
                severity = (
                    Severity.HIGH
                    if any(o in COMBO_KEYWORDS for o in others)
                    else Severity.MEDIUM
                )
                return (
                    "lookalike-combosquat",
                    severity,
                    "combines the brand name '%s' with extra words ('%s')"
                    % (brand_label, label),
                )
    if len(brand_label) >= 4 and brand_label in label:
        if label.startswith(brand_label):
            remainder = label[len(brand_label):]
        elif label.endswith(brand_label):
            remainder = label[: -len(brand_label)]
        else:
            remainder = ""
        if remainder and remainder in COMBO_KEYWORDS:
            return (
                "lookalike-combosquat",
                Severity.HIGH,
                "combines the brand name '%s' with '%s'" % (brand_label, remainder),
            )
        if remainder and len(brand_label) >= 6:
            return (
                "lookalike-contains-brand",
                Severity.LOW,
                "contains the brand name '%s' inside '%s'" % (brand_label, label),
            )
    return None


def _brand_findings(parts: HostParts, opts: Options) -> List[Finding]:
    best: List[Tuple[Severity, Brand, _LabelMatch]] = []
    for brand in opts.brands:
        top: Optional[_LabelMatch] = None
        for brand_label in brand.labels:
            match = _match_label(parts.label, brand_label, parts.shared)
            if match and (top is None or match[1] > top[1]):
                top = match
        if top:
            best.append((top[1], brand, top))
    best.sort(key=lambda item: -item[0])
    findings = []
    for severity, brand, (rule, _, text) in best[:2]:
        findings.append(
            Finding(
                rule,
                severity,
                "imitates %s: %s" % (brand.name, text),
                "registered domain: %s" % parts.registered,
            )
        )
    return findings


def _subdomain_brand_findings(parts: HostParts, opts: Options) -> List[Finding]:
    if not parts.subdomain:
        return []
    sub = parts.subdomain
    tokens = set(re.split(r"[.\-_]", sub))
    findings = []
    for brand in opts.brands:
        for brand_label in brand.labels:
            # Short names only count as whole words ("ups" is inside "groups").
            hit = brand_label in tokens if len(brand_label) < 6 else brand_label in sub
            if hit:
                findings.append(
                    Finding(
                        "brand-in-subdomain",
                        Severity.HIGH,
                        "mentions %s ('%s') in the sub-domain, but the real domain is %s"
                        % (brand.name, brand_label, parts.registered),
                        "host: %s" % parts.host,
                    )
                )
                break
        if len(findings) >= 2:
            break
    return findings


# --------------------------------------------------------------------------
# Generic host heuristics
# --------------------------------------------------------------------------

_VOWELS = set("aeiou")


def _longest_consonant_run(text: str) -> int:
    best = run = 0
    for ch in text:
        if ch.isalpha() and ch.isascii() and ch not in _VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def _ip_findings(host: str) -> Optional[List[Finding]]:
    parsed = parse_ip_host(host)
    if parsed is None:
        return None
    address, obfuscated = parsed
    note = ""
    if not address.is_global:
        note = " (a non-public address)"
    if obfuscated:
        return [
            Finding(
                "ip-host-obfuscated",
                Severity.HIGH,
                "uses an obfuscated IP address that resolves to %s%s" % (address, note),
                "host: %s" % sanitize(host, 80),
            )
        ]
    severity = Severity.MEDIUM if address.version == 6 else Severity.HIGH
    return [
        Finding(
            "ip-host",
            severity,
            "uses a raw IP address (%s)%s instead of a domain name" % (address, note),
            "host: %s" % sanitize(host, 80),
        )
    ]


def analyze_domain(host: str, opts: Options) -> List[Finding]:
    """Return domain-level findings for ``host`` (no network access)."""
    host = host.strip().strip(".").lower()
    if not host:
        return []
    ip = _ip_findings(host)
    if ip is not None:
        return ip

    uni = to_unicode(host)
    parts = split_host(uni)
    # Known genuine domains are trusted, except where anyone can create a
    # sub-domain (e.g. a bucket under s3.amazonaws.com).
    if not parts.shared and lookup_known(uni, opts.index) is not None:
        return []

    findings: List[Finding] = []

    labels = uni.split(".")
    has_punycode = any(lb.startswith("xn--") for lb in host.split("."))
    if has_punycode or not uni.isascii():
        if has_punycode:
            message = "internationalised domain name (punycode) that decodes to '%s'" % (
                sanitize(uni, 120)
            )
        else:
            message = "internationalised domain name containing non-ASCII characters"
        findings.append(
            Finding("idn-domain", Severity.MEDIUM, message, "host: %s" % sanitize(host, 120))
        )
    for lb in labels:
        scripts = {_script(ch) for ch in lb if ch.isalpha()}
        if len(scripts) > 1:
            findings.append(
                Finding(
                    "idn-mixed-script",
                    Severity.HIGH,
                    "a single label mixes writing systems (%s), a classic homograph trick"
                    % ", ".join(sorted(scripts)),
                    "label: %s" % sanitize(lb, 80),
                )
            )
            break

    findings.extend(_brand_findings(parts, opts))
    findings.extend(_subdomain_brand_findings(parts, opts))

    tld = parts.suffix.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        findings.append(
            Finding(
                "suspicious-tld",
                Severity.LOW,
                "the .%s top-level domain is frequently abused" % tld,
                "host: %s" % sanitize(host, 120),
            )
        )
    if parts.shared:
        findings.append(
            Finding(
                "shared-hosting",
                Severity.LOW,
                "hosted on a free/shared service (%s) where anyone can create a site"
                % parts.suffix,
                "host: %s" % sanitize(host, 120),
            )
        )
    if parts.registered in URL_SHORTENERS:
        findings.append(
            Finding(
                "url-shortener",
                Severity.MEDIUM,
                "URL shortener (%s) hides the real destination" % parts.registered,
            )
        )

    sub_labels = [s for s in parts.subdomain.split(".") if s]
    if len(sub_labels) >= 6:
        findings.append(
            Finding("many-subdomains", Severity.MEDIUM,
                    "unusually deep host name (%d sub-domain levels)" % len(sub_labels),
                    "host: %s" % sanitize(host, 120))
        )
    elif len(sub_labels) >= 4:
        findings.append(
            Finding("many-subdomains", Severity.LOW,
                    "deep host name (%d sub-domain levels)" % len(sub_labels),
                    "host: %s" % sanitize(host, 120))
        )

    label = parts.label
    if label.count("-") >= 3:
        findings.append(
            Finding("many-hyphens", Severity.LOW,
                    "domain name contains many hyphens", "label: %s" % sanitize(label, 80))
        )
    digits = sum(ch.isdigit() for ch in label)
    letters = sum(ch.isalpha() for ch in label)
    if len(label) >= 8 and digits / len(label) >= 0.5:
        findings.append(
            Finding("numeric-domain", Severity.LOW,
                    "domain name is mostly digits", "label: %s" % sanitize(label, 80))
        )
    elif len(label) >= 12 and "-" not in label and (
        _longest_consonant_run(label) >= 6 or (digits >= 4 and letters >= 4)
    ):
        findings.append(
            Finding("random-looking-domain", Severity.LOW,
                    "long domain name that looks randomly generated",
                    "label: %s" % sanitize(label, 80))
        )
    return findings


def analyze_domain_report(target: str, opts: Options) -> Report:
    """Full report for the ``domain`` command (offline plus optional online)."""
    from .online import online_findings  # local import: keeps offline path light
    from .textutil import refang

    host = refang(target).strip().strip(".").lower()
    # Accept "user@host" / full URLs pasted by mistake: keep the host only.
    host = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", host)
    host = host.split("/")[0].split("?")[0].split("#")[0].rsplit("@", 1)[-1]
    report = Report("domain", sanitize(target, 200))
    report.extend(analyze_domain(host, opts))
    if opts.online and host and (
        split_host(to_unicode(host)).shared or lookup_known(to_unicode(host), opts.index) is None
    ):
        report.extend(online_findings(host, opts))
    return report
