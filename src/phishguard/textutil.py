"""Helpers for handling untrusted text safely."""

from __future__ import annotations

import re
import unicodedata

# Characters that must never reach a terminal untouched: control characters
# (ANSI escapes), format characters (bidi overrides such as U+202E, zero-width
# joiners), surrogates, private use, unassigned code points and line/paragraph
# separators.
_UNSAFE_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}

_INVISIBLE = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)


def has_unsafe_chars(value: str) -> bool:
    return any(unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in value)


def sanitize(value: object, limit: int = 300) -> str:
    """Return ``value`` as a single printable line, escaping dangerous chars."""
    text = str(value)
    out = []
    for ch in text:
        if ch in "\r\n\t":
            out.append(" ")
        elif unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            code = ord(ch)
            out.append("\\u%04x" % code if code <= 0xFFFF else "\\U%08x" % code)
        else:
            out.append(ch)
    result = "".join(out)
    if len(result) > limit:
        result = result[: limit - 3] + "..."
    return result


def refang(value: str) -> str:
    """Undo the usual "defanging" (hxxp, [.]) analysts apply to indicators."""
    text = value.strip().translate(_INVISIBLE).strip("<>\"' ")
    text = re.sub(r"^hxxp", "http", text, flags=re.IGNORECASE)
    for fanged, plain in (
        ("[://]", "://"),
        ("[:]", ":"),
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[dot]", "."),
        ("[@]", "@"),
        ("[at]", "@"),
    ):
        text = text.replace(fanged, plain)
    return text


_URL_IN_TEXT = re.compile(r"\bhttps?://[^\s/?#]+", re.IGNORECASE)


def defang(value: str) -> str:
    """Make every URL in ``value`` non-clickable (hxxp://host[.]tld)."""

    def _one(match: re.Match[str]) -> str:
        text = match.group(0)
        scheme, _, host = text.partition("://")
        scheme = re.sub(r"(?i)^htt", lambda m: m.group(0)[0] + "xx", scheme)
        return scheme + "://" + host.replace(".", "[.]")

    return _URL_IN_TEXT.sub(_one, value)
