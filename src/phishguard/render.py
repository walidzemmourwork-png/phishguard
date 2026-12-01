"""Text and JSON output."""

from __future__ import annotations

import json
from typing import Iterable, List

from ._version import __version__
from .models import Finding, Report, Severity, Verdict
from .textutil import defang, sanitize

SCHEMA_VERSION = 1

_COLORS = {
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_VERDICT_COLORS = {
    Verdict.LIKELY_PHISHING: "\033[1;31m",
    Verdict.SUSPICIOUS: "\033[1;33m",
    Verdict.LOW_RISK: "\033[1;32m",
}
_RESET = "\033[0m"

_VERDICT_TEXT = {
    Verdict.LIKELY_PHISHING: "LIKELY PHISHING",
    Verdict.SUSPICIOUS: "SUSPICIOUS",
    Verdict.LOW_RISK: "LOW RISK",
}

DISCLAIMER = (
    "Heuristic result: 'low risk' does not mean safe, and a high score is a "
    "reason to investigate, not proof."
)


class _Style:
    def __init__(self, color: bool, defang_urls: bool) -> None:
        self.color = color
        self.defang_urls = defang_urls

    def paint(self, text: str, code: str) -> str:
        return "%s%s%s" % (code, text, _RESET) if self.color else text

    def safe(self, value: object, limit: int = 300) -> str:
        text = sanitize(value, limit)
        return defang(text) if self.defang_urls else text


def _target(report: Report, style: _Style) -> str:
    text = sanitize(report.target, 300)
    if report.kind == "url" and style.defang_urls:
        return _defang_full(text)
    return style.safe(text)


def _defang_full(url: str) -> str:
    """Defang a bare URL that may lack a scheme."""
    from .textutil import defang as _d

    if "://" in url:
        return _d(url)
    head, sep, tail = url.partition("/")
    return head.replace(".", "[.]") + sep + tail


def _finding_lines(finding: Finding, style: _Style, indent: str) -> List[str]:
    tag = "[%-6s]" % finding.severity.name
    lines = [
        "%s%s %s  %s"
        % (
            indent,
            style.paint(tag, _COLORS[finding.severity]),
            style.paint(finding.rule, _COLORS[finding.severity]),
            style.safe(finding.message),
        )
    ]
    if finding.evidence:
        lines.append("%s         %s" % (indent, style.safe(finding.evidence)))
    return lines


def _verdict_line(report: Report, style: _Style) -> str:
    verdict = report.verdict
    return "Verdict: %s (score %d/100)" % (
        style.paint(_VERDICT_TEXT[verdict], _VERDICT_COLORS[verdict]),
        report.score,
    )


def render_report(report: Report, style: _Style) -> str:
    lines = ["== %s: %s ==" % (report.kind, _target(report, style)), _verdict_line(report, style)]
    if report.findings:
        lines.append("")
        for finding in sorted(report.findings, key=lambda f: -f.severity):
            lines.extend(_finding_lines(finding, style, "  "))
    elif not report.children:
        lines.append("  No indicators found.")
    if report.children:
        suspicious = sum(1 for c in report.children if c.verdict != Verdict.LOW_RISK)
        lines.append("")
        lines.append(
            "Links found: %d (%d suspicious)" % (len(report.children), suspicious)
        )
        for child in report.children:
            lines.append(
                "  - %s  %s  %s"
                % (
                    style.paint(
                        "%-15s" % _VERDICT_TEXT[child.verdict], _VERDICT_COLORS[child.verdict]
                    ),
                    "%3d" % child.score,
                    _target(child, style),
                )
            )
            if child.score > 0:
                for finding in sorted(child.findings, key=lambda f: -f.severity):
                    if finding.severity >= Severity.LOW:
                        lines.extend(_finding_lines(finding, style, "      "))
    for note in report.notes:
        lines.append("  note: %s" % style.safe(note))
    return "\n".join(lines)


def render_text(reports: Iterable[Report], color: bool = False, defang_urls: bool = True) -> str:
    style = _Style(color, defang_urls)
    body = "\n\n".join(render_report(r, style) for r in reports)
    return "%s\n\n%s" % (body, DISCLAIMER)


def render_json(reports: Iterable[Report]) -> str:
    document = {
        "schema_version": SCHEMA_VERSION,
        "tool": "phishguard",
        "version": __version__,
        "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(document, indent=2, ensure_ascii=True)
