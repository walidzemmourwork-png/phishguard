import json

import pytest

from phishguard import Finding, Report, Severity, Verdict
from phishguard.models import PHISHING_THRESHOLD, SUSPICIOUS_THRESHOLD, verdict_for
from phishguard.render import render_json, render_text
from phishguard.textutil import defang, has_unsafe_chars, refang, sanitize


class TestSanitize:
    def test_escapes_ansi_and_bidi(self):
        text = sanitize("a\x1b[31mred‮b\x00\x07")
        assert "\x1b" not in text and "‮" not in text and "\x00" not in text
        assert "\\u001b" in text and "\\u202e" in text

    def test_newlines_become_spaces(self):
        assert sanitize("a\r\nb\tc") == "a  b c"

    def test_truncates(self):
        assert sanitize("x" * 500, limit=20) == "x" * 17 + "..."

    def test_astral_characters(self):
        assert sanitize("\U000e0001") == "\\U000e0001"

    def test_non_string(self):
        assert sanitize(None) == "None"

    def test_keeps_ordinary_unicode(self):
        assert sanitize("münchen 日本") == "münchen 日本"

    def test_has_unsafe_chars(self):
        assert has_unsafe_chars("a​b") and not has_unsafe_chars("abc")


class TestFangs:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("hxxps://evil[.]example/a", "https://evil.example/a"),
            ("HXXP://evil(.)example", "http://evil.example"),
            ("evil{.}example", "evil.example"),
            ("user[@]evil[.]example", "user@evil.example"),
            ("  <https://a.example/>  ", "https://a.example/"),
            ("https://a​.example", "https://a.example"),
        ],
    )
    def test_refang(self, raw, expected):
        assert refang(raw) == expected

    def test_defang(self):
        assert defang("see https://a.b.example/x?y=1.2 now") == "see hxxps://a[.]b[.]example/x?y=1.2 now"
        assert defang("http://x.example") == "hxxp://x[.]example"
        assert defang("no url here.example") == "no url here.example"


class TestScoring:
    def test_points_and_verdicts(self):
        report = Report("url", "x")
        assert report.score == 0 and report.verdict == Verdict.LOW_RISK
        report.add("a", Severity.LOW, "low")
        report.add("b", Severity.MEDIUM, "medium")
        assert report.score == 20 and report.verdict == Verdict.SUSPICIOUS
        report.add("c", Severity.HIGH, "high")
        assert report.score == 55 and report.verdict == Verdict.LIKELY_PHISHING

    def test_info_is_free(self):
        report = Report("url", "x")
        report.add("a", Severity.INFO, "info")
        assert report.score == 0

    def test_score_is_capped(self):
        report = Report("url", "x")
        for i in range(10):
            report.add("r%d" % i, Severity.HIGH, "m%d" % i)
        assert report.score == 100

    def test_duplicates_are_ignored(self):
        report = Report("url", "x")
        report.add("a", Severity.HIGH, "same")
        report.add("a", Severity.HIGH, "same")
        assert len(report.findings) == 1

    def test_child_contributes_only_its_worst(self):
        parent = Report("email", "x")
        for score_findings in ([Severity.MEDIUM], [Severity.HIGH], [Severity.LOW]):
            child = Report("url", "c")
            for i, severity in enumerate(score_findings):
                child.add("r%d" % i, severity, "m")
            parent.children.append(child)
        assert parent.score == 35

    def test_thresholds(self):
        assert verdict_for(SUSPICIOUS_THRESHOLD - 1) == Verdict.LOW_RISK
        assert verdict_for(SUSPICIOUS_THRESHOLD) == Verdict.SUSPICIOUS
        assert verdict_for(PHISHING_THRESHOLD - 1) == Verdict.SUSPICIOUS
        assert verdict_for(PHISHING_THRESHOLD) == Verdict.LIKELY_PHISHING

    def test_verdict_rank_orders(self):
        assert Verdict.LOW_RISK.rank < Verdict.SUSPICIOUS.rank < Verdict.LIKELY_PHISHING.rank

    def test_to_dict(self):
        report = Report("url", "t", notes=["n"])
        report.add("r", Severity.HIGH, "m", "e")
        child = Report("url", "c")
        report.children.append(child)
        data = report.to_dict()
        assert data["findings"][0] == {"rule": "r", "severity": "high", "message": "m", "evidence": "e"}
        assert data["children"][0]["target"] == "c" and data["notes"] == ["n"]
        assert Finding("r", Severity.LOW, "m").to_dict().get("evidence") is None


class TestRender:
    def make(self):
        report = Report("url", "http://evil.example/\x1b[31m")
        report.add("rule-a", Severity.HIGH, "visit http://evil.example/x now", "evidence \x07")
        return report

    def test_text_is_safe_and_defanged(self):
        text = render_text([self.make()], color=False)
        assert "\x1b" not in text and "\x07" not in text
        assert "hxxp://evil[.]example/x" in text
        assert "Heuristic result" in text

    def test_color_adds_codes(self):
        assert "\x1b[" in render_text([self.make()], color=True)

    def test_clean_report(self):
        assert "No indicators found." in render_text([Report("url", "https://ok.example")], color=False)

    def test_json_roundtrip(self):
        data = json.loads(render_json([self.make()]))
        assert data["reports"][0]["findings"][0]["rule"] == "rule-a"
