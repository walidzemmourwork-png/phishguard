import pytest

from conftest import by_rule, rules
from phishguard import Severity, Verdict, analyze_url


def test_benign_url_is_clean(opts):
    report = analyze_url("https://www.example.org/docs/index.html", opts)
    assert report.findings == [] and report.score == 0
    assert report.verdict == Verdict.LOW_RISK


def test_known_brand_login_page_is_clean(opts):
    assert analyze_url("https://www.paypal.com/signin", opts).score == 0
    assert analyze_url("https://accounts.google.com/signin/v2/identifier", opts).score == 0


def test_defanged_input_is_refanged(opts):
    report = analyze_url("hxxps://paypa1-secure-login[.]example/verify", opts)
    assert "lookalike-combosquat" in rules(report)


def test_obvious_phish_scores_high(opts):
    report = analyze_url("http://paypal-secure-login.xyz/webscr?cmd=login&account=verify", opts)
    assert report.verdict == Verdict.LIKELY_PHISHING
    assert {"lookalike-combosquat", "no-tls-sensitive", "suspicious-tld"} <= rules(report)


class TestHostTricks:
    def test_userinfo_spoof(self, opts):
        report = analyze_url("https://paypal.com@evil.example/login", opts)
        finding = by_rule(report, "userinfo-spoof")[0]
        assert finding.severity == Severity.HIGH and "evil.example" in finding.message

    def test_plain_userinfo(self, opts):
        assert "userinfo-in-url" in rules(analyze_url("https://bob:secret@host.example/", opts))

    def test_backslash_confusion(self, opts):
        report = analyze_url("http://paypal.com\\@evil.example/", opts)
        assert by_rule(report, "backslash-in-host")[0].severity == Severity.HIGH

    def test_backslash_without_at_is_medium(self, opts):
        report = analyze_url("http://example.com\\path", opts)
        assert by_rule(report, "backslash-in-host")[0].severity == Severity.MEDIUM

    def test_ip_hosts(self, opts):
        assert "ip-host" in rules(analyze_url("http://192.168.0.5/login", opts))
        assert "ip-host-obfuscated" in rules(analyze_url("http://0x7f.0.0.1/", opts))
        assert "ip-host-obfuscated" in rules(analyze_url("http://3232235777/", opts))

    def test_encoded_host(self, opts):
        report = analyze_url("http://%70aypal.example/", opts)
        assert "encoded-host" in rules(report) and "lookalike-same-name" in rules(report)

    def test_port(self, opts):
        assert "non-standard-port" in rules(analyze_url("https://example.org:8443/x", opts))
        assert "non-standard-port" not in rules(analyze_url("https://example.org:443/x", opts))
        assert "invalid-port" in rules(analyze_url("https://example.org:99999999/x", opts))

    def test_hidden_characters(self, opts):
        report = analyze_url("https://example.org/‮abc", opts)
        assert "hidden-characters" in rules(report)
        assert "‮" not in report.target

    def test_idn(self, opts):
        assert "idn-mixed-script" in rules(analyze_url("https://pаypal.com/", opts))


class TestSchemes:
    @pytest.mark.parametrize("url", ["javascript:alert(1)", "data:text/html;base64,PHA+", "vbscript:x", "file:///etc/passwd"])
    def test_dangerous(self, opts, url):
        assert by_rule(analyze_url(url, opts), "dangerous-scheme")[0].severity == Severity.HIGH

    def test_mailto_is_info(self, opts):
        report = analyze_url("mailto:someone@example.org", opts)
        assert report.score == 0 and "non-web-link" in rules(report)

    def test_ftp(self, opts):
        assert "non-web-scheme" in rules(analyze_url("ftp://files.example.org/a", opts))

    def test_scheme_less(self, opts):
        report = analyze_url("example.org/path", opts)
        assert "assumed-scheme" in rules(report) and report.score == 0

    def test_host_port_without_scheme_is_not_a_scheme(self, opts):
        report = analyze_url("example.org:8080/x", opts)
        assert "non-web-scheme" not in rules(report) and "non-standard-port" in rules(report)

    def test_protocol_relative(self, opts):
        assert "lookalike-homoglyph" in rules(analyze_url("//paypa1.com/login", opts))

    def test_http_vs_https(self, opts):
        assert "insecure-scheme" in rules(analyze_url("http://example.org/", opts))
        assert "insecure-scheme" not in rules(analyze_url("https://example.org/", opts))


class TestPathAndQuery:
    def test_open_redirect(self, opts):
        report = analyze_url("https://example.org/r?url=https://evil.example/x", opts)
        assert "open-redirect-param" in rules(report)

    def test_same_site_redirect_is_fine(self, opts):
        report = analyze_url("https://example.org/r?next=https://www.example.org/home", opts)
        assert "open-redirect-param" not in rules(report)

    def test_protocol_relative_redirect(self, opts):
        assert "open-redirect-param" in rules(analyze_url("https://example.org/r?continue=//evil.example", opts))

    def test_email_in_url(self, opts):
        assert "email-in-url" in rules(analyze_url("https://example.org/a#bob@example.net", opts))

    def test_keywords_need_two(self, opts):
        assert "sensitive-keywords" not in rules(analyze_url("https://example.org/login", opts))
        assert "sensitive-keywords" in rules(analyze_url("https://example.org/login/verify", opts))

    def test_brand_in_path(self, opts):
        report = analyze_url("https://example.org/paypal/help", opts)
        assert "brand-in-path" in rules(report)
        assert "brand-in-path" not in rules(analyze_url("https://www.paypal.com/paypal/help", opts))

    def test_long_url(self, opts):
        assert "long-url" in rules(analyze_url("https://example.org/" + "a" * 250, opts))


class TestRobustness:
    @pytest.mark.parametrize("url", ["", "   ", "http://", "http://[::1", "http://exa mple.com", "://", "%%%", "http://\x00"])
    def test_never_raises(self, opts, url):
        report = analyze_url(url, opts)
        assert 0 <= report.score <= 100

    def test_huge_input(self, opts):
        report = analyze_url("http://example.org/?" + "a=1&" * 50000, opts)
        assert report.score >= 0

    def test_target_is_sanitised(self, opts):
        assert "\x1b" not in analyze_url("http://example.org/\x1b[31m", opts).target
