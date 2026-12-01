import socket
from datetime import datetime, timedelta, timezone

import pytest

from conftest import FIXED_NOW, by_rule, rules
from phishguard import Options, Severity, analyze_url
from phishguard.domain_analyzer import analyze_domain_report
from phishguard.online import (
    online_findings,
    parse_datetime,
    parse_rdap_creation,
    rdap_creation_date,
)


def make_opts(ips=("8.8.8.8",), created=None, tls=None, **kwargs):
    calls = {"dns": 0, "rdap": 0, "tls": []}

    def resolver(host):
        calls["dns"] += 1
        return list(ips) if ips else None

    def rdap(domain):
        calls["rdap"] += 1
        return created

    def probe(host, ip):
        calls["tls"].append((host, ip))
        return tls

    opts = Options(
        online=True, resolver=resolver, rdap_lookup=rdap, tls_probe=probe,
        now=lambda: FIXED_NOW, **kwargs,
    )
    return opts, calls


class TestDomainAge:
    @pytest.mark.parametrize(
        "days,severity",
        [(2, Severity.HIGH), (6, Severity.HIGH), (7, Severity.MEDIUM), (29, Severity.MEDIUM),
         (30, Severity.LOW), (89, Severity.LOW)],
    )
    def test_thresholds(self, days, severity):
        opts, _ = make_opts(created=FIXED_NOW - timedelta(days=days))
        assert by_rule(online_findings("fresh.example", opts), "new-domain")[0].severity == severity

    def test_old_domain_is_quiet(self):
        opts, _ = make_opts(created=FIXED_NOW - timedelta(days=900))
        assert "new-domain" not in rules(online_findings("old.example", opts))

    def test_unknown_age_is_info(self):
        opts, _ = make_opts(created=None)
        finding = by_rule(online_findings("mystery.example", opts), "domain-age-unknown")[0]
        assert finding.severity == Severity.INFO

    def test_shared_hosting_skips_rdap(self):
        opts, calls = make_opts(created=FIXED_NOW)
        online_findings("site.github.io", opts)
        assert calls["rdap"] == 0

    def test_rdap_uses_registered_domain(self):
        seen = []
        opts = Options(online=True, resolver=lambda h: ["8.8.8.8"],
                       rdap_lookup=lambda d: seen.append(d), now=lambda: FIXED_NOW)
        online_findings("a.b.shop.co.uk", opts)
        assert seen == ["shop.co.uk"]


class TestDns:
    def test_unresolved(self):
        opts, _ = make_opts(ips=None, created=FIXED_NOW - timedelta(days=500))
        assert by_rule(online_findings("gone.example", opts), "dns-unresolved")[0].severity == Severity.INFO

    @pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.1", "::1"])
    def test_private_resolution(self, ip):
        opts, _ = make_opts(ips=(ip,), created=FIXED_NOW - timedelta(days=500))
        assert by_rule(online_findings("internal.example", opts), "resolves-to-private-ip")[0].severity == Severity.MEDIUM

    def test_results_are_cached(self):
        opts, calls = make_opts(created=FIXED_NOW - timedelta(days=500))
        online_findings("same.example", opts)
        online_findings("same.example", opts)
        assert calls["dns"] == 1 and calls["rdap"] == 1

    def test_ip_hosts_are_never_looked_up(self):
        opts, calls = make_opts()
        assert online_findings("192.0.2.1", opts) == [] and calls["dns"] == 0


class TestTls:
    def test_not_probed_unless_requested(self):
        opts, calls = make_opts(created=FIXED_NOW - timedelta(days=500), tls={"verified": True})
        online_findings("site.example", opts)
        assert calls["tls"] == []

    def test_invalid_certificate(self):
        opts = Options(tls=True, resolver=lambda h: ["8.8.8.8"], rdap_lookup=lambda d: FIXED_NOW - timedelta(days=500),
                       tls_probe=lambda h, ip: {"verified": False, "error": "self-signed certificate"}, now=lambda: FIXED_NOW)
        finding = by_rule(online_findings("bad.example", opts), "tls-invalid")[0]
        assert finding.severity == Severity.MEDIUM and "self-signed" in finding.message

    def test_new_certificate(self):
        opts = Options(tls=True, resolver=lambda h: ["8.8.8.8"], rdap_lookup=lambda d: FIXED_NOW - timedelta(days=500),
                       tls_probe=lambda h, ip: {"verified": True, "not_before": FIXED_NOW - timedelta(days=2)},
                       now=lambda: FIXED_NOW)
        assert "tls-new-certificate" in rules(online_findings("new-cert.example", opts))

    def test_established_certificate_is_quiet(self):
        opts = Options(tls=True, resolver=lambda h: ["8.8.8.8"], rdap_lookup=lambda d: FIXED_NOW - timedelta(days=500),
                       tls_probe=lambda h, ip: {"verified": True, "not_before": FIXED_NOW - timedelta(days=60)},
                       now=lambda: FIXED_NOW)
        assert online_findings("ok.example", opts) == []

    def test_unreachable_is_info(self):
        opts = Options(tls=True, resolver=lambda h: ["8.8.8.8"], rdap_lookup=lambda d: FIXED_NOW - timedelta(days=500),
                       tls_probe=lambda h, ip: {"verified": False, "unreachable": True, "error": "connection failed"},
                       now=lambda: FIXED_NOW)
        assert by_rule(online_findings("closed.example", opts), "tls-unreachable")[0].severity == Severity.INFO

    def test_never_connects_to_private_addresses(self):
        calls = []
        opts = Options(tls=True, resolver=lambda h: ["10.1.1.1"], rdap_lookup=lambda d: None,
                       tls_probe=lambda h, ip: calls.append(ip) or {"verified": True}, now=lambda: FIXED_NOW)
        online_findings("sneaky.example", opts)
        assert calls == []

    def test_connects_to_the_resolved_ip(self):
        calls = []
        opts = Options(tls=True, resolver=lambda h: ["10.1.1.1", "8.8.4.4"], rdap_lookup=lambda d: None,
                       tls_probe=lambda h, ip: calls.append((h, ip)) or {"verified": True}, now=lambda: FIXED_NOW)
        online_findings("mixed.example", opts)
        assert calls == [("mixed.example", "8.8.4.4")]

    def test_tls_implies_online(self):
        assert Options(tls=True).online is True


class TestIntegration:
    def test_url_report_includes_online_findings(self):
        opts, _ = make_opts(created=FIXED_NOW - timedelta(days=1))
        report = analyze_url("https://fresh-shop.example/", opts)
        assert "new-domain" in rules(report)

    def test_domain_report_includes_online_findings(self):
        opts, _ = make_opts(created=FIXED_NOW - timedelta(days=1))
        assert "new-domain" in rules(analyze_domain_report("fresh-shop.example", opts))

    def test_sender_domain_is_looked_up_for_email_headers(self):
        from phishguard import analyze_headers

        opts, calls = make_opts(created=FIXED_NOW - timedelta(days=2))
        report = analyze_headers("From: a@fresh-shop.example\nSubject: hi\n", opts)
        finding = by_rule(report, "new-domain")[0]
        assert finding.message.startswith("sender domain:") and calls["rdap"] == 1

    def test_known_brand_sender_is_not_looked_up(self):
        from phishguard import analyze_headers

        def boom(_):
            raise AssertionError("network used for a known domain")

        opts = Options(online=True, resolver=boom, rdap_lookup=boom)
        analyze_headers("From: a@paypal.com\n", opts)

    def test_known_brand_domain_command_is_not_looked_up(self):
        def boom(_):
            raise AssertionError("network used for a known domain")

        opts = Options(online=True, resolver=boom, rdap_lookup=boom)
        assert analyze_domain_report("www.paypal.com", opts).score == 0

    def test_known_brand_hosts_are_not_looked_up(self):
        def boom(_):
            raise AssertionError("network used for a known domain")

        opts = Options(online=True, resolver=boom, rdap_lookup=boom)
        assert analyze_url("https://www.paypal.com/signin", opts).score == 0

    def test_offline_mode_never_touches_the_network(self, monkeypatch):
        def boom(*a, **k):
            raise AssertionError("network used while offline")

        monkeypatch.setattr(socket, "getaddrinfo", boom)
        monkeypatch.setattr(socket, "create_connection", boom)
        assert analyze_url("http://paypa1-secure.example/login", Options()).score > 0


class TestParsing:
    @pytest.mark.parametrize(
        "text",
        ["2020-05-04T10:20:30Z", "2020-05-04T10:20:30+00:00", "2020-05-04T10:20:30.123Z",
         "2020-05-04", "2020-05-04T10:20:30"],
    )
    def test_parse_datetime(self, text):
        parsed = parse_datetime(text)
        assert parsed is not None and parsed.tzinfo is not None and parsed.year == 2020

    @pytest.mark.parametrize("text", ["", "yesterday", "2020-13-45"])
    def test_parse_datetime_rejects(self, text):
        assert parse_datetime(text) is None

    def test_parse_rdap(self):
        doc = {"events": [{"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
                          {"eventAction": "registration", "eventDate": "2019-03-04T05:06:07Z"}]}
        assert parse_rdap_creation(doc) == datetime(2019, 3, 4, 5, 6, 7, tzinfo=timezone.utc)

    @pytest.mark.parametrize("doc", [None, [], {}, {"events": None}, {"events": ["x"]},
                                     {"events": [{"eventAction": "registration"}]}])
    def test_parse_rdap_tolerates_garbage(self, doc):
        assert parse_rdap_creation(doc) is None

    @pytest.mark.parametrize("domain", ["", "bad domain.com", "a/b.com", "evil.com/../x", "a" * 70 + ".com", "x.com\nHost: y"])
    def test_rdap_rejects_unsafe_domains_without_network(self, monkeypatch, domain):
        def boom(*a, **k):
            raise AssertionError("request attempted for an invalid domain")

        monkeypatch.setattr("urllib.request.OpenerDirector.open", boom)
        assert rdap_creation_date(domain, 1.0) is None
