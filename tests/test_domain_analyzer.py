import pytest

from conftest import by_rule, rules
from phishguard import Options, Severity
from phishguard.brands import make_brand
from phishguard.domain_analyzer import (
    analyze_domain,
    analyze_domain_report,
    osa_distance,
    parse_ip_host,
    skeleton_variants,
    split_host,
    to_ascii,
    to_unicode,
)


class TestSplitHost:
    def test_simple(self):
        p = split_host("www.example.com")
        assert (p.subdomain, p.label, p.suffix, p.registered) == ("www", "example", "com", "example.com")

    def test_multi_label_suffix(self):
        p = split_host("a.b.shop.co.uk")
        assert (p.subdomain, p.label, p.suffix) == ("a.b", "shop", "co.uk")

    def test_shared_hosting_label_is_user_controlled(self):
        p = split_host("evil.github.io")
        assert p.shared and p.label == "evil" and p.registered == "evil.github.io"

    def test_deep_shared_suffix(self):
        p = split_host("bucket.s3.amazonaws.com")
        assert p.shared and p.label == "bucket"

    def test_single_label(self):
        assert split_host("localhost").registered == "localhost"

    def test_trailing_dot_and_case(self):
        assert split_host("WWW.Example.COM.").registered == "example.com"


class TestHelpers:
    def test_osa_distance(self):
        assert osa_distance("paypal", "paypal") == 0
        assert osa_distance("paypal", "paypall") == 1
        assert osa_distance("paypal", "paypla") == 1  # transposition counts once
        assert osa_distance("paypal", "peypel") == 2
        assert osa_distance("", "abc") == 3

    def test_skeleton_digit_and_pairs(self):
        assert "paypal" in skeleton_variants("paypa1")
        assert "google" in skeleton_variants("g00gle")
        assert "microsoft" in skeleton_variants("rnicrosoft")
        assert "walmart" in skeleton_variants("wa1mart")
        assert "winamp" not in skeleton_variants("paypal")

    def test_brand_names_containing_digits(self):
        opts = Options()
        assert "lookalike-homoglyph" in rules(analyze_domain("1passw0rd.example", opts))
        assert "lookalike-homoglyph" in rules(analyze_domain("0ffice365.example", opts))

    def test_brand_inside_a_longer_word_is_not_flagged(self):
        opts = Options()
        assert analyze_domain("lavanguardia.example", opts) == []
        assert "lookalike-contains-brand" in rules(analyze_domain("vanguardxyz.example", opts))

    def test_skeleton_unicode(self):
        assert "apple" in skeleton_variants("аррӏе")  # Cyrillic look-alikes
        assert "paypal" in skeleton_variants("ｐａｙｐａｌ")  # full-width

    def test_skeleton_hyphen_removed(self):
        assert "paypal" in skeleton_variants("pay-pal")

    def test_idna_roundtrip(self):
        label = "pаypal.com"  # Cyrillic a
        ascii_form = to_ascii(label)
        assert ascii_form.startswith("xn--")
        assert to_unicode(ascii_form) == label

    def test_bad_punycode_does_not_raise(self):
        assert to_unicode("xn--zzzzzzzzzzzzzzzz-.com")


class TestIpHosts:
    @pytest.mark.parametrize(
        "host,obfuscated",
        [
            ("192.168.1.1", False),
            ("0177.0.0.1", True),
            ("0x7f.1", True),
            ("3232235777", True),
            ("127.1", True),
            ("2001:db8::1", False),
        ],
    )
    def test_parse(self, host, obfuscated):
        parsed = parse_ip_host(host)
        assert parsed is not None and parsed[1] is obfuscated

    @pytest.mark.parametrize("host", ["example.com", "1.2.3.4.example.com", "123.com", "999.1.1.1", "1..2"])
    def test_not_ips(self, host):
        assert parse_ip_host(host) is None

    def test_findings(self, opts):
        assert rules(analyze_domain("192.168.1.1", opts)) == {"ip-host"}
        assert rules(analyze_domain("0177.0.0.1", opts)) == {"ip-host-obfuscated"}
        assert by_rule(analyze_domain("2001:db8::1", opts), "ip-host")[0].severity == Severity.MEDIUM


class TestBrandLookalikes:
    @pytest.mark.parametrize("host", ["paypal.com", "www.paypal.com", "login.live.com", "amazon.co.uk",
                                      "agenciatributaria.gob.es", "sede.agenciatributaria.gob.es"])
    def test_genuine_domains_are_clean(self, opts, host):
        assert analyze_domain(host, opts) == []

    @pytest.mark.parametrize(
        "host,rule",
        [
            ("paypa1.com", "lookalike-homoglyph"),
            ("rnicrosoft.com", "lookalike-homoglyph"),
            ("g00gle.com", "lookalike-homoglyph"),
            ("paypall.com", "lookalike-typosquat"),
            ("amazonn.com", "lookalike-typosquat"),
            ("paypla.com", "lookalike-typosquat"),
            ("paypal-secure-login.com", "lookalike-combosquat"),
            ("secure-paypal.com", "lookalike-combosquat"),
            ("paypalsecure.com", "lookalike-combosquat"),
            ("paypa1-login.com", "lookalike-combosquat"),
            ("ups-delivery-update.com", "lookalike-combosquat"),
            ("paypal.co", "lookalike-same-name"),
            ("amazon.xyz", "lookalike-same-name"),
        ],
    )
    def test_detects(self, opts, host, rule):
        assert rule in rules(analyze_domain(host, opts))

    def test_severities(self, opts):
        assert by_rule(analyze_domain("paypa1.com", opts), "lookalike-homoglyph")[0].severity == Severity.HIGH
        assert by_rule(analyze_domain("paypal.co", opts), "lookalike-same-name")[0].severity == Severity.MEDIUM
        assert by_rule(analyze_domain("paypal.github.io", opts), "lookalike-same-name")[0].severity == Severity.HIGH

    def test_brand_in_subdomain(self, opts):
        findings = analyze_domain("paypal.com.evil.example", opts)
        assert "brand-in-subdomain" in rules(findings)
        assert "brand-in-subdomain" in rules(analyze_domain("login.microsoftonline.evil.example", opts))

    @pytest.mark.parametrize("host", ["santander-seguridad.example", "bbva-acceso-clientes.example",
                                      "caixabank-sicherheit.example", "laposte-securite.example"])
    def test_keywords_in_other_languages_raise_severity(self, opts, host):
        assert by_rule(analyze_domain(host, opts), "lookalike-combosquat")[0].severity == Severity.HIGH

    def test_short_brand_names_do_not_match_inside_words(self, opts):
        assert analyze_domain("groups.example.com", opts) == []
        assert "lookalike-combosquat" not in rules(analyze_domain("groupsupport.example", opts))
        assert analyze_domain("purchase.example", opts) == []

    @pytest.mark.parametrize("host", ["example.com", "mycompany.example", "applebees.com",
                                      "grouping.example", "chaser.example"])
    def test_benign_names_are_quiet(self, opts, host):
        assert not {r for r in rules(analyze_domain(host, opts)) if r.startswith("lookalike")}

    def test_protect_custom_domain(self):
        opts = Options(brands=(make_brand("acmecorp.com"),))
        assert "lookalike-typosquat" in rules(analyze_domain("acmecorb.com", opts))
        assert analyze_domain("acmecorp.com", opts) == []
        assert analyze_domain("mail.acmecorp.com", opts) == []


class TestIdn:
    def test_punycode_homoglyph(self, opts):
        host = to_ascii("pаypal.com")
        found = rules(analyze_domain(host, opts))
        assert "idn-domain" in found and "idn-mixed-script" in found

    def test_whole_script_spoof(self, opts):
        host = to_ascii("аррӏе.com")  # all-Cyrillic "apple"
        findings = analyze_domain(host, opts)
        assert "lookalike-homoglyph" in rules(findings)
        assert "idn-mixed-script" not in rules(findings)

    def test_legit_single_script_idn_only_flagged_as_idn(self, opts):
        found = rules(analyze_domain("münchen.example", opts))
        assert found == {"idn-domain"}

    def test_unicode_input_mixed_script(self, opts):
        assert "idn-mixed-script" in rules(analyze_domain("pаypal.com", opts))


class TestGenericHeuristics:
    def test_shortener_and_tld(self, opts):
        assert "url-shortener" in rules(analyze_domain("bit.ly", opts))
        assert "suspicious-tld" in rules(analyze_domain("freeprizes.xyz", opts))

    def test_shared_hosting(self, opts):
        assert "shared-hosting" in rules(analyze_domain("my-site.pages.dev", opts))

    def test_shared_hosting_under_known_domain_is_not_trusted(self, opts):
        assert "shared-hosting" in rules(analyze_domain("bucket.s3.amazonaws.com", opts))

    def test_subdomain_depth(self, opts):
        assert by_rule(analyze_domain("a.b.c.d.example.com", opts), "many-subdomains")[0].severity == Severity.LOW
        assert by_rule(analyze_domain("a.b.c.d.e.f.example.com", opts), "many-subdomains")[0].severity == Severity.MEDIUM
        assert "many-subdomains" not in rules(analyze_domain("a.b.example.com", opts))

    def test_hyphens_digits_random(self, opts):
        assert "many-hyphens" in rules(analyze_domain("a-b-c-d-e.example", opts))
        assert "numeric-domain" in rules(analyze_domain("84739201.example", opts))
        assert "random-looking-domain" in rules(analyze_domain("xkqzpwvbnrtl.example", opts))
        assert "random-looking-domain" not in rules(analyze_domain("internationalbank.example", opts))

    def test_empty(self, opts):
        assert analyze_domain("", opts) == []
        assert analyze_domain(" . ", opts) == []


class TestDomainReport:
    def test_accepts_defanged_and_urls(self, opts):
        report = analyze_domain_report("hxxps://paypa1[.]com/login?x=1", opts)
        assert "lookalike-homoglyph" in rules(report)
        assert report.kind == "domain"

    def test_strips_userinfo(self, opts):
        assert "lookalike-homoglyph" in rules(analyze_domain_report("someone@paypa1.com", opts))

    def test_clean(self, opts):
        assert analyze_domain_report("github.com", opts).score == 0
