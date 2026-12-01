import pytest

from conftest import by_rule, rules
from phishguard import Severity, analyze_headers

PASSING_AUTH = (
    "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=a@{d}; "
    "dkim=pass header.d={d}; dmarc=pass header.from={d}\n"
)


def headers(text):
    return text.strip("\n") + "\n"


def run(opts, text):
    return analyze_headers(headers(text), opts)


def test_clean_message_has_no_findings(opts):
    report = run(opts, PASSING_AUTH.format(d="news.example.org") + (
        "From: Newsletter <news@news.example.org>\n"
        "To: me@example.net\n"
        "Subject: Hello\n"
        "Date: Mon, 01 Dec 2025 09:00:10 +0000\n"
        "Message-ID: <1@news.example.org>\n"
        "Received: from a (a [192.0.2.1]) by b; Mon, 01 Dec 2025 09:00:20 +0000\n"
    ))
    assert report.findings == [], report.findings


class TestDisplayName:
    def test_brand_with_free_mail(self, opts):
        report = run(opts, 'From: "PayPal Support" <x1234@gmail.com>\nSubject: hi\n')
        finding = by_rule(report, "display-name-brand-mismatch")[0]
        assert finding.severity == Severity.HIGH and "PayPal" in finding.message

    def test_brand_with_unrelated_domain(self, opts):
        assert "display-name-brand-mismatch" in rules(run(opts, 'From: "Amazon Security" <a@mailer.example>\n'))

    def test_genuine_brand_sender_passes(self, opts):
        report = run(opts, PASSING_AUTH.format(d="paypal.com") + 'From: "PayPal" <service@paypal.com>\nSubject: x\n')
        assert "display-name-brand-mismatch" not in rules(report)

    def test_genuine_brand_via_free_mail_domain_is_flagged(self, opts):
        assert "display-name-brand-mismatch" in rules(run(opts, 'From: "Microsoft Support" <help@outlook.com>\n'))

    def test_homoglyph_in_display_name(self, opts):
        assert "display-name-brand-mismatch" in rules(run(opts, 'From: "Paypa1 Team" <a@mailer.example>\n'))

    def test_email_in_display_name(self, opts):
        report = run(opts, 'From: "support@paypal.com" <x@evil.example>\n')
        assert by_rule(report, "display-name-email-mismatch")[0].severity == Severity.HIGH

    def test_domain_in_display_name(self, opts):
        assert "display-name-domain-mismatch" in rules(run(opts, 'From: "www.mybank.example" <x@evil.example>\n'))

    def test_encoded_display_name(self, opts):
        report = run(opts, "From: =?utf-8?q?PayPal_Support?= <x@gmail.com>\n")
        assert "display-name-brand-mismatch" in rules(report)


class TestSenderDomains:
    def test_lookalike_sender_domain(self, opts):
        report = run(opts, "From: a@paypa1.com\n")
        finding = by_rule(report, "lookalike-homoglyph")[0]
        assert finding.message.startswith("sender domain:")

    def test_reply_to_free_mail_is_high(self, opts):
        report = run(opts, "From: a@corp.example\nReply-To: boss@gmail.com\n")
        assert by_rule(report, "reply-to-mismatch")[0].severity == Severity.HIGH

    def test_reply_to_other_domain_is_medium(self, opts):
        report = run(opts, "From: a@corp.example\nReply-To: b@other.example\n")
        assert by_rule(report, "reply-to-mismatch")[0].severity == Severity.MEDIUM

    def test_reply_to_same_org_is_fine(self, opts):
        report = run(opts, "From: a@corp.example\nReply-To: b@mail.corp.example\n")
        assert "reply-to-mismatch" not in rules(report)

    def test_return_path_mismatch_is_low(self, opts):
        report = run(opts, "From: a@corp.example\nReturn-Path: <b@esp.example>\n")
        assert by_rule(report, "return-path-mismatch")[0].severity == Severity.LOW

    def test_missing_and_invalid_from(self, opts):
        assert "from-missing" in rules(run(opts, "Subject: x\n"))
        assert "from-invalid" in rules(run(opts, "From: nobody\n"))

    def test_multiple_from_addresses(self, opts):
        assert "multiple-from-addresses" in rules(run(opts, "From: a@x.example, b@y.example\n"))

    def test_duplicate_from(self, opts):
        report = run(opts, "From: a@x.example\nFrom: b@y.example\n")
        assert by_rule(report, "duplicate-from")[0].severity == Severity.HIGH

    def test_duplicate_other_headers(self, opts):
        assert "duplicate-header" in rules(run(opts, "From: a@x.example\nSubject: a\nSubject: b\n"))


class TestAuthentication:
    def base(self, auth):
        return "%s\nFrom: a@corp.example\nSubject: x\n" % auth

    def test_missing(self, opts):
        assert "auth-results-missing" in rules(run(opts, "From: a@corp.example\n"))

    def test_dmarc_fail_is_high(self, opts):
        report = run(opts, self.base("Authentication-Results: mx; spf=pass; dkim=pass; dmarc=fail"))
        assert by_rule(report, "dmarc-fail")[0].severity == Severity.HIGH

    def test_spf_and_dkim_fail(self, opts):
        report = run(opts, self.base("Authentication-Results: mx; spf=fail; dkim=fail; dmarc=pass"))
        assert {"spf-fail", "dkim-fail"} <= rules(report)

    def test_softfail_and_none(self, opts):
        report = run(opts, self.base("Authentication-Results: mx; spf=softfail; dkim=none; dmarc=none"))
        assert {"spf-softfail", "dkim-inconclusive", "dmarc-inconclusive"} <= rules(report)

    def test_all_pass(self, opts):
        report = run(opts, self.base("Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass"))
        assert not {r for r in rules(report) if r.startswith(("spf", "dkim", "dmarc", "auth"))}

    def test_only_topmost_header_is_trusted(self, opts):
        text = (
            "Authentication-Results: mx.real; dmarc=fail\n"
            "Authentication-Results: forged.example; dmarc=pass\n"
            "From: a@corp.example\n"
        )
        assert "dmarc-fail" in rules(run(opts, text))

    def test_one_valid_dkim_signature_is_enough(self, opts):
        report = run(opts, self.base("Authentication-Results: mx; dkim=fail; dkim=pass; dmarc=pass; spf=pass"))
        assert "dkim-fail" not in rules(report)

    def test_received_spf_fallback(self, opts):
        report = run(opts, "Received-SPF: fail (domain does not designate)\nFrom: a@corp.example\n")
        assert "spf-fail" in rules(report)

    def test_misalignment(self, opts):
        report = run(opts, self.base(
            "Authentication-Results: mx; spf=pass smtp.mailfrom=bounce@esp.example; "
            "dkim=pass header.d=esp.example; dmarc=none"
        ))
        assert {"spf-misaligned", "dkim-misaligned"} <= rules(report)

    def test_folded_header(self, opts):
        report = run(opts, "Authentication-Results: mx;\n\tspf=fail\n\tsmtp.mailfrom=a@x.example;\n\tdmarc=fail\nFrom: a@corp.example\n")
        assert {"spf-fail", "dmarc-fail"} <= rules(report)


class TestRouting:
    def test_origin_ip_reported(self, opts):
        text = (
            "Received: from relay (relay [192.0.2.7]) by mx; Mon, 01 Dec 2025 09:00:20 +0000\n"
            "Received: from evil ([8.8.4.4]) by relay; Mon, 01 Dec 2025 09:00:10 +0000\n"
            "From: a@corp.example\n"
        )
        finding = by_rule(run(opts, text), "origin-ip")[0]
        assert "8.8.4.4" in finding.message and finding.severity == Severity.INFO

    def test_private_hops_are_skipped(self, opts):
        text = "Received: from a ([10.0.0.1]) by b; Mon, 01 Dec 2025 09:00:20 +0000\nFrom: a@corp.example\n"
        assert "origin-ip" not in rules(run(opts, text))

    def test_out_of_order_timestamps(self, opts):
        text = (
            "Received: from a by b; Mon, 01 Dec 2025 08:00:00 +0000\n"
            "Received: from c by d; Mon, 01 Dec 2025 09:00:00 +0000\n"
            "From: a@corp.example\n"
        )
        assert "received-out-of-order" in rules(run(opts, text))

    def test_in_order_is_fine(self, opts):
        text = (
            "Received: from a by b; Mon, 01 Dec 2025 09:00:20 +0000\n"
            "Received: from c by d; Mon, 01 Dec 2025 09:00:00 +0000\n"
            "From: a@corp.example\n"
        )
        assert "received-out-of-order" not in rules(run(opts, text))

    def test_date_skew(self, opts):
        text = (
            "Received: from a by b; Mon, 01 Dec 2025 09:00:20 +0000\n"
            "Date: Mon, 01 Dec 2024 09:00:20 +0000\nFrom: a@corp.example\n"
        )
        assert "date-skew" in rules(run(opts, text))

    def test_date_missing_and_invalid(self, opts):
        assert "date-missing" in rules(run(opts, "From: a@corp.example\n"))
        assert "date-invalid" in rules(run(opts, "Date: not a date\nFrom: a@corp.example\n"))

    def test_message_id_missing(self, opts):
        assert "message-id-missing" in rules(run(opts, "From: a@corp.example\n"))


class TestSubject:
    def test_single_pressure_phrase(self, opts):
        report = run(opts, "From: a@corp.example\nSubject: Urgent: lunch menu\n")
        assert by_rule(report, "urgent-subject")[0].severity == Severity.LOW

    def test_multiple_phrases(self, opts):
        report = run(opts, "From: a@corp.example\nSubject: Action required: verify your account within 24 hours\n")
        assert by_rule(report, "urgent-subject")[0].severity == Severity.MEDIUM

    def test_spanish(self, opts):
        report = run(opts, "From: a@corp.example\nSubject: Urgente: su cuenta ha sido suspendida\n")
        assert by_rule(report, "urgent-subject")[0].severity == Severity.MEDIUM

    def test_shouting(self, opts):
        assert "shouting-subject" in rules(run(opts, "From: a@corp.example\nSubject: FREE GIFT FOR YOU\n"))

    def test_fake_reply(self, opts):
        assert "fake-reply-subject" in rules(run(opts, "From: a@corp.example\nSubject: Re: invoice\n"))
        assert "fake-reply-subject" not in rules(
            run(opts, "From: a@corp.example\nSubject: Re: invoice\nIn-Reply-To: <1@x>\n")
        )

    def test_benign_subject(self, opts):
        report = run(opts, "From: a@corp.example\nSubject: Lunch on Friday?\n")
        assert not {r for r in rules(report) if "subject" in r}


@pytest.mark.parametrize("raw", ["", "\n\n", "not a header at all", "From: \xff\xfe\n", "From: <>\nSubject: =?bogus?x?zz?=\n"])
def test_garbage_does_not_crash(opts, raw):
    assert analyze_headers(raw, opts).score >= 0
