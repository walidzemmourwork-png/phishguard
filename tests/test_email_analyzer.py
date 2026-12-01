import base64
from email.message import EmailMessage

import pytest

from conftest import by_rule, rules
from phishguard import Options, Severity, Verdict, analyze_email
from phishguard.render import render_text

AUTH = (
    "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=a@corp.example; "
    "dkim=pass header.d=corp.example; dmarc=pass header.from=corp.example"
)


def build(html=None, text=None, attachments=(), sender="Corp <a@corp.example>", subject="Hello"):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "me@example.net"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 01 Dec 2025 09:00:10 +0000"
    msg["Message-ID"] = "<1@corp.example>"
    msg["Authentication-Results"] = AUTH.split(": ", 1)[1]
    if text is not None:
        msg.set_content(text)
    if html is not None:
        if text is None:
            msg.set_content(html, subtype="html")
        else:
            msg.add_alternative(html, subtype="html")
    for name, data in attachments:
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return msg.as_bytes()


class TestExamples:
    def test_phishing_example(self, opts, examples):
        report = analyze_email((examples / "phishing.eml").read_bytes(), opts, "phishing.eml")
        assert report.verdict == Verdict.LIKELY_PHISHING and report.score == 100
        assert {
            "display-name-brand-mismatch", "reply-to-mismatch", "dmarc-fail", "spf-fail",
            "html-password-form", "link-text-mismatch", "attachment-double-extension",
            "urgent-subject", "social-engineering-language", "lookalike-combosquat",
        } <= rules(report)
        assert by_rule(report, "reply-to-mismatch")[0].severity == Severity.HIGH
        urls = [c.target for c in report.children]
        assert any("paypa1-secure.example/signin" in u for u in urls)
        assert any("bit.ly" in u for u in urls)

    def test_legitimate_example(self, opts, examples):
        report = analyze_email((examples / "legitimate.eml").read_bytes(), opts, "legitimate.eml")
        assert report.verdict == Verdict.LOW_RISK and report.findings == []
        assert [c.target for c in report.children] == ["https://www.example.org/blog/december-news"]


class TestBody:
    def test_plain_text_urls_are_extracted_without_trailing_punctuation(self, opts):
        report = analyze_email(build(text="See https://example.org/a, and http://example.net/b. Or www.example.com!"), opts)
        targets = [c.target for c in report.children]
        assert "https://example.org/a" in targets and "http://example.net/b" in targets
        assert "www.example.com" in targets

    def test_defanged_urls_in_text_are_found(self, opts):
        report = analyze_email(build(text="Go to hxxps://paypa1[.]com/login now"), opts)
        assert len(report.children) == 1
        assert "lookalike-homoglyph" in rules(report.children[0])

    def test_link_text_mismatch(self, opts):
        html = '<a href="http://evil.example/login">https://www.paypal.com/signin</a>'
        report = analyze_email(build(html=html), opts)
        finding = by_rule(report, "link-text-mismatch")[0]
        assert finding.severity == Severity.HIGH and "paypal.com" in finding.message

    def test_matching_link_text_is_fine(self, opts):
        html = '<a href="https://www.example.org/x">www.example.org/x</a>'
        assert "link-text-mismatch" not in rules(analyze_email(build(html=html), opts))

    def test_plain_words_and_filenames_are_not_urls(self, opts):
        html = '<a href="https://example.org/f.html">report.html</a> <a href="https://example.org/">Click here</a>'
        assert "link-text-mismatch" not in rules(analyze_email(build(html=html), opts))

    def test_tracker_mismatch_is_low(self, opts):
        html = '<a href="https://click.list-manage.com/track?u=1">www.example.org/offer</a>'
        report = analyze_email(build(html=html), opts)
        assert by_rule(report, "link-tracker")[0].severity == Severity.LOW
        assert "link-text-mismatch" not in rules(report)

    def test_password_form(self, opts):
        html = '<form action="https://evil.example/p"><input type="password" name="x"></form>'
        report = analyze_email(build(html=html), opts)
        assert by_rule(report, "html-password-form")[0].severity == Severity.HIGH
        assert any("evil.example" in c.target for c in report.children)

    def test_form_without_password(self, opts):
        report = analyze_email(build(html='<form action="https://a.example/p"><input name="q"></form>'), opts)
        assert "html-form" in rules(report)

    def test_script_iframe_meta_refresh(self, opts):
        html = (
            '<script>alert(1)</script><iframe src="https://evil.example/f"></iframe>'
            '<meta http-equiv="refresh" content="0; url=https://evil.example/r">'
        )
        report = analyze_email(build(html=html), opts)
        assert {"html-script", "html-iframe", "html-meta-refresh"} <= rules(report)
        assert sum("evil.example" in c.target for c in report.children) == 2

    def test_script_content_is_not_treated_as_text(self, opts):
        html = "<script>var u='https://scripted.example/x';</script><p>hello</p>"
        report = analyze_email(build(html=html), opts)
        assert not any("scripted.example" in c.target for c in report.children)

    def test_javascript_href(self, opts):
        report = analyze_email(build(html='<a href="javascript:alert(1)">Open</a>'), opts)
        assert "dangerous-scheme" in {f.rule for c in report.children for f in c.findings}

    def test_mailto_and_anchor_links_are_ignored(self, opts):
        html = '<a href="mailto:a@example.org">mail</a><a href="#top">top</a><a href="cid:img1">img</a>'
        assert analyze_email(build(html=html), opts).children == []

    def test_social_engineering_language(self, opts):
        text = "Urgent: confirm your identity now or your account will be suspended."
        report = analyze_email(build(text=text), opts)
        assert "social-engineering-language" in rules(report)

    def test_spanish_credential_request(self, opts):
        report = analyze_email(build(text="Por favor, confirma tu identidad para continuar."), opts)
        assert "credential-request" in rules(report)

    def test_duplicate_links_are_analysed_once(self, opts):
        html = '<a href="https://example.org/a">one</a><a href="https://example.org/a">two</a>'
        assert len(analyze_email(build(html=html), opts).children) == 1

    def test_children_sorted_by_risk(self, opts):
        html = '<a href="https://example.org/ok">a</a><a href="http://0x7f.1/login">b</a>'
        scores = [c.score for c in analyze_email(build(html=html), opts).children]
        assert scores == sorted(scores, reverse=True) and scores[0] > scores[-1]

    def test_url_cap(self):
        opts = Options(max_urls=3)
        text = " ".join("https://example.org/%d" % i for i in range(10))
        report = analyze_email(build(text=text), opts)
        assert len(report.children) == 3 and any("only the first 3" in n for n in report.notes)


class TestAttachments:
    def test_executable(self, opts):
        report = analyze_email(build(text="hi", attachments=[("setup.exe", b"x")]), opts)
        assert by_rule(report, "attachment-executable")[0].severity == Severity.HIGH

    def test_double_extension(self, opts):
        report = analyze_email(build(text="hi", attachments=[("invoice.pdf.exe", b"x")]), opts)
        assert "attachment-double-extension" in rules(report)

    def test_macro_and_html(self, opts):
        for name in ("report.docm", "login.html", "scan.iso"):
            report = analyze_email(build(text="hi", attachments=[(name, b"x")]), opts)
            assert by_rule(report, "attachment-risky-type")[0].severity == Severity.MEDIUM, name

    def test_archive(self, opts):
        report = analyze_email(build(text="hi", attachments=[("files.zip", b"x")]), opts)
        assert by_rule(report, "attachment-archive")[0].severity == Severity.LOW

    def test_plain_document_is_info_only(self, opts):
        report = analyze_email(build(text="hi", attachments=[("notes.pdf", b"%PDF-1.4")]), opts)
        assert rules(report) == {"attachment-info"} and report.score == 0

    def test_hash_is_reported(self, opts):
        report = analyze_email(build(text="hi", attachments=[("notes.txt", b"hello")]), opts)
        assert "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" in by_rule(report, "attachment-info")[0].evidence

    def test_right_to_left_override_in_name(self, opts):
        report = analyze_email(build(text="hi", attachments=[("invoice‮gpj.exe", b"x")]), opts)
        assert "attachment-hidden-characters" in rules(report)
        assert all("‮" not in f.message + f.evidence for f in report.findings)


class TestRobustness:
    @pytest.mark.parametrize("raw", [b"", b"\x00\x01\x02garbage", b"From: a@b.example\n\n", b"plain string"])
    def test_never_raises(self, opts, raw):
        assert analyze_email(raw, opts).score >= 0

    def test_str_input(self, opts):
        assert analyze_email("From: a@corp.example\nSubject: x\n\nbody", opts).kind == "email"

    def test_unknown_charset(self, opts):
        raw = (
            "From: a@corp.example\nSubject: x\nMIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=made-up-charset\nContent-Transfer-Encoding: base64\n\n"
            + base64.b64encode(b"https://example.org/x").decode()
        )
        assert analyze_email(raw, opts).children

    def test_deeply_nested_html_does_not_crash(self, opts):
        html = "<div>" * 5000 + "<a href='https://example.org'>x</a>"
        assert analyze_email(build(html=html), opts).score >= 0

    def test_many_parts_are_capped(self, opts):
        parts = "".join(
            "--B\nContent-Type: text/plain\n\nhttps://example.org/%d\n" % i for i in range(700)
        )
        raw = "From: a@corp.example\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n" + parts + "--B--\n"
        report = analyze_email(raw, Options(max_urls=1000))
        assert any("MIME parts" in n for n in report.notes)

    def test_escape_sequences_never_reach_the_terminal(self, opts):
        raw = "From: \"\x1b[31mPayPal\x1b[0m\" <a@gmail.com>\nSubject: \x1b]0;pwned\x07 urgent\n\nhi"
        report = analyze_email(raw, opts)
        assert "\x1b" not in render_text([report], color=False)
        assert "\x07" not in render_text([report], color=False)
