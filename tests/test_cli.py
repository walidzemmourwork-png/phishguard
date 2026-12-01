import io
import json
import subprocess
import sys

import pytest

from phishguard import __version__
from phishguard.cli import main

PHISH_URL = "hxxps://paypa1-secure-login[.]example/verify"


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


CLICKABLE_URL = "https://paypa1-secure-login.example/verify"


def test_url_text_output_is_defanged(capsys):
    code, out, _ = run(capsys, "url", CLICKABLE_URL, "--no-color")
    assert code == 0
    assert "hxxps://paypa1-secure-login[.]example/verify" in out
    assert "https://paypa1" not in out
    assert "SUSPICIOUS" in out and "lookalike-combosquat" in out


def test_defanged_input_is_accepted(capsys):
    _, out, _ = run(capsys, "url", PHISH_URL, "--no-color")
    assert "lookalike-combosquat" in out


def test_no_defang_flag(capsys):
    _, out, _ = run(capsys, "url", CLICKABLE_URL, "--no-color", "--no-defang")
    assert "== url: https://paypa1-secure-login.example/verify ==" in out


def test_json_output_schema(capsys):
    code, out, _ = run(capsys, "url", PHISH_URL, "https://www.example.org/", "--json")
    document = json.loads(out)
    assert code == 0
    assert document["schema_version"] == 1 and document["version"] == __version__
    first, second = document["reports"]
    assert first["verdict"] == "suspicious" and first["score"] >= 20
    assert {"rule", "severity", "message"} <= set(first["findings"][0])
    assert second["verdict"] == "low-risk" and second["findings"] == []


def test_json_is_ascii_safe(capsys):
    _, out, _ = run(capsys, "url", "https://pаypal.com/‮", "--json")
    assert out.isascii()
    json.loads(out)


def test_fail_on(capsys):
    assert run(capsys, "url", PHISH_URL, "--fail-on", "suspicious")[0] == 1
    assert run(capsys, "url", PHISH_URL, "--fail-on", "phishing")[0] == 0
    assert run(capsys, "url", "http://0x7f.1/login", "--fail-on", "phishing")[0] == 1
    assert run(capsys, "url", "https://www.example.org/", "--fail-on", "suspicious")[0] == 0


def test_url_file_and_stdin(capsys, tmp_path, monkeypatch):
    path = tmp_path / "urls.txt"
    path.write_text("# comment\n\nhttps://www.example.org/\nhttp://0x7f.1/\n")
    code, out, _ = run(capsys, "url", "-f", str(path), "--json")
    assert [r["kind"] for r in json.loads(out)["reports"]] == ["url", "url"]
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"https://www.example.org/\n")))
    _, out, _ = run(capsys, "url", "-f", "-", "--json")
    assert len(json.loads(out)["reports"]) == 1


def test_no_urls_is_an_error(capsys):
    code, _, err = run(capsys, "url")
    assert code == 2 and "no URLs" in err


def test_domain_command(capsys):
    code, out, _ = run(capsys, "domain", "rnicrosoft.com", "github.com", "--json")
    reports = json.loads(out)["reports"]
    assert reports[0]["verdict"] == "suspicious" and reports[1]["score"] == 0


def test_protect_flag(capsys):
    _, out, _ = run(capsys, "domain", "acmecorb.com", "--protect", "acmecorp.com", "--json")
    assert any(f["rule"] == "lookalike-typosquat" for f in json.loads(out)["reports"][0]["findings"])


def test_protect_file(capsys, tmp_path):
    path = tmp_path / "mine.txt"
    path.write_text("# my domains\nacmecorp.com\n\nsecond-brand.org\n")
    _, out, _ = run(capsys, "domain", "acmecorb.com", "second-brand.com", "--protect-file", str(path), "--json")
    first, second = json.loads(out)["reports"]
    assert any(f["rule"] == "lookalike-typosquat" for f in first["findings"])
    assert any(f["rule"].startswith("lookalike-") for f in second["findings"])


def test_protect_file_errors(capsys, tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(["domain", "example.com", "--protect-file", str(tmp_path / "missing.txt")])
    assert exc.value.code == 2
    bad = tmp_path / "bad.txt"
    bad.write_text("not a domain\n")
    with pytest.raises(SystemExit) as exc:
        main(["domain", "example.com", "--protect-file", str(bad)])
    assert exc.value.code == 2


@pytest.mark.parametrize("value", ["not a domain", "x", "a/b.com", ""])
def test_protect_validation(capsys, value):
    with pytest.raises(SystemExit) as exc:
        main(["domain", "example.com", "--protect", value])
    assert exc.value.code == 2


@pytest.mark.parametrize("value", ["0", "-1", "999"])
def test_timeout_validation(value):
    with pytest.raises(SystemExit) as exc:
        main(["url", "https://example.org", "--timeout", value])
    assert exc.value.code == 2


def test_email_command(capsys, examples):
    code, out, _ = run(capsys, "email", str(examples / "phishing.eml"), str(examples / "legitimate.eml"), "--json")
    first, second = json.loads(out)["reports"]
    assert (first["verdict"], second["verdict"]) == ("likely-phishing", "low-risk")
    assert first["children"]


def test_email_from_stdin(capsys, examples, monkeypatch):
    data = (examples / "legitimate.eml").read_bytes()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    _, out, _ = run(capsys, "email", "-", "--json")
    assert json.loads(out)["reports"][0]["target"] == "stdin"


def test_headers_command(capsys, tmp_path):
    path = tmp_path / "h.txt"
    path.write_text('From: "PayPal" <x@gmail.com>\nSubject: hi\n')
    code, out, _ = run(capsys, "headers", str(path), "--no-color", "--fail-on", "suspicious")
    assert code == 1 and "display-name-brand-mismatch" in out


def test_missing_file(capsys):
    code, _, err = run(capsys, "email", "/nonexistent/file.eml")
    assert code == 2 and "cannot read" in err


def test_oversized_file_is_refused(capsys, tmp_path, monkeypatch):
    monkeypatch.setattr("phishguard.cli.MAX_INPUT_BYTES", 10)
    path = tmp_path / "big.eml"
    path.write_bytes(b"x" * 100)
    code, _, err = run(capsys, "email", str(path))
    assert code == 2 and "larger" in err


def test_online_flag_uses_network_hooks_only_when_asked(capsys, monkeypatch):
    calls = []
    monkeypatch.setattr("phishguard.online.default_resolve", lambda h, t: calls.append(h) or None)
    monkeypatch.setattr("phishguard.online.rdap_creation_date", lambda d, t: None)
    run(capsys, "domain", "somewhere.example")
    assert calls == []
    run(capsys, "domain", "somewhere.example", "--online")
    assert calls == ["somewhere.example"]


def test_color_only_on_tty(capsys, monkeypatch):
    _, out, _ = run(capsys, "url", PHISH_URL)
    assert "\x1b[" not in out  # capsys is not a TTY


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0 and __version__ in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "never requested" in capsys.readouterr().out


def test_module_entry_point():
    result = subprocess.run(
        [sys.executable, "-m", "phishguard", "--version"], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0 and __version__ in result.stdout
