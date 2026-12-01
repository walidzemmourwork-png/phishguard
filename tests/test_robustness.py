"""Hostile and malformed input must never crash the tool or make it hang."""

import random
import time

import pytest

from phishguard import Options, analyze_email, analyze_headers, analyze_url
from phishguard.domain_analyzer import analyze_domain, analyze_domain_report

ALPHABET = (
    list("abcdefghijklmnopqrstuvwxyz0123456789-._:/?#@%[]\\&=+ ")
    + ["xn--", "paypal", "http://", "https://", "hxxp", "[.]", "‮", "\x00", "\x1b", "а", "ø", "\U0001f600", "@", "%41"]
)


def random_text(rng, max_len=120):
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, max_len)))


@pytest.fixture(scope="module")
def rng():
    return random.Random(20260101)


def test_deeply_nested_mime_is_reported_not_fatal():
    depth = 3000
    parts = []
    for level in range(depth):
        parts.append("--b%d\nContent-Type: multipart/mixed; boundary=b%d\n\n" % (level, level + 1))
    raw = (
        "From: a@example.org\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n"
        + "".join(parts)
        + "--b%d\nContent-Type: text/plain\n\nhttps://example.org/\n" % depth
    )
    report = analyze_email(raw, Options())
    assert report.score >= 0  # either parsed fully or flagged as too deep


def test_fuzz_urls_and_domains(rng):
    opts = Options()
    for _ in range(600):
        text = random_text(rng)
        assert 0 <= analyze_url(text, opts).score <= 100
        analyze_domain(text, opts)
        analyze_domain_report(text, opts)


def test_fuzz_headers_and_messages(rng):
    opts = Options()
    for _ in range(300):
        block = "\n".join(
            "%s: %s" % (rng.choice(["From", "Reply-To", "Subject", "Received", "Authentication-Results", "Date", "X"]), random_text(rng))
            for _ in range(rng.randint(0, 6))
        )
        assert analyze_headers(block, opts).score >= 0
        assert analyze_email(block + "\n\n" + random_text(rng, 300), opts).score >= 0


def test_fuzz_random_bytes(rng):
    opts = Options()
    for _ in range(200):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 400)))
        assert analyze_email(data, opts).score >= 0
        assert analyze_headers(data, opts).score >= 0


def slow_inputs():
    big = 1_000_000
    return {
        "huge-url-no-at": "http://example.org/?" + "a" * big,
        "huge-url-query": "http://example.org/?" + "a=b&" * (big // 4),
        "huge-host": "http://" + "a." * (big // 2) + "com/",
        "huge-host-single-label": "http://" + "a" * big + ".com/",
        "many-brackets": "hxxp://" + "[.]" * (big // 3),
        "many-at": "http://" + "@" * big,
        "many-percent": "http://example.org/" + "%41" * (big // 3),
        "many-hyphens": "http://" + "a-" * (big // 2) + ".com",
    }


@pytest.mark.parametrize("name", sorted(slow_inputs()))
def test_pathological_urls_are_fast(name):
    started = time.monotonic()
    analyze_url(slow_inputs()[name], Options())
    assert time.monotonic() - started < 5


def test_pathological_headers_are_fast():
    opts = Options()
    big = 1_000_000
    blocks = [
        "From: " + "a" * big + "\n",
        'From: "' + "a" * big + '" <x@example.org>\n',
        'From: "' + "a." * (big // 2) + '" <x@example.org>\n',
        'From: "' + "x@" * (big // 2) + '" <x@example.org>\n',
        "Subject: " + "URGENT " * (big // 7) + "\nFrom: a@example.org\n",
        "Authentication-Results: " + "spf=" * (big // 4) + "\nFrom: a@example.org\n",
        "Received: " + "[1.1.1.1]" * (big // 9) + "\nFrom: a@example.org\n",
    ]
    started = time.monotonic()
    for block in blocks:
        analyze_headers(block, opts)
    assert time.monotonic() - started < 10


def test_pathological_bodies_are_fast():
    opts = Options()
    big = 1_000_000
    bodies = [
        "http://" * (big // 7),
        "www." * (big // 4),
        "<a href='https://example.org'>" * 20000,
        "<a href='https://example.org'>" + "a." * (big // 2) + "</a>",
        "enter your " * (big // 11),
    ]
    started = time.monotonic()
    for body in bodies:
        raw = "From: a@example.org\nContent-Type: text/html\n\n" + body
        analyze_email(raw, opts)
    assert time.monotonic() - started < 15
