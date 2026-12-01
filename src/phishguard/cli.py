"""Command-line interface."""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import List, Optional, Sequence

from ._version import __version__
from .brands import DEFAULT_BRANDS, make_brand
from .config import Options
from .domain_analyzer import analyze_domain_report
from .email_analyzer import analyze_email, analyze_headers
from .models import Report, Verdict
from .render import render_json, render_text
from .url_analyzer import analyze_url

MAX_INPUT_BYTES = 25 * 1024 * 1024
MAX_URL_LINES = 5000
_DOMAIN_ARG = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9\-]+\.)+[a-z0-9\-]{2,63}$", re.IGNORECASE)

_EPILOG = """\
examples:
  phishguard url "hxxps://paypa1-secure-login[.]example/verify?user=a@b.c"
  phishguard domain rnicrosoft-support.example --protect mycompany.com
  phishguard email suspicious.eml --json
  phishguard headers headers.txt --online --fail-on suspicious

Nothing is sent over the network unless you pass --online (or --tls), and the
suspicious page itself is never requested.
"""


class _InputError(Exception):
    pass


def _common_parent() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    group = common.add_argument_group("analysis options")
    group.add_argument("--online", action="store_true",
                       help="also resolve DNS and look up the domain's registration date (RDAP)")
    group.add_argument("--tls", action="store_true",
                       help="also perform a TLS handshake with the host (implies --online; "
                            "reveals your IP address to it)")
    group.add_argument("--timeout", type=float, default=5.0, metavar="SECONDS",
                       help="network time-out (default: 5)")
    group.add_argument("--protect", action="append", default=[], metavar="DOMAIN",
                       help="also detect look-alikes of this domain of yours (repeatable)")
    group.add_argument("--protect-file", metavar="PATH",
                       help="like --protect, with one domain per line from a file "
                            "('#' starts a comment)")
    out = common.add_argument_group("output options")
    out.add_argument("--json", action="store_true", help="print machine-readable JSON")
    out.add_argument("--no-color", action="store_true", help="never use colour")
    out.add_argument("--no-defang", action="store_true",
                     help="print URLs as they are instead of defanged (hxxp://a[.]b)")
    out.add_argument("--fail-on", choices=("suspicious", "phishing"), metavar="LEVEL",
                     help="exit with status 1 if any result reaches this level "
                          "(suspicious or phishing)")
    return common


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="Heuristic phishing detection: URLs, look-alike domains and e-mail headers.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version="phishguard " + __version__)
    common = _common_parent()
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    url = sub.add_parser("url", parents=[common], help="analyse one or more URLs",
                         description="Analyse URLs. Defanged input (hxxp, [.]) is accepted.")
    url.add_argument("urls", nargs="*", metavar="URL")
    url.add_argument("-f", "--file", metavar="PATH",
                     help="read URLs from a file, one per line ('-' for stdin)")

    domain = sub.add_parser("domain", parents=[common], help="check domains for look-alikes")
    domain.add_argument("domains", nargs="+", metavar="DOMAIN")

    mail = sub.add_parser("email", parents=[common],
                          help="analyse .eml files (headers, links, attachments)")
    mail.add_argument("files", nargs="+", metavar="FILE", help=".eml file ('-' for stdin)")

    headers = sub.add_parser("headers", parents=[common], help="analyse a block of raw headers")
    headers.add_argument("file", metavar="FILE", help="text file with the headers ('-' for stdin)")
    return parser


def _read_bytes(path: str) -> bytes:
    try:
        if path == "-":
            data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        else:
            if os.path.getsize(path) > MAX_INPUT_BYTES:
                raise _InputError("%s is larger than %d MB" % (path, MAX_INPUT_BYTES // 1048576))
            with open(path, "rb") as handle:
                data = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise _InputError("cannot read %s: %s" % (path, exc.strerror or exc)) from exc
    if len(data) > MAX_INPUT_BYTES:
        raise _InputError("input is larger than %d MB" % (MAX_INPUT_BYTES // 1048576))
    return data


def _collect_urls(args: argparse.Namespace) -> List[str]:
    urls = list(args.urls)
    if args.file:
        text = _read_bytes(args.file).decode("utf-8", "replace")
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    if not urls:
        raise _InputError("no URLs given (pass URLs as arguments or use --file)")
    if len(urls) > MAX_URL_LINES:
        raise _InputError("too many URLs (limit %d)" % MAX_URL_LINES)
    return urls


def _build_options(args: argparse.Namespace, parser: argparse.ArgumentParser) -> Options:
    if not 0 < args.timeout <= 60:
        parser.error("--timeout must be between 0 and 60 seconds")
    protect = list(args.protect)
    if args.protect_file:
        try:
            text = _read_bytes(args.protect_file).decode("utf-8", "replace")
        except _InputError as exc:
            parser.error(str(exc))
        protect.extend(
            line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")
        )
    brands = list(DEFAULT_BRANDS)
    for value in protect:
        if not _DOMAIN_ARG.match(value.strip()):
            parser.error("expected a domain such as example.com to protect, got %r" % value[:80])
        brands.append(make_brand(value))
    return Options(brands=tuple(brands), online=args.online, tls=args.tls, timeout=args.timeout)


def _analyse(args: argparse.Namespace, opts: Options) -> List[Report]:
    if args.command == "url":
        return [analyze_url(u, opts) for u in _collect_urls(args)]
    if args.command == "domain":
        return [analyze_domain_report(d, opts) for d in args.domains]
    if args.command == "email":
        return [analyze_email(_read_bytes(f), opts, "stdin" if f == "-" else f) for f in args.files]
    return [analyze_headers(_read_bytes(args.file), opts, "stdin" if args.file == "-" else args.file)]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    opts = _build_options(args, parser)
    try:
        reports = _analyse(args, opts)
    except _InputError as exc:
        print("phishguard: error: %s" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(render_json(reports))
    else:
        color = (
            not args.no_color
            and sys.stdout.isatty()
            and "NO_COLOR" not in os.environ
            and os.environ.get("TERM") != "dumb"
        )
        print(render_text(reports, color=color, defang_urls=not args.no_defang))

    if args.fail_on:
        threshold = Verdict.LIKELY_PHISHING if args.fail_on == "phishing" else Verdict.SUSPICIOUS
        if any(r.verdict.rank >= threshold.rank for r in reports):
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
