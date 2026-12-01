# phishguard

Heuristic phishing detection for **URLs**, **look-alike domains** and **e-mail**
(headers, links and attachments). Pure Python, no runtime dependencies, offline by
default.

```text
$ phishguard url "https://paypa1-secure-login.example/verify?user=a@b.c"
== url: hxxps://paypa1-secure-login[.]example/verify?user=a@b.c ==
Verdict: SUSPICIOUS (score 40/100)

  [HIGH  ] lookalike-combosquat  imitates PayPal: combines the brand name 'paypal' with extra words ('paypa1-secure-login')
           registered domain: paypa1-secure-login.example
  [LOW   ] email-in-url  an e-mail address is embedded in the link (victim pre-fill is common in credential phishing)
```

It explains *why* something looks wrong (every finding has a stable rule id, a
severity and evidence) instead of returning an opaque score, so you can tune,
audit and trust it.

> **Heuristics, not a verdict.** "Low risk" does not mean safe, and a high score is
> a reason to investigate, not proof. Use it to triage, alongside reputation feeds
> and your own judgement. See [Limitations](#limitations).

## What it checks

| Area | Examples |
|---|---|
| **URLs** | `user@host` tricks (`paypal.com@evil.example`), backslash parser confusion, raw/obfuscated IPs (`0x7f.1`, `3232235777`), punycode, open-redirect parameters, `javascript:`/`data:` links, shorteners, plain-HTTP login pages, defanged input (`hxxp`, `[.]`) |
| **Look-alike domains** | homoglyphs (`paypa1`, `rnicrosoft`, Cyrillic `а`), typosquats (`paypall`), combosquats (`paypal-secure-login`, also with Spanish, Portuguese, French, German and Italian words), same name on another TLD (`paypal.co`), brand in the sub-domain (`paypal.com.evil.example`), mixed-script IDN labels, free-hosting abuse (`paypal.github.io`) against a [built-in catalogue](#brand-catalogue) of about 400 brands |
| **E-mail headers** | display-name impersonation, `Reply-To` / `Return-Path` mismatches, SPF / DKIM / DMARC results and alignment, duplicate `From` headers, `Received` chain anomalies, forged dates, pressure language (English and Spanish) |
| **E-mail body** | link text that shows one site while the link goes to another, password fields and forms, scripts/iframes/meta-refresh, credential requests, every link analysed individually |
| **Attachments** | executables, `invoice.pdf.exe` double extensions, right-to-left-override names, macro/HTML/ISO files, archives, SHA-256 of each file |
| **Optional online** | DNS resolution, domain registration age (RDAP), TLS certificate sanity |

The full list of rules is in [docs/rules.md](docs/rules.md).

## Install

```bash
pip install git+https://github.com/walidzemmourwork-png/phishguard.git
```

Or from a clone:

```bash
git clone https://github.com/walidzemmourwork-png/phishguard.git
cd phishguard
pip install -e ".[dev]"
```

Requires Python 3.9 or newer.

## Usage

```bash
# URLs (defanged input is accepted)
phishguard url "hxxps://paypa1-secure-login[.]example/verify"
phishguard url -f urls.txt            # one per line, '-' reads stdin

# Domains
phishguard domain rnicrosoft.com paypal.github.io

# Whole e-mails (.eml) and bare header blocks
phishguard email suspicious.eml
phishguard headers headers.txt

# Protect your own domain too
phishguard domain acmecorb.com --protect acmecorp.com

# Machine-readable output and CI gating
phishguard email suspicious.eml --json
phishguard url "$LINK" --fail-on suspicious   # exit status 1 when it is
```

Try it on the bundled samples (synthetic, using reserved `.example` domains):

```bash
phishguard email examples/phishing.eml
phishguard email examples/legitimate.eml
```

### Options

| Option | Purpose |
|---|---|
| `--json` | JSON output (`schema_version: 1`) |
| `--fail-on suspicious\|phishing` | exit with status 1 when any result reaches the level |
| `--protect DOMAIN` | also detect look-alikes of your own domain (repeatable) |
| `--protect-file PATH` | the same, with one domain per line from a file |
| `--online` | also resolve DNS and look up the domain's registration date |
| `--tls` | also do a TLS handshake with the host (implies `--online`) |
| `--timeout SECONDS` | network time-out (default 5) |
| `--no-defang` | print URLs as they are |
| `--no-color` | never colourise (colour is also off when piped or when `NO_COLOR` is set) |

Exit status: `0` normally, `1` when `--fail-on` triggers, `2` on usage or input
errors.

## Brand catalogue

[`catalog.py`](src/phishguard/catalog.py) lists about 400 brands and 800 genuine
domains that phishers impersonate, grouped by region:

| Group | Covers |
|---|---|
| Global tech and finance | Microsoft, Google, Apple, Amazon, Meta, PayPal, developer and SaaS tools, password managers, payment apps, crypto exchanges and wallets |
| Global consumer | streaming, gaming, social networks, marketplaces, travel and airlines |
| Logistics | DHL, FedEx, UPS, USPS, DPD and similar |
| Europe | Spain (banks, Correos, Movistar, utilities, Bizum), Portugal, France, Germany, Italy, Benelux, UK and Ireland, Poland, Turkey, Russia, Ukraine |
| Americas | United States, Canada, Mexico, Brazil, Argentina, Colombia, Chile, Peru |
| Asia-Pacific | Australia, India, Japan, Korea, China, South-East Asia |
| Middle East and Africa | Gulf and South African banks, M-Pesa, Flutterwave, Paystack |
| Governments | Agencia Tributaria, DGT, Seguridad Social, HMRC and gov.uk, NHS, Agenzia delle Entrate, INPS, Gosuslugi |

Tests check that every genuine domain is left alone, that the impersonation of
every brand is caught, and that a few hundred well-known unrelated sites are not
mistaken for a brand. A genuine domain missing from the list (a regional domain,
say) is reported as a look-alike, so please open an issue or pull request with it.
Protect your own domains with `--protect DOMAIN` or `--protect-file domains.txt`
(one domain per line).

## How scoring works

Each finding adds points by severity: **INFO** 0, **LOW** 5, **MEDIUM** 15,
**HIGH** 35 (capped at 100). 20+ is *suspicious*, 50+ is *likely phishing*. An
e-mail scores its own findings plus its single riskiest link: one bad link
condemns a message, the rest only corroborate it.

## Use as a library

```python
from phishguard import Options, analyze_email, analyze_url

opts = Options()                       # offline; Options(online=True) to look things up
report = analyze_url("http://paypal.com@evil.example/login", opts)
print(report.verdict.value, report.score)
for finding in report.findings:
    print(finding.severity.label, finding.rule, finding.message)

with open("suspicious.eml", "rb") as handle:
    mail = analyze_email(handle.read(), opts, "suspicious.eml")
print(mail.to_dict())                  # JSON-serialisable
```

## Safety and privacy

* **The suspicious page is never requested.** No HTTP request is ever sent to a
  link under analysis.
* **Offline by default.** With no flags, nothing leaves your machine.
* `--online` resolves the host with your normal DNS resolver and asks the public
  RDAP bootstrap service (`rdap.org`) when the domain was registered; both learn
  which domain you are investigating. Known genuine brand domains are skipped.
* `--tls` additionally performs a TLS handshake (and nothing more) with the host,
  which reveals your IP address to it. It only connects to public IP addresses,
  and to the address it resolved itself.
* Output is sanitised: control characters, ANSI escapes and bidi overrides found in
  hostile e-mails are escaped before they reach your terminal, and URLs are
  printed defanged (`hxxps://evil[.]example`) so they cannot be clicked by accident.
* Input size and work are bounded (25 MB per file, capped MIME parts, links and
  regex input) so a hostile message cannot hang or exhaust the tool.

## Limitations

* The brand catalogue ([`catalog.py`](src/phishguard/catalog.py)) and the data lists
  ([`data.py`](src/phishguard/data.py)) are curated by hand and cannot be complete.
  Add your own brands with `--protect`.
* The public-suffix handling is a built-in subset, so unusual suffixes can be
  mis-split.
* Content hosted on a genuine, trusted domain (a phishing page on a legitimate
  file-sharing or form service) cannot be told apart by the name alone.
* It does not render pages, scan attachment contents, follow redirects or query
  threat-intelligence feeds. Use it as one signal among several.
* Look-alike matching favours precision on longer brand names; very short names
  are only matched as whole words.

## Development

```bash
pip install -e ".[dev]"
pytest                 # unit, CLI, fuzz and docs-consistency tests
ruff check src tests
```

`tests/test_docs.py` fails if a rule in the code is missing from
[docs/rules.md](docs/rules.md) or the other way round.

Contributions that add brands, rules or false-positive fixes are welcome; please
include a test for each.

## Responsible use

phishguard is a defensive triage tool. Only analyse messages and links you are
entitled to inspect, and treat suspicious samples as hostile: do not open links or
attachments on a machine you care about.

## License

[MIT](LICENSE)
