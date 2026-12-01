# Detection rules

Every finding carries a stable rule id, a severity and a plain-language message.
Severities add points to the 0-100 risk score: **INFO** 0, **LOW** 5,
**MEDIUM** 15, **HIGH** 35. A score of 20 or more is *suspicious*, 50 or more is
*likely phishing*. For an e-mail, the score is its own findings plus the score of
its riskiest link.

These are heuristics tuned to be explainable, not a reputation feed. Treat them as
reasons to look closer.

## URL rules

| Rule | Severity | Meaning |
|---|---|---|
| `assumed-scheme` | INFO | No scheme was given, so `http://` was assumed. |
| `backslash-in-host` | HIGH with `@`, else MEDIUM | A backslash in the host part: browsers read it as `/`, other parsers do not, which hides the real destination. |
| `brand-in-path` | LOW | A known brand name appears in the path or query of a site that is not that brand's. |
| `dangerous-scheme` | HIGH | `javascript:`, `data:`, `vbscript:`, `file:` or `blob:` links. |
| `email-in-url` | LOW | An e-mail address is embedded in the link (victim pre-fill). |
| `empty-url` | LOW | The input is empty. |
| `encoded-host` | MEDIUM | The host name is percent-encoded. |
| `hidden-characters` | MEDIUM | Control, invisible or direction-changing characters in the URL. |
| `insecure-scheme` | LOW | Plain `http://`. |
| `invalid-port` | MEDIUM | The port is not a valid number. |
| `long-url` | LOW | More than 200 characters. |
| `no-host` | MEDIUM | The URL has no host. |
| `no-tls-sensitive` | MEDIUM | Plain HTTP to what looks like a login or payment page. |
| `non-standard-port` | LOW | A port other than 80 or 443. |
| `non-web-link` | INFO | `mailto:`, `tel:` or `sms:` link. |
| `non-web-scheme` | LOW | Any other non-HTTP scheme. |
| `odd-host-characters` | LOW | Unusual characters in the host name. |
| `open-redirect-param` | MEDIUM | A query parameter such as `url=` or `next=` sends the visitor to another site. |
| `sensitive-keywords` | LOW | Two or more words such as `login`, `verify` or `password`. |
| `unparseable-url` | MEDIUM | The URL is malformed. |
| `userinfo-in-url` | MEDIUM | Credentials before the host (`user:pass@host`). |
| `userinfo-spoof` | HIGH | The text before `@` looks like a domain (`paypal.com@evil.example`). |

## Domain rules

These also run on the sender, `Reply-To` and `Return-Path` domains of e-mail, with
the message prefixed by the role ("sender domain: ...").

| Rule | Severity | Meaning |
|---|---|---|
| `brand-in-subdomain` | HIGH | A brand name sits in the sub-domain of an unrelated domain (`paypal.com.evil.example`). |
| `idn-domain` | MEDIUM | Internationalised (non-ASCII or punycode) domain name. |
| `idn-mixed-script` | HIGH | One label mixes writing systems, e.g. Latin with Cyrillic. |
| `ip-host` | HIGH (IPv6: MEDIUM) | A raw IP address instead of a name. |
| `ip-host-obfuscated` | HIGH | An IP written as hex, octal or a single integer. |
| `lookalike-combosquat` | HIGH with words like `login`, else MEDIUM | A brand name combined with extra words (`paypal-secure-login.example`). |
| `lookalike-contains-brand` | LOW | A long brand name appears inside the domain label. |
| `lookalike-homoglyph` | HIGH | The label reads as a brand through look-alike characters (`paypa1`, `rnicrosoft`, Cyrillic letters). |
| `lookalike-same-name` | MEDIUM (HIGH on shared hosting) | The brand's name on a domain that is not one of its known domains (`paypal.co`). |
| `lookalike-typosquat` | HIGH for one edit, MEDIUM for two | One or two typos away from a brand (`paypall`). |
| `many-hyphens` | LOW | Three or more hyphens in the registrable label. |
| `many-subdomains` | LOW (4+ levels), MEDIUM (6+) | Unusually deep host name. |
| `numeric-domain` | LOW | A label that is mostly digits. |
| `random-looking-domain` | LOW | A long label with long consonant runs or mixed digits. |
| `shared-hosting` | LOW | Hosted on a free/shared service such as `github.io` or `pages.dev`. |
| `suspicious-tld` | LOW | A top-level domain with a poor abuse record. |
| `url-shortener` | MEDIUM | A link shortener hides the destination. |

## E-mail header rules

| Rule | Severity | Meaning |
|---|---|---|
| `auth-results-missing` | LOW | No SPF/DKIM/DMARC results to rely on. |
| `date-invalid` | LOW | The `Date` header cannot be parsed. |
| `date-missing` | LOW | No `Date` header. |
| `date-skew` | LOW | `Date` differs from the delivery time by more than two days. |
| `display-name-brand-mismatch` | HIGH | The display name names a brand but the mail comes from elsewhere (or from a free mail provider). |
| `display-name-domain-mismatch` | MEDIUM | The display name mentions a domain other than the sender's. |
| `display-name-email-mismatch` | HIGH | The display name shows an address at a different domain than the real sender. |
| `dkim-fail` | MEDIUM | The DKIM signature is invalid. |
| `dkim-inconclusive` | LOW | DKIM missing or neutral. |
| `dkim-misaligned` | LOW | A valid DKIM signature that belongs to another domain, with DMARC not passing. |
| `dmarc-fail` | HIGH | DMARC failed. |
| `dmarc-inconclusive` | LOW | DMARC missing or inconclusive. |
| `duplicate-from` | HIGH | More than one `From` header (a known spoofing trick). |
| `duplicate-header` | MEDIUM | Another header that must be unique appears several times. |
| `fake-reply-subject` | LOW | `Re:`/`Fwd:` subject without `In-Reply-To` or `References`. |
| `from-invalid` | MEDIUM | `From` has no valid domain. |
| `from-missing` | MEDIUM | No `From` header. |
| `message-id-missing` | LOW | No `Message-ID`. |
| `multiple-from-addresses` | MEDIUM | `From` lists several addresses. |
| `origin-ip` | INFO | The earliest public hop in the `Received` chain, for reputation look-ups. |
| `received-out-of-order` | LOW | `Received` timestamps run backwards. |
| `reply-to-mismatch` | HIGH if the reply address is free mail, else MEDIUM | Replies go to a different organisation. |
| `return-path-mismatch` | LOW | The envelope sender belongs to another organisation (common with mailing services). |
| `shouting-subject` | LOW | The subject is mostly capitals. |
| `spf-fail` | MEDIUM | SPF failed. |
| `spf-inconclusive` | LOW | SPF returned none, neutral or an error. |
| `spf-misaligned` | LOW | SPF passes for a domain that is not the `From` domain, with DMARC not passing. |
| `spf-softfail` | LOW | SPF soft-failed. |
| `urgent-subject` | LOW (one phrase), MEDIUM (several) | Pressure language in the subject, in English or Spanish. |

Only the topmost `Authentication-Results` header is used, because lower ones can be
forged by the sender.

## E-mail body and attachment rules

| Rule | Severity | Meaning |
|---|---|---|
| `attachment-archive` | LOW | An archive; inspect its contents first. |
| `attachment-double-extension` | HIGH | `invoice.pdf.exe` style names. |
| `attachment-executable` | HIGH | An executable or script. |
| `attachment-hidden-characters` | HIGH | Invisible or right-to-left override characters in the file name. |
| `attachment-info` | INFO | Name, size and SHA-256 of each attachment, for look-ups. |
| `attachment-risky-type` | MEDIUM | Macro documents, HTML, disk images and similar. |
| `credential-request` | LOW | The text asks for credentials or personal data. |
| `html-form` | MEDIUM | An HTML form in the body. |
| `html-iframe` | MEDIUM | An embedded frame. |
| `html-meta-refresh` | MEDIUM | An automatic redirect. |
| `html-password-form` | HIGH | A password field in the body. |
| `html-script` | MEDIUM | JavaScript in the body. |
| `link-text-mismatch` | HIGH | The visible link text shows one site, the link goes to another. |
| `link-tracker` | LOW | The same mismatch, but through a known e-mail tracking service. |
| `mime-too-deep` | MEDIUM | The MIME structure is nested so deeply that it cannot be analysed (an evasion trick). |
| `social-engineering-language` | MEDIUM | Pressure language plus a request for credentials. |
| `urgent-language` | LOW | Three or more pressure phrases. |

## Online rules (`--online`, `--tls`)

| Rule | Severity | Meaning |
|---|---|---|
| `dns-unresolved` | INFO | The host does not resolve. |
| `domain-age-unknown` | INFO | The registration date could not be determined. |
| `new-domain` | HIGH under 7 days, MEDIUM under 30, LOW under 90 | Recently registered domain. |
| `resolves-to-private-ip` | MEDIUM | A public link that resolves to a private or loopback address. |
| `tls-invalid` | MEDIUM | The certificate is not trusted. |
| `tls-new-certificate` | LOW | The certificate was issued less than a week ago. |
| `tls-unreachable` | INFO | No TLS handshake on port 443. |
