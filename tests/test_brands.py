"""Data-quality tests for the built-in brand catalogue."""

import re
from collections import Counter

import pytest

from conftest import by_rule, rules
from phishguard import Options, Severity
from phishguard.brands import DEFAULT_BRANDS, EXACT_ONLY_LABELS, build_index, lookup_known
from phishguard.data import SHARED_HOSTING
from phishguard.domain_analyzer import analyze_domain

DOMAIN_RE = re.compile(r"^(?:[a-z0-9]+(?:-[a-z0-9]+)*\.)+[a-z]{2,}$")
LABEL_RE = re.compile(r"^[a-z0-9]+$")

ALL_DOMAINS = sorted({d for b in DEFAULT_BRANDS for d in b.domains})
ALL_LABELS = sorted({(b.name, lb) for b in DEFAULT_BRANDS for lb in b.labels})


@pytest.fixture(scope="module")
def opts():
    return Options()


class TestCatalogueShape:
    def test_is_broad(self):
        assert len(DEFAULT_BRANDS) >= 300

    def test_names_are_unique(self):
        names = [b.name for b in DEFAULT_BRANDS]
        assert [n for n, c in Counter(names).items() if c > 1] == []

    def test_labels_are_clean(self):
        for brand in DEFAULT_BRANDS:
            assert brand.labels, brand.name
            assert len(set(brand.labels)) == len(brand.labels), brand.name
            for label in brand.labels:
                assert LABEL_RE.match(label), (brand.name, label)
                assert len(label) >= 3, (brand.name, label)

    def test_a_label_belongs_to_one_brand(self):
        owners = {}
        for brand in DEFAULT_BRANDS:
            for label in brand.labels:
                assert owners.setdefault(label, brand.name) == brand.name, label

    def test_domains_are_well_formed(self):
        for brand in DEFAULT_BRANDS:
            assert brand.domains, brand.name
            for domain in brand.domains:
                assert DOMAIN_RE.match(domain), (brand.name, domain)

    def test_a_domain_belongs_to_one_brand(self):
        owners = {}
        for brand in DEFAULT_BRANDS:
            for domain in brand.domains:
                assert owners.setdefault(domain, brand.name) == brand.name, domain

    def test_exact_only_labels_exist(self):
        known = {lb for _, lb in ALL_LABELS}
        assert EXACT_ONLY_LABELS <= known


class TestGenuineDomains:
    @pytest.mark.parametrize("domain", ALL_DOMAINS)
    def test_never_flagged(self, opts, domain):
        assert analyze_domain(domain, opts) == []
        if domain in SHARED_HOSTING:
            return  # anyone can create a sub-domain there, so they are not trusted
        assert analyze_domain("www." + domain, opts) == []
        assert analyze_domain("login.secure." + domain, opts) == []

    def test_lookup_finds_owner(self):
        index = build_index(DEFAULT_BRANDS)
        assert lookup_known("accounts.google.com", index).name == "Google"
        assert lookup_known("sede.agenciatributaria.gob.es", index).name == "Agencia Tributaria"
        assert lookup_known("evil-google.com", index) is None


class TestImpersonationIsDetected:
    @pytest.mark.parametrize("name,label", ALL_LABELS)
    def test_combosquat(self, opts, name, label):
        findings = analyze_domain("%s-login.example" % label, opts)
        assert any(f.rule == "lookalike-combosquat" and f.severity == Severity.HIGH for f in findings)

    @pytest.mark.parametrize("name,label", ALL_LABELS)
    def test_brand_in_subdomain(self, opts, name, label):
        assert "brand-in-subdomain" in rules(analyze_domain("%s.com.evil.example" % label, opts))

    @pytest.mark.parametrize("name,label", ALL_LABELS)
    def test_same_name_other_tld(self, opts, name, label):
        found = rules(analyze_domain("%s.example" % label, opts))
        assert any(r.startswith("lookalike-") for r in found), label

    @pytest.mark.parametrize(
        "name,label", [(n, lb) for n, lb in ALL_LABELS if "o" in lb or "l" in lb]
    )
    def test_character_swap(self, opts, name, label):
        swapped = label.replace("o", "0", 1) if "o" in label else label.replace("l", "1", 1)
        findings = analyze_domain(swapped + ".example", opts)
        assert any(f.rule == "lookalike-homoglyph" for f in findings), swapped

    @pytest.mark.parametrize(
        "name,label",
        [(n, lb) for n, lb in ALL_LABELS if len(lb) >= 6 and lb not in EXACT_ONLY_LABELS],
    )
    def test_typosquat(self, opts, name, label):
        findings = analyze_domain(label + "x.example", opts)
        assert any(f.rule.startswith("lookalike-") for f in findings), label
        assert by_rule(findings, "lookalike-typosquat") or by_rule(findings, "lookalike-combosquat")

    @pytest.mark.parametrize("name,label", [(n, lb) for n, lb in ALL_LABELS if lb in EXACT_ONLY_LABELS])
    def test_exact_only_labels_skip_edit_distance(self, opts, name, label):
        findings = analyze_domain(label + "x.example", opts)
        assert "lookalike-typosquat" not in rules(findings)


# Well-known sites that are not in the catalogue: none may look like a brand.
BENIGN_DOMAINS = """
wikipedia.org wikimedia.org mozilla.org python.org debian.org ubuntu.com archlinux.org
kernel.org gnu.org apache.org nginx.org openssl.org curl.se postgresql.org mysql.com
mongodb.com redis.io elastic.co grafana.com prometheus.io kubernetes.io terraform.io
hashicorp.com ansible.com stackoverflow.com stackexchange.com ycombinator.com
news.ycombinator.com nytimes.com washingtonpost.com theguardian.com bbc.co.uk bbc.com
reuters.com bloomberg.com economist.com ft.com wsj.com elpais.com elmundo.es abc.es
lavanguardia.com elconfidencial.com 20minutos.es rtve.es lemonde.fr lefigaro.fr
spiegel.de zeit.de repubblica.it corriere.it nos.nl duckduckgo.com startpage.com
openstreetmap.org imdb.com rottentomatoes.com goodreads.com archive.org gutenberg.org
arxiv.org nature.com sciencemag.org pubmed.gov nih.gov nasa.gov noaa.gov cdc.gov
who.int un.org europa.eu worldbank.org imf.org mit.edu stanford.edu harvard.edu
ox.ac.uk cam.ac.uk ucm.es upm.es uned.es ugr.es coursera.org udemy.com edx.org
khanacademy.org duolingo.com medium.com substack.com wordpress.org blogger.com
tumblr.com vimeo.com dailymotion.com soundcloud.com bandcamp.com last.fm
shazam.com genius.com producthunt.com techcrunch.com theverge.com wired.com
arstechnica.com engadget.com xataka.com hipertextual.com genbeta.com
slashdot.org lwn.net phoronix.com tomshardware.com anandtech.com gsmarena.com
cnet.com zdnet.com pcworld.com lifehacker.com howtogeek.com ifixit.com
digitalocean.com linode.com vultr.com heroku.com render.com netlify.com vercel.com
fastly.com akamai.com sentry.io datadoghq.com newrelic.com pagerduty.com
twilio.com sendgrid.com mailgun.com postmarkapp.com intercom.com drift.com
asana.com monday.com clickup.com airtable.com basecamp.com todoist.com evernote.com
grammarly.com deepl.com wolframalpha.com weather.com accuweather.com
tripit.com kayak.com skyscanner.net momondo.com trivago.com rome2rio.com
alltrails.com strava.com garmin.com fitbit.com peloton.com myfitnesspal.com
opentable.com yelp.com foursquare.com zillow.com redfin.com realtor.com
craigslist.org gumtree.com kleinanzeigen.de marktplaats.nl
nespresso.com starbucks.com mcdonalds.com burgerking.com kfc.com dominos.com
nike.com adidas.com puma.com zara.com hm.com uniqlo.com mango.com primark.com
renault.com peugeot.com seat.com volkswagen.com bmw.com mercedes-benz.com toyota.com
cocacola.com pepsi.com nestle.com unilever.com danone.com
""".split()


class TestBenignDomains:
    @pytest.mark.parametrize("domain", BENIGN_DOMAINS)
    def test_not_mistaken_for_a_brand(self, opts, domain):
        found = {
            f.rule
            for f in analyze_domain(domain, opts)
            if f.rule.startswith("lookalike") or f.rule == "brand-in-subdomain"
        }
        assert not found, (domain, found)
