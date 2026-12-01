"""Brands that phishers like to impersonate, with their genuine domains."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, Tuple


@dataclass(frozen=True)
class Brand:
    name: str
    labels: Tuple[str, ...]  # names used in look-alike matching, e.g. "paypal"
    domains: frozenset  # genuine registered domains


def _b(name: str, labels: str, domains: str) -> Brand:
    return Brand(name, tuple(labels.split()), frozenset(domains.split()))


DEFAULT_BRANDS: Tuple[Brand, ...] = (
    _b("PayPal", "paypal",
       "paypal.com paypal.me paypal.es paypal.de paypal.fr paypal.it paypal.co.uk "
       "paypalobjects.com"),
    _b("Google", "google gmail youtube",
       "google.com google.es google.co.uk google.de google.fr google.it google.com.mx "
       "google.com.ar google.ca google.com.au google.co.in google.com.br googleapis.com "
       "gstatic.com googleusercontent.com googlemail.com gmail.com youtube.com youtu.be "
       "goo.gl withgoogle.com googlevideo.com ggpht.com"),
    _b("Microsoft", "microsoft outlook office365 onedrive hotmail",
       "microsoft.com microsoftonline.com office.com office365.com outlook.com live.com "
       "hotmail.com msn.com bing.com azure.com windows.com windowsazure.com sharepoint.com "
       "onedrive.com skype.com xbox.com office.net microsoft365.com 1drv.ms msauth.net "
       "microsoftstore.com live.net"),
    _b("Apple", "apple icloud", "apple.com icloud.com me.com mac.com cdn-apple.com"),
    _b("Amazon", "amazon",
       "amazon.com amazon.co.uk amazon.de amazon.es amazon.fr amazon.it amazon.ca "
       "amazon.com.mx amazon.com.au amazon.co.jp amazon.in amazon.com.br amazon.nl "
       "amazon.se amazon.pl amazon.sa amazon.ae amazon.sg amazon.com.tr amazon.com.be "
       "amazonaws.com amazon-adsystem.com media-amazon.com ssl-images-amazon.com a.co "
       "amzn.to amzn.com primevideo.com"),
    _b("Meta", "facebook instagram whatsapp messenger",
       "facebook.com fb.com fb.me fbcdn.net instagram.com whatsapp.com whatsapp.net "
       "wa.me meta.com messenger.com threads.net"),
    _b("Netflix", "netflix", "netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net"),
    _b("LinkedIn", "linkedin", "linkedin.com lnkd.in licdn.com"),
    _b("Dropbox", "dropbox", "dropbox.com dropboxusercontent.com db.tt dropboxmail.com"),
    _b("GitHub", "github", "github.com githubusercontent.com githubassets.com"),
    _b("Adobe", "adobe", "adobe.com adobe.io adobelogin.com"),
    _b("DocuSign", "docusign", "docusign.com docusign.net"),
    _b("WeTransfer", "wetransfer", "wetransfer.com we.tl"),
    _b("Chase", "chase", "chase.com jpmorganchase.com jpmorgan.com"),
    _b("Bank of America", "bankofamerica", "bankofamerica.com bofa.com"),
    _b("Wells Fargo", "wellsfargo", "wellsfargo.com wf.com"),
    _b("Citibank", "citibank", "citi.com citibank.com citigroup.com"),
    _b("HSBC", "hsbc", "hsbc.com hsbc.co.uk hsbc.es hsbc.com.mx"),
    _b("Santander", "santander",
       "santander.com santander.es santander.co.uk santander.com.mx santanderbank.com"),
    _b("BBVA", "bbva", "bbva.com bbva.es bbva.mx bbva.com.ar"),
    _b("CaixaBank", "caixabank lacaixa", "caixabank.com caixabank.es lacaixa.es"),
    _b("Banco Sabadell", "sabadell bancsabadell", "bancsabadell.com sabadell.com"),
    _b("Barclays", "barclays", "barclays.co.uk barclays.com barclaycard.co.uk"),
    _b("Revolut", "revolut", "revolut.com revolut.me"),
    _b("Mastercard", "mastercard", "mastercard.com"),
    _b("Bizum", "bizum", "bizum.es"),
    _b("Binance", "binance", "binance.com binance.us"),
    _b("Coinbase", "coinbase", "coinbase.com"),
    _b("MetaMask", "metamask", "metamask.io"),
    _b("Trezor", "trezor", "trezor.io"),
    _b("Kraken", "kraken", "kraken.com"),
    _b("DHL", "dhl", "dhl.com dhl.de dhl.es dhl.co.uk dhl.fr dhl.it dhl.com.mx"),
    _b("FedEx", "fedex", "fedex.com"),
    _b("UPS", "ups", "ups.com"),
    _b("USPS", "usps", "usps.com usps.gov"),
    _b("Correos", "correos correosexpress", "correos.es correos.com correosexpress.com"),
    _b("SEUR", "seur", "seur.com"),
    _b("Royal Mail", "royalmail", "royalmail.com"),
    _b("Agencia Tributaria", "agenciatributaria",
       "agenciatributaria.gob.es agenciatributaria.es"),
    _b("eBay", "ebay", "ebay.com ebay.es ebay.co.uk ebay.de ebay.fr ebay.it ebayimg.com"),
    _b("Walmart", "walmart", "walmart.com walmart.ca"),
    _b("MercadoLibre", "mercadolibre mercadopago",
       "mercadolibre.com mercadolibre.com.mx mercadolibre.com.ar mercadolibre.cl "
       "mercadopago.com"),
    _b("Spotify", "spotify", "spotify.com scdn.co spoti.fi"),
    _b("Steam", "steampowered steamcommunity",
       "steampowered.com steamcommunity.com steamstatic.com"),
    _b("Zoom", "zoom", "zoom.us zoom.com zoomgov.com"),
    _b("Slack", "slack", "slack.com slack-edge.com"),
    _b("Telegram", "telegram", "telegram.org t.me telegram.me"),
    _b("X (Twitter)", "twitter", "twitter.com x.com t.co twimg.com"),
    _b("TikTok", "tiktok", "tiktok.com tiktokv.com tiktokcdn.com"),
    _b("Discord", "discord", "discord.com discord.gg discordapp.com discord.media"),
    _b("Roblox", "roblox", "roblox.com rbxcdn.com"),
    _b("Epic Games", "epicgames", "epicgames.com unrealengine.com"),
    _b("Twitch", "twitch", "twitch.tv twitchcdn.net ttvnw.net"),
    _b("PlayStation", "playstation", "playstation.com sony.com"),
    _b("Nintendo", "nintendo", "nintendo.com nintendo.net"),
    _b("Disney+", "disneyplus", "disneyplus.com disney.com"),
    _b("Airbnb", "airbnb", "airbnb.com airbnb.es airbnb.co.uk"),
    _b("Booking.com", "booking", "booking.com bstatic.com"),
    _b("OpenAI", "openai chatgpt", "openai.com chatgpt.com oaistatic.com"),
    _b("Anthropic", "anthropic", "anthropic.com claude.ai claude.com"),
    _b("Cloudflare", "cloudflare", "cloudflare.com cloudflare.net cloudflareinsights.com"),
    _b("Stripe", "stripe", "stripe.com stripe.network"),
    _b("Shopify", "shopify", "shopify.com shopifycdn.com"),
    _b("GoDaddy", "godaddy", "godaddy.com"),
    _b("Namecheap", "namecheap", "namecheap.com"),
    _b("Vodafone", "vodafone",
       "vodafone.com vodafone.es vodafone.co.uk vodafone.de vodafone.it"),
    _b("Movistar", "movistar", "movistar.es movistar.com movistar.com.mx"),
    _b("Norton", "norton", "norton.com nortonlifelock.com"),
    _b("McAfee", "mcafee", "mcafee.com"),
)


def make_brand(domain: str) -> Brand:
    """Build a protected brand from one of the user's own domains."""
    domain = domain.strip().lower().strip(".")
    label = domain.split(".")[-2] if "." in domain else domain
    return Brand(domain, (label,), frozenset({domain}))


def build_index(brands: Iterable[Brand]) -> Dict[str, Brand]:
    """Map every genuine domain to its brand."""
    index: Dict[str, Brand] = {}
    for brand in brands:
        for domain in brand.domains:
            index.setdefault(domain, brand)
    return index


def lookup_known(host: str, index: Dict[str, Brand]) -> Brand | None:
    """Return the brand that owns ``host`` (or one of its parents), if any."""
    labels = host.lower().strip(".").split(".")
    for i in range(len(labels) - 1):
        brand = index.get(".".join(labels[i:]))
        if brand is not None:
            return brand
    return index.get(".".join(labels))
