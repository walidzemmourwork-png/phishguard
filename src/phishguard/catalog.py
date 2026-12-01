"""The built-in catalogue of brands that phishers like to impersonate.

Each brand lists the names used for look-alike matching (``labels``) and its
genuine registered domains. Only add a domain you are sure belongs to the brand:
a genuine domain missing from the list is reported as a look-alike of the brand.
Labels shorter than four characters are only matched as whole words.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class Brand:
    name: str
    labels: Tuple[str, ...]  # names used in look-alike matching, e.g. "paypal"
    domains: frozenset  # genuine registered domains


def _b(name: str, labels: str, domains: str) -> Brand:
    return Brand(name, tuple(labels.split()), frozenset(domains.split()))


# Labels that are, or sit one letter from, an ordinary word. They are matched
# exactly, as combinations ("reddit-login") and by look-alike characters, but
# not by edit distance ("reddot.com" is a genuine company).
EXACT_ONLY_LABELS = frozenset(
    "reddit kraken tether twitch emirates fidelity vanguard robinhood patreon "
    "tesla notion uber discord roblox instacart docker figma lastpass".split()
)

GLOBAL_TECH_AND_FINANCE = (
    _b("PayPal", "paypal",
       "paypal.com paypal.me paypal.es paypal.de paypal.fr paypal.it paypal.co.uk "
       "paypal.com.au paypal.ca paypal.com.br paypal.com.mx paypal.nl paypal.pl "
       "paypalobjects.com"),
    _b("Google", "google gmail youtube",
       "google.com google.es google.co.uk google.de google.fr google.it google.com.mx "
       "google.com.ar google.ca google.com.au google.co.in google.com.br googleapis.com "
       "gstatic.com googleusercontent.com googlemail.com gmail.com youtube.com youtu.be "
       "goo.gl withgoogle.com googlevideo.com ggpht.com google.nl google.pt google.pl "
       "google.com.co google.cl google.com.pe google.co.jp google.co.kr google.com.tr"),
    _b("Microsoft", "microsoft outlook office365 onedrive hotmail",
       "microsoft.com microsoftonline.com office.com office365.com outlook.com live.com "
       "hotmail.com msn.com bing.com azure.com windows.com windowsazure.com sharepoint.com "
       "onedrive.com skype.com xbox.com office.net microsoft365.com 1drv.ms msauth.net "
       "microsoftstore.com live.net hotmail.es hotmail.fr hotmail.it hotmail.de "
       "hotmail.co.uk outlook.es outlook.fr outlook.de outlook.it"),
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
    _b("GitLab", "gitlab", "gitlab.com"),
    _b("npm", "npmjs", "npmjs.com npmjs.org"),
    _b("PyPI", "pypi", "pypi.org pythonhosted.org"),
    _b("Docker", "docker", "docker.com docker.io"),
    _b("Adobe", "adobe", "adobe.com adobe.io adobelogin.com"),
    _b("DocuSign", "docusign", "docusign.com docusign.net"),
    _b("WeTransfer", "wetransfer", "wetransfer.com we.tl"),
    _b("Slack", "slack", "slack.com slack-edge.com"),
    _b("Zoom", "zoom", "zoom.us zoom.com zoomgov.com"),
    _b("Cisco Webex", "cisco webex", "cisco.com webex.com"),
    _b("Atlassian", "atlassian bitbucket trello",
       "atlassian.com atlassian.net bitbucket.org trello.com"),
    _b("Salesforce", "salesforce", "salesforce.com force.com"),
    _b("Okta", "okta", "okta.com oktapreview.com okta-emea.com"),
    _b("Notion", "notion", "notion.so notion.com"),
    _b("Figma", "figma", "figma.com"),
    _b("Canva", "canva", "canva.com"),
    _b("Zendesk", "zendesk", "zendesk.com"),
    _b("HubSpot", "hubspot", "hubspot.com"),
    _b("Mailchimp", "mailchimp", "mailchimp.com mailchi.mp list-manage.com"),
    _b("Intuit", "intuit quickbooks turbotax", "intuit.com quickbooks.com turbotax.com"),
    _b("Stripe", "stripe", "stripe.com stripe.network"),
    _b("Shopify", "shopify", "shopify.com shopifycdn.com"),
    _b("Cloudflare", "cloudflare", "cloudflare.com cloudflare.net cloudflareinsights.com"),
    _b("GoDaddy", "godaddy", "godaddy.com"),
    _b("Namecheap", "namecheap", "namecheap.com"),
    _b("Hostinger", "hostinger", "hostinger.com hostinger.es"),
    _b("Squarespace", "squarespace", "squarespace.com"),
    _b("WordPress", "wordpress", "wordpress.com wordpress.org wp.com"),
    _b("OpenAI", "openai chatgpt", "openai.com chatgpt.com oaistatic.com"),
    _b("Anthropic", "anthropic", "anthropic.com claude.ai claude.com"),
    _b("Dell", "dell", "dell.com"),
    _b("Lenovo", "lenovo", "lenovo.com"),
    _b("Samsung", "samsung", "samsung.com samsungapps.com samsungcloud.com"),
    _b("Huawei", "huawei", "huawei.com hicloud.com"),
    _b("Xiaomi", "xiaomi", "xiaomi.com mi.com"),
    _b("Norton", "norton", "norton.com nortonlifelock.com"),
    _b("McAfee", "mcafee", "mcafee.com"),
    _b("Avast", "avast", "avast.com"),
    _b("Kaspersky", "kaspersky", "kaspersky.com kaspersky.es"),
    _b("Bitdefender", "bitdefender", "bitdefender.com"),
    _b("LastPass", "lastpass", "lastpass.com"),
    _b("1Password", "1password", "1password.com"),
    _b("Bitwarden", "bitwarden", "bitwarden.com bitwarden.net"),
    _b("NordVPN", "nordvpn", "nordvpn.com"),
    _b("ExpressVPN", "expressvpn", "expressvpn.com"),
    _b("Proton", "proton protonmail protonvpn", "proton.me protonmail.com protonvpn.com"),
    _b("Mastercard", "mastercard", "mastercard.com"),
    _b("American Express", "americanexpress amex", "americanexpress.com aexp.com amex.com"),
    _b("Western Union", "westernunion", "westernunion.com wu.com"),
    _b("Payoneer", "payoneer", "payoneer.com"),
    _b("Skrill", "skrill", "skrill.com"),
    _b("Venmo", "venmo", "venmo.com"),
    _b("Cash App", "cashapp", "cash.app cashapp.com squareup.com"),
    _b("Zelle", "zelle", "zellepay.com"),
    _b("Revolut", "revolut", "revolut.com revolut.me"),
    _b("N26", "n26", "n26.com"),
    _b("Klarna", "klarna", "klarna.com"),
    _b("Binance", "binance", "binance.com binance.us"),
    _b("Coinbase", "coinbase", "coinbase.com"),
    _b("MetaMask", "metamask", "metamask.io"),
    _b("Trezor", "trezor", "trezor.io"),
    _b("Kraken", "kraken", "kraken.com"),
    _b("Trust Wallet", "trustwallet", "trustwallet.com"),
    _b("BitPay", "bitpay", "bitpay.com"),
    _b("Bitstamp", "bitstamp", "bitstamp.net"),
    _b("Bitfinex", "bitfinex", "bitfinex.com"),
    _b("Bybit", "bybit", "bybit.com"),
    _b("OKX", "okx", "okx.com"),
    _b("KuCoin", "kucoin", "kucoin.com"),
    _b("Uniswap", "uniswap", "uniswap.org"),
    _b("OpenSea", "opensea", "opensea.io"),
    _b("PancakeSwap", "pancakeswap", "pancakeswap.finance"),
    _b("Etherscan", "etherscan", "etherscan.io"),
    _b("Tether", "tether", "tether.to"),
    _b("WalletConnect", "walletconnect", "walletconnect.com walletconnect.org"),
)

GLOBAL_CONSUMER = (
    _b("Spotify", "spotify", "spotify.com scdn.co spoti.fi"),
    _b("Deezer", "deezer", "deezer.com"),
    _b("Hulu", "hulu", "hulu.com"),
    _b("HBO Max", "hbomax", "hbomax.com max.com"),
    _b("Disney+", "disneyplus", "disneyplus.com disney.com"),
    _b("Crunchyroll", "crunchyroll", "crunchyroll.com"),
    _b("Steam", "steampowered steamcommunity",
       "steampowered.com steamcommunity.com steamstatic.com"),
    _b("Epic Games", "epicgames", "epicgames.com unrealengine.com"),
    _b("Riot Games", "riotgames", "riotgames.com leagueoflegends.com"),
    _b("Blizzard", "blizzard battlenet", "blizzard.com battle.net"),
    _b("Ubisoft", "ubisoft", "ubisoft.com ubi.com"),
    _b("Minecraft", "minecraft mojang", "minecraft.net mojang.com"),
    _b("Roblox", "roblox", "roblox.com rbxcdn.com"),
    _b("PlayStation", "playstation", "playstation.com sony.com"),
    _b("Nintendo", "nintendo", "nintendo.com nintendo.net"),
    _b("Twitch", "twitch", "twitch.tv twitchcdn.net ttvnw.net"),
    _b("Telegram", "telegram", "telegram.org t.me telegram.me"),
    _b("Viber", "viber", "viber.com"),
    _b("Discord", "discord", "discord.com discord.gg discordapp.com discord.media"),
    _b("X (Twitter)", "twitter", "twitter.com x.com t.co twimg.com"),
    _b("TikTok", "tiktok", "tiktok.com tiktokv.com tiktokcdn.com"),
    _b("Snapchat", "snapchat", "snapchat.com snap.com"),
    _b("Reddit", "reddit", "reddit.com redd.it redditstatic.com"),
    _b("Pinterest", "pinterest", "pinterest.com pinterest.es pin.it"),
    _b("Tinder", "tinder", "tinder.com gotinder.com"),
    _b("OnlyFans", "onlyfans", "onlyfans.com"),
    _b("Patreon", "patreon", "patreon.com"),
    _b("WeChat", "wechat", "wechat.com"),
    _b("Kakao", "kakao", "kakao.com kakaocorp.com"),
    _b("Naver", "naver", "naver.com"),
    _b("eBay", "ebay", "ebay.com ebay.es ebay.co.uk ebay.de ebay.fr ebay.it ebayimg.com"),
    _b("Etsy", "etsy", "etsy.com"),
    _b("AliExpress", "aliexpress", "aliexpress.com aliexpress.us"),
    _b("Alibaba", "alibaba", "alibaba.com alibabacloud.com alicdn.com"),
    _b("Temu", "temu", "temu.com"),
    _b("Shein", "shein", "shein.com"),
    _b("Walmart", "walmart", "walmart.com walmart.ca"),
    _b("Costco", "costco", "costco.com costco.ca costco.co.uk"),
    _b("Best Buy", "bestbuy", "bestbuy.com"),
    _b("Home Depot", "homedepot", "homedepot.com"),
    _b("Instacart", "instacart", "instacart.com"),
    _b("IKEA", "ikea", "ikea.com ikea.es ikea.fr ikea.it ikea.de"),
    _b("Airbnb", "airbnb", "airbnb.com airbnb.es airbnb.co.uk"),
    _b("Booking.com", "booking", "booking.com bstatic.com"),
    _b("Expedia", "expedia", "expedia.com expedia.es expedia.co.uk"),
    _b("Tripadvisor", "tripadvisor", "tripadvisor.com tripadvisor.es tripadvisor.co.uk"),
    _b("Uber", "uber", "uber.com ubereats.com"),
    _b("Lyft", "lyft", "lyft.com"),
    _b("DoorDash", "doordash", "doordash.com"),
    _b("Tesla", "tesla", "tesla.com"),
    _b("Emirates", "emirates", "emirates.com"),
    _b("Lufthansa", "lufthansa", "lufthansa.com"),
    _b("British Airways", "britishairways", "britishairways.com ba.com"),
    _b("Air France", "airfrance", "airfrance.com airfrance.fr airfrance.es"),
    _b("easyJet", "easyjet", "easyjet.com"),
    _b("Ryanair", "ryanair", "ryanair.com"),
    _b("American Airlines", "americanairlines", "aa.com americanairlines.com"),
    _b("Fidelity", "fidelity", "fidelity.com"),
    _b("Charles Schwab", "schwab", "schwab.com"),
    _b("Vanguard", "vanguard", "vanguard.com"),
    _b("Robinhood", "robinhood", "robinhood.com"),
)

GLOBAL_LOGISTICS = (
    _b("DHL", "dhl", "dhl.com dhl.de dhl.es dhl.co.uk dhl.fr dhl.it dhl.com.mx dhl.nl"),
    _b("FedEx", "fedex", "fedex.com"),
    _b("UPS", "ups", "ups.com"),
    _b("USPS", "usps", "usps.com usps.gov"),
    _b("TNT", "tnt", "tnt.com"),
    _b("Aramex", "aramex", "aramex.com"),
    _b("DPD", "dpd", "dpd.com dpd.co.uk dpd.de dpd.fr dpd.nl dpd.pl"),
)

EUROPE = (
    # Spain
    _b("Santander", "santander",
       "santander.com santander.es santander.co.uk santander.com.mx santanderbank.com "
       "santander.com.br santander.pt santander.cl santander.com.ar santander.de"),
    _b("BBVA", "bbva", "bbva.com bbva.es bbva.mx bbva.com.ar bbva.com.co bbva.pe"),
    _b("CaixaBank", "caixabank lacaixa", "caixabank.com caixabank.es lacaixa.es"),
    _b("Bankia", "bankia", "bankia.es bankia.com"),
    _b("Banco Sabadell", "sabadell bancsabadell", "bancsabadell.com sabadell.com"),
    _b("Bankinter", "bankinter", "bankinter.com"),
    _b("Openbank", "openbank", "openbank.es openbank.com"),
    _b("Unicaja", "unicaja unicajabanco", "unicaja.es unicajabanco.es"),
    _b("Abanca", "abanca", "abanca.com abanca.es"),
    _b("Kutxabank", "kutxabank", "kutxabank.es"),
    _b("Ibercaja", "ibercaja", "ibercaja.es"),
    _b("Cajamar", "cajamar", "cajamar.es"),
    _b("EVO Banco", "evobanco", "evobanco.com"),
    _b("WiZink", "wizink", "wizink.es"),
    _b("Bizum", "bizum", "bizum.es"),
    _b("Correos", "correos correosexpress", "correos.es correos.com correosexpress.com"),
    _b("SEUR", "seur", "seur.com"),
    _b("MRW", "mrw", "mrw.es"),
    _b("Nacex", "nacex", "nacex.es"),
    _b("Renfe", "renfe", "renfe.com"),
    _b("Iberia", "iberia", "iberia.com"),
    _b("Vueling", "vueling", "vueling.com"),
    _b("Movistar", "movistar", "movistar.es movistar.com movistar.com.mx"),
    _b("Telefónica", "telefonica", "telefonica.com telefonica.es"),
    _b("MásMóvil", "masmovil yoigo", "masmovil.es yoigo.com"),
    _b("Jazztel", "jazztel", "jazztel.com"),
    _b("Iberdrola", "iberdrola", "iberdrola.es iberdrola.com"),
    _b("Endesa", "endesa", "endesa.com endesa.es endesaclientes.com"),
    _b("Naturgy", "naturgy", "naturgy.es naturgy.com"),
    _b("Repsol", "repsol", "repsol.com repsol.es"),
    _b("MAPFRE", "mapfre", "mapfre.com mapfre.es"),
    _b("Mutua Madrileña", "mutuamadrilena", "mutua.es"),
    _b("El Corte Inglés", "elcorteingles", "elcorteingles.es"),
    _b("Mercadona", "mercadona", "mercadona.es mercadona.com"),
    _b("Wallapop", "wallapop", "wallapop.com"),
    _b("Idealista", "idealista", "idealista.com"),
    _b("InfoJobs", "infojobs", "infojobs.net"),
    _b("Milanuncios", "milanuncios", "milanuncios.com"),
    _b("PcComponentes", "pccomponentes", "pccomponentes.com"),
    _b("Glovo", "glovo", "glovoapp.com glovo.com"),
    _b("Cabify", "cabify", "cabify.com"),
    # Portugal
    _b("Millennium bcp", "millenniumbcp", "millenniumbcp.pt"),
    _b("Novo Banco", "novobanco", "novobanco.pt"),
    _b("CTT", "ctt", "ctt.pt"),
    # France
    _b("BNP Paribas", "bnpparibas", "bnpparibas.com bnpparibas.fr bnpparibas.net"),
    _b("Société Générale", "societegenerale", "societegenerale.com societegenerale.fr"),
    _b("Crédit Agricole", "creditagricole", "credit-agricole.fr credit-agricole.com"),
    _b("La Banque Postale", "labanquepostale", "labanquepostale.fr"),
    _b("Boursorama", "boursorama", "boursorama.com boursorama-banque.com"),
    _b("La Poste", "laposte", "laposte.fr laposte.net"),
    _b("Colissimo", "colissimo", "colissimo.fr"),
    _b("Chronopost", "chronopost", "chronopost.fr"),
    _b("SFR", "sfr", "sfr.fr"),
    _b("Bouygues Telecom", "bouyguestelecom", "bouyguestelecom.fr"),
    _b("Ameli", "ameli", "ameli.fr"),
    _b("Impots.gouv", "impots", "impots.gouv.fr"),
    _b("Leboncoin", "leboncoin", "leboncoin.fr"),
    _b("Doctolib", "doctolib", "doctolib.fr"),
    _b("Carrefour", "carrefour",
       "carrefour.com carrefour.es carrefour.fr carrefour.it carrefour.com.br"),
    _b("Fnac", "fnac", "fnac.com fnac.es fnac.fr fnac.pt"),
    _b("Decathlon", "decathlon",
       "decathlon.com decathlon.es decathlon.fr decathlon.co.uk decathlon.de decathlon.it"),
    _b("Leroy Merlin", "leroymerlin",
       "leroymerlin.es leroymerlin.fr leroymerlin.it leroymerlin.com.br"),
    # Germany, Austria, Switzerland
    _b("Deutsche Bank", "deutschebank", "deutsche-bank.de db.com deutschebank.es"),
    _b("Commerzbank", "commerzbank", "commerzbank.de commerzbank.com"),
    _b("Postbank", "postbank", "postbank.de"),
    _b("Sparkasse", "sparkasse", "sparkasse.de"),
    _b("Volksbank", "volksbank", "volksbank.de"),
    _b("Deutsche Post", "deutschepost", "deutschepost.de"),
    _b("Telekom", "telekom", "telekom.de telekom.com"),
    _b("Swisscom", "swisscom", "swisscom.ch"),
    _b("Swiss Post", "swisspost", "post.ch swisspost.ch"),
    _b("Zalando", "zalando",
       "zalando.com zalando.es zalando.de zalando.fr zalando.it zalando.co.uk zalando.nl"),
    _b("Lidl", "lidl", "lidl.com lidl.es lidl.de lidl.fr lidl.it lidl.co.uk"),
    _b("Aldi", "aldi", "aldi.com aldi.de aldi.us aldi.co.uk"),
    _b("MediaMarkt", "mediamarkt", "mediamarkt.es mediamarkt.de mediamarkt.nl mediamarkt.at"),
    _b("Vinted", "vinted", "vinted.com vinted.es vinted.fr vinted.de vinted.co.uk vinted.it"),
    # Italy
    _b("Intesa Sanpaolo", "intesasanpaolo", "intesasanpaolo.com"),
    _b("UniCredit", "unicredit", "unicredit.it unicreditgroup.eu"),
    _b("Fineco", "fineco", "fineco.it finecobank.com"),
    _b("Poste Italiane", "posteitaliane postepay", "poste.it posteitaliane.it"),
    _b("Satispay", "satispay", "satispay.com"),
    # Netherlands and Belgium
    _b("Rabobank", "rabobank", "rabobank.nl rabobank.com"),
    _b("ABN AMRO", "abnamro", "abnamro.nl abnamro.com"),
    _b("bunq", "bunq", "bunq.com"),
    _b("PostNL", "postnl", "postnl.nl"),
    _b("DigiD", "digid", "digid.nl"),
    _b("KPN", "kpn", "kpn.com"),
    _b("Belfius", "belfius", "belfius.be"),
    _b("KBC", "kbc", "kbc.be kbc.com"),
    _b("bpost", "bpost", "bpost.be"),
    # United Kingdom and Ireland
    _b("Barclays", "barclays", "barclays.co.uk barclays.com barclaycard.co.uk"),
    _b("HSBC", "hsbc", "hsbc.com hsbc.co.uk hsbc.es hsbc.com.mx hsbc.fr hsbc.com.hk"),
    _b("Lloyds Bank", "lloydsbank lloyds",
       "lloydsbank.com lloydsbank.co.uk lloydsbankinggroup.com lloyds.com"),
    _b("NatWest", "natwest", "natwest.com natwestgroup.com"),
    _b("Monzo", "monzo", "monzo.com"),
    _b("Starling Bank", "starlingbank", "starlingbank.com"),
    _b("Tesco", "tesco", "tesco.com tescobank.com"),
    _b("Argos", "argos", "argos.co.uk"),
    _b("Royal Mail", "royalmail", "royalmail.com"),
    _b("Evri", "evri", "evri.com"),
    _b("TV Licensing", "tvlicensing", "tvlicensing.co.uk"),
    _b("Vodafone", "vodafone",
       "vodafone.com vodafone.es vodafone.co.uk vodafone.de vodafone.it vodafone.pt "
       "vodafone.ie vodafone.nl"),
    _b("Deliveroo", "deliveroo", "deliveroo.com deliveroo.co.uk"),
    # Poland, Turkey, Russia, Ukraine
    _b("PKO Bank Polski", "pkobp ipko", "pkobp.pl ipko.pl"),
    _b("mBank", "mbank", "mbank.pl"),
    _b("InPost", "inpost", "inpost.pl inpost.eu inpost.it"),
    _b("Allegro", "allegro", "allegro.pl"),
    _b("OLX", "olx", "olx.pl olx.com olx.pt olx.com.br"),
    _b("Garanti BBVA", "garantibbva", "garantibbva.com.tr"),
    _b("İş Bankası", "isbank", "isbank.com.tr"),
    _b("Ziraat Bankası", "ziraatbank", "ziraatbank.com.tr"),
    _b("Trendyol", "trendyol", "trendyol.com"),
    _b("Hepsiburada", "hepsiburada", "hepsiburada.com"),
    _b("Sberbank", "sberbank sber", "sberbank.ru sberbank.com sber.ru"),
    _b("Yandex", "yandex", "yandex.ru yandex.com"),
    _b("PrivatBank", "privatbank", "privatbank.ua privat24.ua"),
    _b("Allianz", "allianz", "allianz.com allianz.es allianz.de"),
    _b("AXA", "axa", "axa.com axa.es axa.fr"),
)

AMERICAS = (
    # United States
    _b("Chase", "chase", "chase.com jpmorganchase.com jpmorgan.com"),
    _b("Bank of America", "bankofamerica", "bankofamerica.com bofa.com"),
    _b("Wells Fargo", "wellsfargo", "wellsfargo.com wf.com"),
    _b("Citibank", "citibank", "citi.com citibank.com citigroup.com"),
    _b("Capital One", "capitalone", "capitalone.com"),
    _b("U.S. Bank", "usbank", "usbank.com"),
    _b("Truist", "truist", "truist.com"),
    _b("PNC", "pnc", "pnc.com"),
    _b("Navy Federal", "navyfederal", "navyfederal.org"),
    _b("Verizon", "verizon", "verizon.com verizonwireless.com vzw.com"),
    _b("AT&T", "att", "att.com att.net"),
    _b("T-Mobile", "tmobile",
       "t-mobile.com tmobile.com t-mobile.de t-mobile.nl t-mobile.pl t-mobile.cz "
       "t-mobile.at t-mobile.hu t-mobile.hr"),
    _b("Comcast Xfinity", "comcast xfinity", "comcast.com comcast.net xfinity.com"),
    _b("IRS", "irs", "irs.gov"),
    _b("Social Security", "socialsecurity", "ssa.gov"),
    _b("Medicare", "medicare", "medicare.gov"),
    # Canada
    _b("RBC", "rbc rbcroyalbank", "rbc.com rbcroyalbank.com"),
    _b("TD Canada Trust", "tdcanadatrust", "td.com tdcanadatrust.com"),
    _b("Scotiabank", "scotiabank", "scotiabank.com"),
    _b("BMO", "bmo", "bmo.com bmoharris.com"),
    _b("CIBC", "cibc", "cibc.com"),
    _b("Desjardins", "desjardins", "desjardins.com"),
    _b("Interac", "interac", "interac.ca"),
    _b("Canada Post", "canadapost", "canadapost.ca canadapost-postescanada.ca"),
    _b("Rogers", "rogers", "rogers.com"),
    _b("Telus", "telus", "telus.com"),
    # Mexico
    _b("Banorte", "banorte", "banorte.com"),
    _b("Banamex", "banamex citibanamex", "banamex.com citibanamex.com"),
    _b("IMSS", "imss", "imss.gob.mx"),
    _b("Telcel", "telcel", "telcel.com"),
    _b("Telmex", "telmex", "telmex.com"),
    _b("MercadoLibre", "mercadolibre mercadopago",
       "mercadolibre.com mercadolibre.com.mx mercadolibre.com.ar mercadolibre.cl "
       "mercadolibre.com.co mercadolibre.com.br mercadopago.com mercadopago.com.mx "
       "mercadopago.com.ar"),
    # Brazil
    _b("Itaú", "itau", "itau.com.br itau.com"),
    _b("Bradesco", "bradesco", "bradesco.com.br"),
    _b("Banco do Brasil", "bancodobrasil", "bb.com.br bancodobrasil.com.br"),
    _b("Nubank", "nubank", "nubank.com.br"),
    _b("Banco Inter", "bancointer", "bancointer.com.br"),
    _b("PicPay", "picpay", "picpay.com"),
    _b("Correios", "correios", "correios.com.br"),
    _b("Magazine Luiza", "magazineluiza", "magazineluiza.com.br"),
    _b("Americanas", "americanas", "americanas.com.br"),
    # Argentina
    _b("AFIP", "afip", "afip.gob.ar afip.gov.ar"),
    _b("Banco Galicia", "bancogalicia", "bancogalicia.com.ar"),
    _b("Naranja X", "naranjax", "naranjax.com"),
    _b("Ualá", "uala", "uala.com.ar"),
    # Colombia
    _b("Bancolombia", "bancolombia", "bancolombia.com"),
    _b("Davivienda", "davivienda", "davivienda.com"),
    _b("Daviplata", "daviplata", "daviplata.com"),
    _b("Nequi", "nequi", "nequi.com.co"),
    _b("Banco de Bogotá", "bancodebogota", "bancodebogota.com"),
    _b("DIAN", "dian", "dian.gov.co"),
    _b("Rappi", "rappi", "rappi.com"),
    # Chile and Peru
    _b("Banco de Chile", "bancochile", "bancochile.cl"),
    _b("BancoEstado", "bancoestado", "bancoestado.cl"),
    _b("Falabella", "falabella", "falabella.com"),
    _b("Entel", "entel", "entel.cl"),
    _b("Ripley", "ripley", "ripley.cl ripley.com"),
    _b("BCP", "viabcp", "viabcp.com"),
    _b("Interbank", "interbank", "interbank.pe interbank.com.pe"),
    _b("Yape", "yape", "yape.com.pe"),
    _b("SUNAT", "sunat", "sunat.gob.pe"),
)

ASIA_PACIFIC = (
    # Australia and New Zealand
    _b("CommBank", "commbank commonwealthbank",
       "commbank.com.au commonwealthbank.com.au"),
    _b("Westpac", "westpac", "westpac.com.au"),
    _b("NAB", "nab", "nab.com.au"),
    _b("ANZ", "anz", "anz.com anz.com.au"),
    _b("myGov", "mygov", "my.gov.au servicesaustralia.gov.au"),
    _b("Australia Post", "auspost", "auspost.com.au"),
    _b("Telstra", "telstra", "telstra.com telstra.com.au"),
    _b("Optus", "optus", "optus.com.au"),
    # India
    _b("State Bank of India", "sbi onlinesbi", "sbi.co.in onlinesbi.com onlinesbi.sbi"),
    _b("HDFC Bank", "hdfc hdfcbank", "hdfcbank.com hdfc.com"),
    _b("ICICI Bank", "icici icicibank", "icicibank.com icici.com"),
    _b("Axis Bank", "axisbank", "axisbank.com"),
    _b("Kotak", "kotak", "kotak.com"),
    _b("Paytm", "paytm", "paytm.com"),
    _b("PhonePe", "phonepe", "phonepe.com"),
    _b("Flipkart", "flipkart", "flipkart.com"),
    _b("Swiggy", "swiggy", "swiggy.com"),
    _b("Zomato", "zomato", "zomato.com"),
    _b("Jio", "jio", "jio.com"),
    _b("Airtel", "airtel", "airtel.in airtel.com"),
    _b("Income Tax India", "incometax incometaxindia",
       "incometax.gov.in incometaxindia.gov.in"),
    _b("Aadhaar", "uidai", "uidai.gov.in"),
    _b("IRCTC", "irctc", "irctc.co.in"),
    # East and South-East Asia
    _b("Rakuten", "rakuten", "rakuten.com rakuten.co.jp"),
    _b("Mizuho", "mizuho", "mizuhobank.co.jp mizuho-fg.co.jp"),
    _b("MUFG", "mufg", "mufg.jp"),
    _b("KB Kookmin", "kbstar", "kbstar.com"),
    _b("Shinhan", "shinhan", "shinhan.com"),
    _b("Alipay", "alipay", "alipay.com"),
    _b("ICBC", "icbc", "icbc.com.cn icbc-ltd.com"),
    _b("Baidu", "baidu", "baidu.com"),
    _b("Tencent", "tencent", "tencent.com"),
    _b("DBS", "dbs", "dbs.com dbs.com.sg"),
    _b("OCBC", "ocbc", "ocbc.com"),
    _b("UOB", "uob", "uob.com.sg"),
    _b("Singpass", "singpass", "singpass.gov.sg"),
    _b("Shopee", "shopee", "shopee.com shopee.sg shopee.co.id shopee.com.my"),
    _b("Maybank", "maybank maybank2u", "maybank.com maybank2u.com.my"),
    _b("CIMB", "cimb", "cimb.com cimbclicks.com.my"),
    _b("BCA", "klikbca", "klikbca.com bca.co.id"),
    _b("Bank Mandiri", "bankmandiri", "bankmandiri.co.id"),
    _b("Gojek", "gojek", "gojek.com"),
    _b("Tokopedia", "tokopedia", "tokopedia.com"),
    _b("GCash", "gcash", "gcash.com"),
    _b("Kasikornbank", "kasikornbank", "kasikornbank.com"),
    _b("Hang Seng Bank", "hangseng", "hangseng.com"),
)

MIDDLE_EAST_AND_AFRICA = (
    _b("Emirates NBD", "emiratesnbd", "emiratesnbd.com"),
    _b("Al Rajhi Bank", "alrajhibank", "alrajhibank.com.sa"),
    _b("Standard Bank", "standardbank", "standardbank.co.za standardbank.com"),
    _b("FNB", "fnb", "fnb.co.za"),
    _b("Absa", "absa", "absa.co.za absa.africa"),
    _b("Capitec", "capitec capitecbank", "capitecbank.co.za"),
    _b("Safaricom M-Pesa", "safaricom mpesa", "safaricom.co.ke"),
    _b("MTN", "mtn", "mtn.com"),
    _b("Flutterwave", "flutterwave", "flutterwave.com"),
    _b("Paystack", "paystack", "paystack.com"),
)

GOVERNMENT = (
    _b("Agencia Tributaria", "agenciatributaria",
       "agenciatributaria.gob.es agenciatributaria.es"),
    _b("DGT", "dgt", "dgt.es dgt.gob.es"),
    _b("Seguridad Social", "segsocial", "seg-social.es seg-social.gob.es"),
    _b("SEPE", "sepe", "sepe.es"),
    _b("Agenzia delle Entrate", "agenziaentrate", "agenziaentrate.gov.it"),
    _b("INPS", "inps", "inps.it"),
    _b("UK Government", "hmrc dvla govuk", "gov.uk hmrc.gov.uk dvla.gov.uk"),
    _b("NHS", "nhs", "nhs.uk nhs.net"),
    _b("Gosuslugi", "gosuslugi", "gosuslugi.ru"),
)

DEFAULT_BRANDS: Tuple[Brand, ...] = (
    GLOBAL_TECH_AND_FINANCE
    + GLOBAL_CONSUMER
    + GLOBAL_LOGISTICS
    + EUROPE
    + AMERICAS
    + ASIA_PACIFIC
    + MIDDLE_EAST_AND_AFRICA
    + GOVERNMENT
)
