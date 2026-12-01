"""Static knowledge used by the heuristics.

The lists are deliberately short and conservative. They are tuning knobs, not a
substitute for a reputation feed.
"""

from __future__ import annotations

# Public suffixes that span several labels. This is a small built-in subset of
# the Public Suffix List so the tool works offline without extra dependencies.
MULTI_LABEL_SUFFIXES = frozenset(
    """
    co.uk org.uk me.uk ac.uk gov.uk ltd.uk plc.uk net.uk sch.uk
    com.au net.au org.au edu.au gov.au
    co.nz org.nz net.nz govt.nz
    co.jp ne.jp or.jp ac.jp go.jp
    co.in net.in org.in gov.in ac.in
    co.za org.za gov.za
    com.br net.br org.br gov.br
    com.mx org.mx gob.mx edu.mx net.mx
    com.ar org.ar gob.ar net.ar
    com.co org.co net.co
    com.tr org.tr gov.tr net.tr
    com.cn net.cn org.cn gov.cn
    com.hk org.hk com.sg org.sg com.tw org.tw
    com.es org.es nom.es gob.es edu.es
    co.kr or.kr go.kr
    com.ua com.pl com.pe gob.pe com.ve com.ec com.uy com.py com.bo gob.cl
    com.ng com.eg com.sa com.pk com.my com.ph com.vn com.bd
    gov.co gov.sg gov.it gov.pt gouv.fr nhs.uk co.id co.il co.th
    """.split()
)

# Services where anyone can obtain a sub-domain for free. Phishing kits are
# routinely hosted here, so the user-controlled label is analysed as if it were
# a registered domain.
SHARED_HOSTING = frozenset(
    """
    github.io gitlab.io pages.dev workers.dev netlify.app vercel.app web.app
    firebaseapp.com herokuapp.com blogspot.com wordpress.com weebly.com
    wixsite.com 000webhostapp.com glitch.me repl.co replit.app onrender.com
    fly.dev myshopify.com duckdns.org ddns.net no-ip.org no-ip.biz hopto.org
    zapto.org serveo.net ngrok.io ngrok-free.app ngrok.app trycloudflare.com
    loca.lt azurewebsites.net blob.core.windows.net cloudfront.net
    s3.amazonaws.com appspot.com r2.dev storage.googleapis.com notion.site
    webflow.io carrd.co square.site godaddysites.com bubbleapps.io mybluehost.me
    infinityfreeapp.com rf.gd epizy.com wuaze.com
    """.split()
)

URL_SHORTENERS = frozenset(
    """
    bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly
    shorturl.at tiny.cc rb.gy t.ly s.id lnkd.in bit.do v.gd qr.ae adf.ly
    clck.ru trib.al shorte.st
    """.split()
)

# Top-level domains that are heavily over-represented in abuse reports.
SUSPICIOUS_TLDS = frozenset(
    """
    zip mov top xyz tk ml ga cf gq click country work gdn loan men review
    stream download racing party trade science accountant cricket date faith
    bid win icu buzz cyou monster rest sbs cfd quest bond support
    """.split()
)

FREE_MAIL_DOMAINS = frozenset(
    """
    gmail.com googlemail.com yahoo.com yahoo.es yahoo.co.uk ymail.com
    outlook.com hotmail.com hotmail.es live.com msn.com aol.com icloud.com
    me.com proton.me protonmail.com gmx.com gmx.net gmx.es mail.com yandex.com
    yandex.ru zoho.com mail.ru qq.com 163.com 126.com tutanota.com
    """.split()
)

# E-mail service providers and click trackers: links to these hide the real
# destination for legitimate reasons, so a text/href mismatch is less alarming.
TRACKER_DOMAINS = frozenset(
    """
    list-manage.com mailchimp.com mcsv.net sendgrid.net mandrillapp.com
    mailgun.org amazonses.com sparkpostmail.com hubspotlinks.com
    constantcontact.com rs6.net exacttarget.com klclick.com klaviyomail.com
    customeriomail.com lnkd.in campaign-archive.com
    """.split()
)

# Words attackers append to a brand name ("paypal-secure-login.example").
COMBO_KEYWORDS = frozenset(
    """
    login signin secure security verify verification account accounts update
    support help service services billing payment payments pay wallet auth
    authenticate confirm confirmation recovery unlock alert alerts online web
    mail portal customer official id my app access checkout invoice refund
    center centre team notice notification
    seguridad seguro seguros cliente clientes acceso verificacion verificar cuenta banco
    banca soporte ayuda pago pagos factura envio entrega tarjeta clave personal privada
    seguranca conta suporte entrega pagamento acesso
    securite compte connexion assistance paiement client espace
    sicherheit konto anmeldung kundenservice kunden zahlung
    sicurezza conto accesso assistenza pagamento clienti
    """.split()
)

URL_SENSITIVE_WORDS = frozenset(
    """
    login signin sign-in verify verification secure account update password
    passwd confirm banking wallet billing payment recover recovery unlock
    suspend suspended authenticate credential validate webscr
    """.split()
)

REDIRECT_PARAMS = frozenset(
    """
    url redirect redirect_uri redirect_url next continue dest destination
    return returnurl return_to goto target link u
    """.split()
)

# Subject-line / body lexicon (English and Spanish), lower-cased regexes.
URGENCY_PATTERNS = (
    r"\burgent(e|ly)?\b",
    r"\bimmediate(ly)?\b",
    r"\binmediatamente\b",
    r"\baction required\b",
    r"\bacci[oó]n requerida\b",
    r"\bverify your (account|identity)\b",
    r"\bverifi(que|ca) (su|tu) (cuenta|identidad)\b",
    r"\baccount (has been )?(suspended|locked|limited|disabled|compromised)\b",
    r"\bcuenta (ha sido )?(suspendida|bloqueada|limitada|comprometida)\b",
    r"\bunusual (sign-?in|activity)\b",
    r"\bactividad (inusual|sospechosa)\b",
    r"\bsecurity alert\b",
    r"\balerta de seguridad\b",
    r"\bpassword (has )?(expire|reset)",
    r"\bcontrase[nñ]a (ha )?(caduc|expir)",
    r"\b(final|last) (notice|warning)\b",
    r"\b[uú]ltimo aviso\b",
    r"\bpayment (failed|declined)\b",
    r"\bpago (rechazado|fallido)\b",
    r"\byou('ve| have) won\b",
    r"\bhas ganado\b",
    r"\bgift cards?\b",
    r"\btarjeta regalo\b",
    r"\bwithin 24 hours\b",
    r"\ben 24 horas\b",
    r"\bwire transfer\b",
)

CREDENTIAL_PHRASES = (
    r"enter your (password|credentials|card)",
    r"confirm your (password|identity|card|bank)",
    r"update your (payment|billing|account) (information|details)",
    r"verify your identity",
    r"click (the link|here)( below)? to (verify|confirm|unlock|restore|update)",
    r"your account will be (closed|suspended|terminated|locked)",
    r"social security number",
    r"introduce (tu|su) contrase[nñ]a",
    r"confirma (tu|su) identidad",
    r"actualiza (tus|sus) datos",
    r"haz clic (aqu[ií]|en el enlace)",
    r"(tu|su) cuenta ser[aá] (cerrada|suspendida|bloqueada)",
    r"n[uú]mero de tarjeta",
)

EXECUTABLE_EXTENSIONS = frozenset(
    """
    exe scr com pif bat cmd ps1 vbs vbe js jse wsf wsh jar msi msp hta cpl lnk
    reg dll sh apk dmg pkg appimage
    """.split()
)

RISKY_EXTENSIONS = frozenset(
    """
    docm xlsm pptm dotm xlam html htm xhtml svg one iso img vhd chm rtf
    """.split()
)

ARCHIVE_EXTENSIONS = frozenset("zip rar 7z gz tar ace cab arj z".split())

DOCUMENT_EXTENSIONS = frozenset(
    "pdf doc docx xls xlsx ppt pptx txt jpg jpeg png gif csv".split()
)
