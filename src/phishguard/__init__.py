"""phishguard: heuristic phishing detection for URLs, domains and e-mail.

Everything is offline by default; see :mod:`phishguard.online` for the optional
network look-ups.
"""

from ._version import __version__
from .config import Options
from .domain_analyzer import analyze_domain_report
from .email_analyzer import analyze_email, analyze_headers
from .models import Finding, Report, Severity, Verdict
from .url_analyzer import analyze_url

__all__ = [
    "Finding",
    "Options",
    "Report",
    "Severity",
    "Verdict",
    "__version__",
    "analyze_domain_report",
    "analyze_email",
    "analyze_headers",
    "analyze_url",
]
