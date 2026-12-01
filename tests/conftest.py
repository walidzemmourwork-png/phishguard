from datetime import datetime, timezone
from pathlib import Path

import pytest

from phishguard import Options

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
FIXED_NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def opts():
    return Options()


@pytest.fixture
def examples():
    return EXAMPLES


def rules(report_or_findings):
    findings = getattr(report_or_findings, "findings", report_or_findings)
    return {f.rule for f in findings}


def by_rule(report_or_findings, rule):
    findings = getattr(report_or_findings, "findings", report_or_findings)
    return [f for f in findings if f.rule == rule]
