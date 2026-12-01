"""Keep docs/rules.md and the source in sync."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULE_PATTERN = re.compile(r'"([a-z0-9]+(?:-[a-z0-9]+)*)"\s*,\s*(?:Severity\.|severity\b)')


def source_rules():
    found = set()
    for path in (ROOT / "src" / "phishguard").glob("*.py"):
        found.update(RULE_PATTERN.findall(path.read_text(encoding="utf-8")))
    return found


def documented_rules():
    text = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    return set(re.findall(r"^\| `([a-z0-9-]+)` \|", text, re.MULTILINE))


def test_every_rule_is_documented():
    missing = source_rules() - documented_rules()
    assert not missing, "undocumented rules: %s" % sorted(missing)


def test_no_stale_rules_in_docs():
    stale = documented_rules() - source_rules()
    assert not stale, "documented but not in the source: %s" % sorted(stale)


def test_rule_extraction_is_not_vacuous():
    assert len(source_rules()) > 60
