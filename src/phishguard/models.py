"""Result types shared by every analyzer."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()


# Points each finding adds to the 0-100 risk score.
POINTS = {
    Severity.INFO: 0,
    Severity.LOW: 5,
    Severity.MEDIUM: 15,
    Severity.HIGH: 35,
}

SUSPICIOUS_THRESHOLD = 20
PHISHING_THRESHOLD = 50


class Verdict(str, enum.Enum):
    LOW_RISK = "low-risk"
    SUSPICIOUS = "suspicious"
    LIKELY_PHISHING = "likely-phishing"

    @property
    def rank(self) -> int:
        return _VERDICT_RANK[self]


_VERDICT_RANK = {
    Verdict.LOW_RISK: 0,
    Verdict.SUSPICIOUS: 1,
    Verdict.LIKELY_PHISHING: 2,
}


def verdict_for(score: int) -> Verdict:
    if score >= PHISHING_THRESHOLD:
        return Verdict.LIKELY_PHISHING
    if score >= SUSPICIOUS_THRESHOLD:
        return Verdict.SUSPICIOUS
    return Verdict.LOW_RISK


@dataclass(frozen=True)
class Finding:
    """A single indicator discovered by an analyzer."""

    rule: str
    severity: Severity
    message: str
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "rule": self.rule,
            "severity": self.severity.label,
            "message": self.message,
        }
        if self.evidence:
            data["evidence"] = self.evidence
        return data


@dataclass
class Report:
    """Findings for one target (a URL, a domain, an e-mail...).

    ``children`` holds the reports of sub-targets, e.g. the links found in an
    e-mail. The score of a report is its own findings plus the riskiest child:
    a single bad link is enough to condemn a message, the others only
    corroborate it.
    """

    kind: str
    target: str
    findings: List[Finding] = field(default_factory=list)
    children: List[Report] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def add(
        self,
        rule: str,
        severity: Severity,
        message: str,
        evidence: str = "",
    ) -> None:
        self.extend([Finding(rule, severity, message, evidence)])

    def extend(self, findings: Iterable[Finding]) -> None:
        seen: Set[Tuple[str, str]] = {(f.rule, f.message) for f in self.findings}
        for finding in findings:
            key = (finding.rule, finding.message)
            if key not in seen:
                seen.add(key)
                self.findings.append(finding)

    @property
    def own_points(self) -> int:
        return sum(POINTS[f.severity] for f in self.findings)

    @property
    def score(self) -> int:
        child_max: Optional[int] = max((c.score for c in self.children), default=0)
        return min(100, self.own_points + (child_max or 0))

    @property
    def verdict(self) -> Verdict:
        return verdict_for(self.score)

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "kind": self.kind,
            "target": self.target,
            "score": self.score,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.children:
            data["children"] = [c.to_dict() for c in self.children]
        if self.notes:
            data["notes"] = list(self.notes)
        return data
