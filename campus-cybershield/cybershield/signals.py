"""The Signal type shared by every detector, and its JSON form."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


def severity_for(weight: float) -> str:
    if weight <= 0:
        return "info"
    if weight < 10:
        return "low"
    if weight < 25:
        return "medium"
    if weight < 40:
        return "high"
    return "critical"


@dataclass
class Signal:
    """One piece of evidence. `group` controls how correlated signals are combined in scoring."""
    id: str
    source: str  # url_analysis | impersonation | domain_age | external | community | trust
    group: str
    weight: float
    title: str
    explanation: str
    matched: list = field(default_factory=list)

    @property
    def severity(self) -> str:
        return severity_for(self.weight)

    def to_dict(self) -> dict:
        d = {"id": self.id, "source": self.source, "severity": self.severity,
             "weight": round(self.weight, 1), "title": self.title, "explanation": self.explanation}
        if self.matched:
            d["matched"] = list(self.matched)
        return d
