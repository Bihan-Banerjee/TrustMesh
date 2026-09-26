"""Risk scoring model: weights, component breakdown, and scored findings.

Scoring is deliberately transparent. A path's risk score is a weighted sum of
four components, each in [0, 1], and the component breakdown travels with the
finding so a reviewer can see exactly why a path scored the way it did. Risk and
confidence are kept orthogonal: risk answers "how bad is this if real", and
confidence answers "how sure are we it is real". Conflating them hides
information a security team needs.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from trustmesh.ir.models import Sensitivity
from trustmesh.reach.model import EscalationPath

# Sensitivity weights used for blast-radius and target-sensitivity scoring.
SENSITIVITY_WEIGHT: dict[str, float] = {
    Sensitivity.SECRETS.value: 1.0,
    Sensitivity.FINANCIAL.value: 1.0,
    Sensitivity.PII.value: 0.9,
    Sensitivity.PROD.value: 0.7,
    Sensitivity.INTERNAL.value: 0.4,
    Sensitivity.NONE.value: 0.1,
}


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class RiskWeights:
    """Weights for the four risk components. They should sum to 1.0."""

    blast_radius: float = 0.30
    target_sensitivity: float = 0.30
    ease: float = 0.20
    exposure: float = 0.20

    def total(self) -> float:
        return self.blast_radius + self.target_sensitivity + self.ease + self.exposure


@dataclass(frozen=True)
class RiskComponents:
    """The four component scores, each in [0, 1], plus supporting counts."""

    blast_radius: float
    target_sensitivity: float
    ease: float
    exposure: float
    reachable_resource_count: int
    max_sensitivity: str


@dataclass(frozen=True)
class ScoredPath:
    """An escalation path decorated with risk, confidence, and a narrative."""

    path: EscalationPath
    risk_score: float
    confidence: float
    severity: Severity
    components: RiskComponents
    narrative: str


def severity_for(risk_score: float) -> Severity:
    if risk_score >= 75:
        return Severity.CRITICAL
    if risk_score >= 50:
        return Severity.HIGH
    if risk_score >= 25:
        return Severity.MEDIUM
    return Severity.LOW
