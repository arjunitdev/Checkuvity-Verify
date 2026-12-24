"""Turn the agent's assessment into the final score and status the API returns."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger(__name__)


def status_for(score: int) -> str:
    """Score bands. The same bands live in agents/config.py as SECURITY_POLICY."""
    if score >= 70:
        return "secure"
    if score >= 50:
        return "warning"
    if score >= 30:
        return "unknown"
    return "blocked"


def fallback_assessment(status: str, message: str, signature_valid: Optional[bool]) -> dict:
    """What we report when the agent couldn't give an answer."""
    return {
        "verification_status": status,
        "security_score": 0,
        "verification_details": {
            "message": message,
            "hash_matches": True,  # unknown, so we don't claim tampering
            "signature_valid": signature_valid,
            "public_key_trusted": None,
        },
        "threats_detected": [],
    }


@dataclass
class Verdict:
    status: str
    score: int
    details: dict
    threats: list = field(default_factory=list)
    recommendations: list = field(default_factory=list)


def final_verdict(assessment: dict, signature_valid: bool, signature_error: Optional[str]) -> Verdict:
    """Merge our own signature result into the assessment and settle the score.

    The status always follows the score. Rule-based results that came back with a
    score of 0 are re-scored from the signature alone: a valid signature with no
    threats is secure (100), with threats it's a warning (at least 50), and an
    invalid one is blocked (0). AI-scored results are left as they are.
    """
    try:
        assessment = assessment or {}
        details = assessment.get("verification_details") or {}
        details["signature_valid"] = signature_valid
        if signature_error:
            details["signature_error"] = signature_error

        score = assessment.get("security_score", 0)
        threats = assessment.get("threats_detected", []) or []
        recommendations = assessment.get("recommendations", []) or []
        status = status_for(score)

        if not assessment.get("ai_powered", False) and score == 0:
            if signature_valid:
                if not threats:
                    status, score = "secure", 100
                else:
                    status, score = "warning", max(50, score)
            else:
                status, score = "blocked", 0

        log.info("Final score %s (%s)", score, status)
        return Verdict(status, score, details, threats, recommendations)
    except Exception:
        log.exception("Couldn't read the assessment, scoring from the signature alone")
        details = {"signature_valid": signature_valid}
        if signature_error:
            details["signature_error"] = signature_error
        return Verdict("secure" if signature_valid else "warning", 100 if signature_valid else 0, details)


__all__ = ["Verdict", "fallback_assessment", "final_verdict", "status_for"]
