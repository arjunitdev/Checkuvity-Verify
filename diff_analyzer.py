"""Lightweight diff analysis for verification reports."""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from typing import List, Optional


RISK_KEYWORDS = {
    "high": ["password", "token", "secret", "exec", "subprocess", "system"],
    "medium": ["http://", "https://", "chmod", "chown", "wget", "curl"],
}


@dataclass
class DiffReport:
    summary: str
    risk_level: str
    recommendations: List[str]
    diff: str

    def to_dict(self) -> dict:
        return {
            "summary": self.summary,
            "risk_level": self.risk_level,
            "recommendations": self.recommendations,
            "diff": self.diff,
        }


def _score_diff(diff: str) -> str:
    lowered = diff.lower()
    for keyword in RISK_KEYWORDS["high"]:
        if keyword in lowered:
            return "high"
    for keyword in RISK_KEYWORDS["medium"]:
        if keyword in lowered:
            return "medium"
    return "low"


def analyze_diff(
    original_text: Optional[str],
    modified_text: Optional[str],
    filename: str,
) -> DiffReport:
    """Produce a heuristic diff report between two text blobs."""

    if original_text is None:
        original_text = ""
    if modified_text is None:
        modified_text = ""

    diff_lines = list(
        difflib.unified_diff(
            original_text.splitlines(),
            modified_text.splitlines(),
            fromfile=f"{filename} (original)",
            tofile=f"{filename} (modified)",
            lineterm="",
        )
    )

    diff_text = "\n".join(diff_lines)

    if not diff_text.strip():
        return DiffReport(
            summary="Hashes diverged but no textual differences were detected (binary or metadata change).",
            risk_level="unknown",
            recommendations=[
                "Perform manual binary comparison.",
                "Verify the signing source for this artifact.",
            ],
            diff="",
        )

    risk = _score_diff(diff_text)

    recommendations = [
        "Validate the intent of the changes.",
        "Re-sign the artifact if the modifications are legitimate.",
    ]
    if risk == "high":
        recommendations.insert(0, "Immediately escalate to security review.")
    elif risk == "medium":
        recommendations.insert(0, "Confirm the configuration or network changes with the owner.")

    summary = (
        f"Detected textual modifications in {filename}. "
        f"Risk classification: {risk.capitalize()}"
    )

    return DiffReport(
        summary=summary,
        risk_level=risk,
        recommendations=recommendations,
        diff=diff_text,
    )


__all__ = ["DiffReport", "analyze_diff"]

