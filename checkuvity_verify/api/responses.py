"""JSON bodies the API returns."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class VerificationResponse:
    """POST /verify"""

    file_id: str
    verification: Dict[str, Any]
    diff_analysis: Optional[Any] = None  # diff.DiffReport when the content changed

    def to_dict(self) -> Dict[str, Any]:
        payload = {"file_id": self.file_id, "verification": self.verification}
        if self.diff_analysis is not None:
            payload["diff_analysis"] = self.diff_analysis.to_dict()
        return payload


@dataclass
class ZipVerificationResponse:
    """POST /upload"""

    file_id: str
    file_name: str
    verification_status: str  # secure | warning | unknown | blocked
    security_score: int       # 0-100
    sha256_hash: Optional[str] = None
    signature_valid: Optional[bool] = None
    verification_details: Dict[str, Any] = field(default_factory=dict)
    threats_detected: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_id": self.file_id,
            "file_name": self.file_name,
            "verification_status": self.verification_status,
            "security_score": self.security_score,
            "sha256_hash": self.sha256_hash,
            "signature_valid": self.signature_valid,
            "verification_details": self.verification_details,
            "threats_detected": self.threats_detected,
            "recommendations": self.recommendations,
            "errors": self.errors,
        }


__all__ = ["VerificationResponse", "ZipVerificationResponse"]
