"""Datamodels for verification service responses."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Optional, Dict, Any


@dataclass
class DiffAnalysisModel:
    summary: str
    risk_level: str
    recommendations: List[str]
    diff: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DiffAnalysisModel":
        return cls(
            summary=data.get("summary", ""),
            risk_level=data.get("risk_level", "unknown"),
            recommendations=list(data.get("recommendations", [])),
            diff=data.get("diff", ""),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationResponse:
    file_id: str
    verification: Dict[str, Any]
    diff_analysis: Optional[DiffAnalysisModel] = None

    def to_dict(self) -> Dict[str, Any]:
        payload = {
            "file_id": self.file_id,
            "verification": self.verification,
        }
        if self.diff_analysis is not None:
            payload["diff_analysis"] = self.diff_analysis.to_dict()
        return payload


@dataclass
class ZipVerificationResponse:
    file_id: str
    file_name: str
    verification_status: str  # blocked|warning|secure|unknown
    security_score: int  # 0-100
    sha256_hash: Optional[str] = None
    signature_valid: Optional[bool] = None
    verification_details: Dict[str, Any] = None
    threats_detected: List[str] = None
    recommendations: List[str] = None
    errors: List[str] = None

    def __post_init__(self):
        if self.verification_details is None:
            self.verification_details = {}
        if self.threats_detected is None:
            self.threats_detected = []
        if self.recommendations is None:
            self.recommendations = []
        if self.errors is None:
            self.errors = []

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


__all__ = ["DiffAnalysisModel", "VerificationResponse", "ZipVerificationResponse"]

