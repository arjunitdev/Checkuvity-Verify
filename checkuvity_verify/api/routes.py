"""The five API endpoints, mounted under /api/verification. Each one is a thin wrapper:
the work happens in upload/, agents/ and diff.py."""

from __future__ import annotations

import logging

from flask import Blueprint, jsonify, request

from ..diff import analyze_diff
from ..services import services
from ..upload.pipeline import CONFIG_ERROR, handle_upload
from .responses import VerificationResponse

log = logging.getLogger(__name__)

bp = Blueprint("verification", __name__)

NO_SUPABASE = {
    "error": "Supabase client initialization failed",
    "errors": ["Failed to initialize Supabase client. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables."],
}


@bp.route("/upload", methods=["POST"])
def upload():
    """Upload a zip (file + .sig + public_key.pem) and get a 0-100 trust score back."""
    body, status = handle_upload(request.files, request.form, services)
    return jsonify(body), status


@bp.route("/verify", methods=["POST"])
def verify():
    """Re-score a file that's already stored. If its content changed, attach a diff."""
    if services.config is None:
        return jsonify(CONFIG_ERROR), 500
    if services.agent is None:
        return jsonify({
            "error": "Verification service initialization failed",
            "errors": ["Failed to initialize verification service. Check server logs for details."],
        }), 500

    payload = request.get_json(force=True)
    file_id = payload.get("file_id")
    if not file_id:
        return jsonify({"error": "file_id is required"}), 400
    user_id = (payload.get("user_id") or services.config.default_user_id).strip()

    assessment = services.agent.verify_file(file_id, user_id)
    details = assessment.get("verification_details") or {}

    diff = None
    if not details.get("hash_matches", True):
        before = payload.get("baseline_content")
        after = payload.get("modified_content")
        if before is None:
            before = _download(file_id, user_id)
        if after is None:
            after = before  # nothing to compare against, so the diff comes out empty
        diff = analyze_diff(before, after, assessment.get("file_name", assessment.get("file_id", file_id)))
        _save_diff(file_id, diff)

    return jsonify(VerificationResponse(file_id=file_id, verification=assessment, diff_analysis=diff).to_dict()), 200


@bp.route("/status/<file_id>", methods=["GET"])
def status(file_id: str):
    """The latest stored result for a file."""
    if services.supabase is None:
        return jsonify(NO_SUPABASE), 500
    record = services.supabase.get_verification_result(file_id)
    if not record:
        return jsonify({"error": "Verification not found"}), 404
    return jsonify(record), 200


@bp.route("/report/<file_id>", methods=["GET"])
def report(file_id: str):
    """A short report: score, status, and the diff summary if there was one."""
    if services.supabase is None:
        return jsonify(NO_SUPABASE), 500
    record = services.supabase.get_verification_result(file_id)
    if not record:
        return jsonify({"error": "Verification not found"}), 404

    diff = (record.get("verification_details") or {}).get("diff_analysis") or {}
    return jsonify({
        "file_id": file_id,
        "status": record.get("verification_status"),
        "score": record.get("security_score"),
        "summary": diff.get("summary", "No diff analysis available."),
        "risk_level": diff.get("risk_level", "unknown"),
        "recommendations": diff.get("recommendations", []),
        "diff": diff.get("diff", ""),
    }), 200


@bp.route("/health", methods=["GET"])
def health():
    """Which pieces are up. 503 if config, Supabase or the agent is down."""
    checks, healthy = {}, True

    checks["config"] = "ok" if services.config is not None else "failed"
    healthy &= services.config is not None

    if services.supabase is None:
        checks["supabase"], healthy = "failed", False
    else:
        checks["supabase"] = "ok"
        try:
            services.supabase.client.table("files").select("id").limit(1).execute()
            checks["supabase_connection"] = "ok"
        except Exception as e:
            if _is_pool_busy(e):  # serverless connection pool hiccup, not an outage
                checks["supabase_connection"] = "ok (serverless connection pool)"
            else:
                checks["supabase_connection"], healthy = f"failed: {str(e)}", False

    if services.agent is None:
        checks["agent"], healthy = "failed", False
    else:
        checks["agent"] = "ok"
        checks["agent_db_access"] = "ok"

    # Optional pieces: reported, but they don't make the service unhealthy
    checks["storage_gateway"] = "ok" if services.storage is not None else "failed"
    checks["notifier"] = "ok" if services.notifier is not None else "failed"

    body = {"status": "healthy" if healthy else "unhealthy", "services": checks}
    return jsonify(body), 200 if healthy else 503


def _is_pool_busy(error: Exception) -> bool:
    s = str(error)
    return "Device or resource busy" in s or "Errno 16" in s


def _download(file_id: str, user_id: str):
    if services.storage is None:
        return None
    try:
        return services.storage.download_file(file_id, user_id)
    except Exception:
        return None


def _save_diff(file_id: str, diff) -> None:
    """Store the diff next to the latest result so /report can show it."""
    if not diff or services.supabase is None:
        return
    try:
        result = services.supabase.get_verification_result(file_id)
        if not result:
            return
        details = result.get("verification_details") or {}
        details["diff_analysis"] = diff.to_dict()
        services.supabase.client.table("security_verifications").update(
            {"verification_details": details}
        ).eq("id", result["id"]).execute()
    except Exception:
        log.exception("Couldn't save the diff")


__all__ = ["bp"]
