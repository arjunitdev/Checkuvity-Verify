"""The upload flow, start to finish. Each step is a call into its own module.

1. Read the zip and pull out the file, its .sig and the public key   (bundle.py)
2. Save a row for it in Supabase                                       (records.py)
3. Check the RSA signature ourselves                                   (signature.py)
4. Ask the agent service for a trust score and advice                  (agents/)
5. Settle the final score and status                                   (scoring.py)
6. Email an alert if it isn't secure                                   (notify.py)

Returns (json_body, http_status). No Flask in here, so it runs in tests as-is.
"""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
import threading
import uuid
from typing import Optional, Tuple

from ..api.responses import ZipVerificationResponse
from ..notify import alert_if_insecure
from ..services import Services
from . import records
from .bundle import cleanup_temp_dir, extract_zip
from .scoring import fallback_assessment, final_verdict
from .signature import check_signature

log = logging.getLogger(__name__)

AGENT_TIMEOUT_SECONDS = 120  # the two AI agents can take a while to answer

CONFIG_ERROR = {
    "error": "Configuration error",
    "errors": ["Failed to load configuration. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables."],
}


def handle_upload(files, form, services: Services) -> Tuple[dict, int]:
    # ---- Preconditions: settings, database, and a .zip in the request
    try:
        config = services.config
        if config is None:
            return CONFIG_ERROR, 500

        db, problems = services.ensure_supabase()
        if db is None:
            return {"error": "Supabase client initialization failed", "errors": problems}, 500

        agent = services.ensure_agent()
        if agent is None:
            log.warning("Agent service unavailable, uploads get a signature check only")

        upload, error = _read_request_file(files)
        if error:
            return error

        user_id = (form.get("user_id") or config.default_user_id).strip()
    except Exception as init_error:
        log.exception("Upload setup failed")
        return {"error": "Server initialization error",
                "errors": [f"Failed to initialize upload handler: {str(init_error)}"]}, 500

    temp_zip_path: Optional[str] = None
    temp_dir: Optional[str] = None
    agent_file: Optional[str] = None
    try:
        # ---- 1. Unpack the bundle
        try:
            upload.seek(0)
            size = len(upload.read())
            upload.seek(0)
            log.info("Received %s (%d bytes)", upload.filename, size)
        except Exception as read_error:
            return {"error": "Failed to read uploaded file", "errors": [f"File read error: {str(read_error)}"]}, 400

        temp = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
        temp_zip_path = temp.name
        upload.save(temp_zip_path)
        temp.close()

        try:
            bundle = extract_zip(temp_zip_path)
            temp_dir = bundle.get("temp_dir")
        except Exception as extract_error:
            log.exception("Couldn't unpack the zip")
            return {"error": "Failed to extract ZIP file", "errors": [f"ZIP extraction error: {str(extract_error)}"]}, 400

        file_name = bundle["file_name"]
        file_bytes = records._as_bytes(bundle["file_content"])
        sig_bytes = records._as_bytes(bundle["sig_content"]) if bundle["sig_content"] else None

        # ---- 2. Save the row
        record = records.FileRecord.build(str(uuid.uuid4()), user_id, file_name, file_bytes, sig_bytes, bundle["public_key"])
        file_id, save_error = records.save(db, record)
        if save_error:
            return save_error, 500
        if not file_id:
            return {"error": "Failed to upload files to Supabase",
                    "errors": ["Could not create file record in database. Check server logs for details."]}, 500

        problem = records.check_saved(db, file_id)
        if problem:
            return {"error": "File record validation failed",
                    "errors": [f"Could not validate file record: {problem}"], "file_id": file_id}, 500

        # ---- 3. Our own signature check
        signature_valid, signature_error = check_signature(bundle["sig_content"], bundle["public_key"], file_bytes)

        # ---- 4. Trust score from the agent service
        if agent is None:
            assessment = fallback_assessment("unknown", "Verification service not available - basic verification only", None)
            assessment["file_id"] = file_id
        else:
            agent_file = _write_temp(file_bytes)
            assessment = _ask_agent(agent, file_id, record.user_id, agent_file, signature_valid)

        # ---- 5. Final score
        verdict = final_verdict(assessment, signature_valid, signature_error)

        # ---- 6. Alert
        alert_if_insecure(
            services.notifier, config,
            file_id=file_id, file_name=file_name, status=verdict.status, score=verdict.score,
            signature_valid=signature_valid, threats=verdict.threats, recommendations=verdict.recommendations,
        )

        return ZipVerificationResponse(
            file_id=file_id,
            file_name=file_name,
            verification_status=verdict.status,
            security_score=verdict.score,
            sha256_hash=hashlib.sha256(file_bytes).hexdigest(),
            signature_valid=signature_valid,
            verification_details=verdict.details,
            threats_detected=verdict.threats,
            recommendations=verdict.recommendations,
            errors=[],
        ).to_dict(), 200

    except ValueError as e:
        log.exception("Bad upload")
        return {"error": str(e), "errors": [str(e)]}, 400
    except Exception as e:
        log.exception("Upload failed")
        return {"error": "Internal server error",
                "errors": [f"An unexpected error occurred: {str(e)}", "Check server console for detailed error information"]}, 500
    finally:
        for path in (temp_zip_path, agent_file):
            if path and os.path.exists(path):
                try:
                    os.unlink(path)
                except Exception:
                    pass
        if temp_dir:
            cleanup_temp_dir(temp_dir)


def _read_request_file(files):
    """Return (upload, None) or (None, (error_body, 400))."""
    if "file" not in files:
        return None, ({"error": "No file provided"}, 400)
    upload = files["file"]
    if upload is None:
        return None, ({"error": "File object is None"}, 400)
    if upload.filename == "":
        return None, ({"error": "No file selected"}, 400)
    if not upload.filename.lower().endswith(".zip"):
        return None, ({"error": "File must be a .zip archive"}, 400)
    return upload, None


def _write_temp(file_bytes: bytes) -> Optional[str]:
    """The agent reads the file from disk, so give it a copy."""
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
            f.write(file_bytes)
            return f.name
    except Exception:
        log.exception("Couldn't write a temp copy for the agent")
        return None


def _ask_agent(agent, file_id: str, user_id: str, file_path: Optional[str], signature_valid: bool) -> dict:
    """Run the agent in a thread so a slow model can't hang the request past the timeout."""
    result, failure = [None], [None]

    def run():
        try:
            result[0] = agent.verify_file(file_id, user_id, file_path=file_path, basic_signature_valid=signature_valid)
        except Exception as e:
            failure[0] = e

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=AGENT_TIMEOUT_SECONDS)

    if worker.is_alive():
        log.warning("Agent timed out after %ss", AGENT_TIMEOUT_SECONDS)
        answer = fallback_assessment("processing", "Verification is still processing - check status later", signature_valid)
    elif failure[0] is not None:
        log.error("Agent failed: %s", failure[0])
        answer = fallback_assessment("error", f"Verification service error: {str(failure[0])}", signature_valid)
    elif result[0] is None:
        answer = fallback_assessment("unknown", "Verification service returned None", signature_valid)
    else:
        return result[0]
    answer["file_id"] = file_id
    return answer


__all__ = ["handle_upload"]
