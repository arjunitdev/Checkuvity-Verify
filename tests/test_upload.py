"""The whole upload flow with fake Supabase, agent and email."""

from checkuvity_verify.upload.pipeline import handle_upload

from .conftest import FakeAgent, Upload


def upload(services, data, name="bundle.zip", form=None):
    return handle_upload({"file": Upload(name, data)}, form or {}, services)


def test_happy_path(services, make_zip):
    body, status = upload(services, make_zip())
    assert status == 200
    assert body["signature_valid"] is True
    assert (body["security_score"], body["verification_status"]) == (40, "unknown")
    assert services.agent.calls[0][1:] == ("u-1", True)
    assert len(services.notifier.sent) == 1  # 40 is below 50, so an alert goes out
    assert [t for t, _ in services.supabase.calls] == ["files", "files", "files"]  # lookup, insert, read back


def test_same_name_updates_the_existing_row(services, make_zip):
    services.supabase.existing = True
    body, status = upload(services, make_zip())
    assert status == 200 and body["file_id"] == "existing-1"


def test_rejects_requests_without_a_zip(services, make_zip):
    assert handle_upload({}, {}, services) == ({"error": "No file provided"}, 400)
    assert upload(services, b"x", name="a.txt") == ({"error": "File must be a .zip archive"}, 400)
    body, status = upload(services, make_zip(files=("notes.txt", "public_key.pem")))
    assert status == 400 and body["error"] == "Failed to extract ZIP file"


def test_missing_settings(services, make_zip):
    services.config = None
    body, status = upload(services, make_zip())
    assert status == 500 and body["error"] == "Configuration error"


def test_database_errors_explain_themselves(services, make_zip):
    services.supabase.insert_error = "duplicate key value violates unique constraint"
    body, status = upload(services, make_zip())
    assert status == 500 and "Duplicate key error" in body["errors"][2]


def test_agent_failure_falls_back_to_the_signature(services, make_zip):
    services.agent = FakeAgent(error=RuntimeError("model down"))
    body, status = upload(services, make_zip())
    assert status == 200 and (body["security_score"], body["verification_status"]) == (100, "secure")
    assert body["verification_details"]["message"] == "Verification service error: model down"


def test_no_agent_still_checks_the_signature(services, make_zip):
    services.agent = None
    services.ensure_agent = lambda: None
    body, status = upload(services, make_zip(sig=b"\x01" * 256))
    assert status == 200 and body["signature_valid"] is False and body["verification_status"] == "blocked"
