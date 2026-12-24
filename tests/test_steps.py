"""One test group per upload step."""

import base64

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from checkuvity_verify.upload.bundle import cleanup_temp_dir, extract_zip
from checkuvity_verify.upload.records import FileRecord
from checkuvity_verify.upload.scoring import final_verdict, status_for
from checkuvity_verify.upload.signature import check_signature

from .conftest import DATA


# ---- bundle

def test_bundle_finds_all_three_files(tmp_path, make_zip):
    path = tmp_path / "b.zip"
    path.write_bytes(make_zip())
    bundle = extract_zip(str(path))
    assert bundle["file_name"] == "notes.txt" and bundle["file_content"] == DATA
    assert bundle["sig_name"] == "notes.sig" and bundle["public_key"].startswith(b"-----BEGIN PUBLIC KEY")
    cleanup_temp_dir(bundle["temp_dir"])


@pytest.mark.parametrize("files, message", [
    (("notes.txt", "public_key.pem"), "Signature file"),
    (("notes.txt", "notes.sig"), "Public key"),
    (("notes.sig", "public_key.pem"), "Original file"),
])
def test_bundle_names_the_missing_file(tmp_path, make_zip, files, message):
    path = tmp_path / "b.zip"
    path.write_bytes(make_zip(files=files))
    with pytest.raises(ValueError, match=message):
        extract_zip(str(path))


# ---- signature

def test_signature_schemes(key, pem):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    pkcs1 = key.sign(DATA, padding.PKCS1v15(), hashes.SHA256())
    assert check_signature(pkcs1, pem, DATA) == (True, None)
    assert check_signature(key.sign(DATA, pss, hashes.SHA256()), pem, DATA) == (True, None)
    assert check_signature(key.sign(DATA, padding.PKCS1v15(), hashes.SHA1()), pem, DATA) == (True, None)
    assert check_signature(base64.b64encode(pkcs1), pem, DATA) == (True, None)


def test_signature_fails_on_changed_file(key, pem):
    sig = key.sign(DATA, padding.PKCS1v15(), hashes.SHA256())
    valid, error = check_signature(sig, pem, DATA + b"!")
    assert not valid and error.startswith("All signature verification methods failed. Last error: SHA1")


def test_signature_reports_a_bad_key():
    valid, error = check_signature(b"x" * 256, b"not a key", DATA)
    assert not valid and error.startswith("Public key load error")


# ---- records

def test_record_hashes_and_row():
    rec = FileRecord.build("id-1", "u-1", "notes.txt", DATA, b"sig", b"pem")
    assert rec.storage_path == "u-1/id-1/notes.txt"
    assert rec.signature == base64.b64encode(b"sig").decode()
    assert set(rec.row()) == {"id", "user_id", "file_name", "file_size", "storage_path", "original_hash",
                              "signature", "post_signature_hash", "public_key_pem", "public_key_hash"}
    assert "'notes.txt'" in rec.manual_sql


# ---- scoring

@pytest.mark.parametrize("score, status", [(100, "secure"), (70, "secure"), (69, "warning"), (50, "warning"),
                                           (49, "unknown"), (30, "unknown"), (29, "blocked"), (0, "blocked")])
def test_status_bands(score, status):
    assert status_for(score) == status


def test_ai_score_is_kept():
    v = final_verdict({"security_score": 40, "ai_powered": True}, True, None)
    assert (v.score, v.status, v.details) == (40, "unknown", {"signature_valid": True})


def test_rule_based_zero_is_rescored_from_the_signature():
    assert final_verdict({"security_score": 0}, True, None).score == 100
    assert final_verdict({"security_score": 0, "threats_detected": ["x"]}, True, None).status == "warning"
    assert final_verdict({"security_score": 0}, False, "bad").details == {"signature_valid": False, "signature_error": "bad"}
