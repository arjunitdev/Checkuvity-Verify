"""Check the bundle's RSA signature against the file, before any AI or database lookups.

People sign files with different tools, so this tries the common schemes in turn
and passes on the first one that fits.
"""

from __future__ import annotations

import base64
import logging
from typing import Optional, Tuple

log = logging.getLogger(__name__)


def _maybe_base64(sig: bytes) -> bytes:
    """Some tools write the .sig as base64 text. Decode it if so, otherwise use the raw bytes."""
    if isinstance(sig, bytes):
        try:
            decoded = base64.b64decode(sig, validate=True)
            if len(decoded) > 0:
                return decoded
        except Exception:
            pass
    return sig


def check_signature(sig_content: bytes, public_key_pem: bytes, file_bytes: bytes) -> Tuple[bool, Optional[str]]:
    """Return (signature_valid, error_message)."""
    try:
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        log.warning("cryptography is not installed, skipping the signature check")
        return False, "cryptography library not installed"

    try:
        sig = _maybe_base64(sig_content)

        try:
            key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
        except Exception as key_error:
            return False, f"Public key load error: {str(key_error)}"

        def file_digest():
            digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
            digest.update(file_bytes)
            return digest.finalize()

        # (label, message to verify, padding, hash). Order matters: the error names the last one tried.
        attempts = [
            ("PSS", lambda: file_bytes, lambda: padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256),
            ("PKCS1v15", lambda: file_bytes, padding.PKCS1v15, hashes.SHA256),
            ("Hash-based", file_digest, padding.PKCS1v15, hashes.SHA256),  # signer signed the SHA-256 digest itself
            ("SHA1", lambda: file_bytes, padding.PKCS1v15, hashes.SHA1),   # older tools
        ]
        last_error = None
        for label, message, pad, algorithm in attempts:
            try:
                key.verify(sig, message(), pad(), algorithm())
                log.info("Signature valid (%s)", label)
                return True, None
            except Exception as e:
                last_error = f"{label}: {str(e)}"

        return False, f"All signature verification methods failed. Last error: {last_error}"
    except Exception as sig_error:
        log.exception("Signature check crashed")
        return False, f"Signature verification exception: {str(sig_error)}"


__all__ = ["check_signature"]
