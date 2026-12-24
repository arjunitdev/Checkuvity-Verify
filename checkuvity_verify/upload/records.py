"""Save the uploaded file's row in the `files` table.

We go through the Supabase client first. On serverless hosts that client sometimes
loses its connection pool, so for connection errors we retry once over plain HTTP.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Tuple

log = logging.getLogger(__name__)

DEFAULT_USER_ID = "00000000-0000-0000-0000-000000000000"
# The Supabase project this service was deployed against. Only used in error hints.
SUPABASE_PROJECT_REF = "rzouthtgvbfsuyuenzlo"


def _as_bytes(value) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


@dataclass
class FileRecord:
    """Everything we store about one upload."""

    id: str
    user_id: str
    file_name: str
    file_size: int
    storage_path: str
    original_hash: str
    signature: Optional[str]            # base64 of the .sig bytes
    post_signature_hash: Optional[str]  # SHA-256 of the .sig bytes
    public_key_pem: str
    public_key_hash: str
    manual_sql: str                     # same insert as SQL, returned in errors for a manual retry

    @classmethod
    def build(cls, file_id: str, user_id: str, file_name: str, file_bytes: bytes,
              sig_bytes: Optional[bytes], public_key) -> "FileRecord":
        public_key_bytes = _as_bytes(public_key)
        try:
            public_key_pem = public_key.decode("utf-8") if isinstance(public_key, bytes) else str(public_key)
        except Exception:
            public_key_pem = str(public_key)

        storage_path = f"{user_id}/{file_id}/{file_name}"
        original_hash = hashlib.sha256(file_bytes).hexdigest()
        public_key_hash = hashlib.sha256(public_key_bytes).hexdigest()
        post_signature_hash = hashlib.sha256(sig_bytes).hexdigest() if sig_bytes else None
        signature_b64 = base64.b64encode(sig_bytes).decode("utf-8") if sig_bytes else None
        manual_sql = _insert_sql(file_id, user_id, file_name, len(file_bytes), storage_path, original_hash,
                                 signature_b64, post_signature_hash, public_key_pem, public_key_hash)

        return cls(
            id=file_id,
            user_id=(user_id.strip() if user_id else DEFAULT_USER_ID),
            file_name=file_name,
            file_size=len(file_bytes),
            storage_path=storage_path,
            original_hash=original_hash,
            signature=signature_b64,
            post_signature_hash=post_signature_hash,
            public_key_pem=public_key_pem,
            public_key_hash=public_key_hash,
            manual_sql=manual_sql,
        )

    def row(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "storage_path": self.storage_path,
            "original_hash": self.original_hash,
            "signature": self.signature,
            "post_signature_hash": self.post_signature_hash,
            "public_key_pem": self.public_key_pem,
            "public_key_hash": self.public_key_hash,
        }

    def changes(self) -> dict:
        """Fields we overwrite when the same user uploads a file with the same name again."""
        return {
            "file_size": self.file_size,
            "storage_path": self.storage_path,
            "original_hash": self.original_hash,
            "signature": self.signature,
            "post_signature_hash": self.post_signature_hash,
            "public_key_pem": self.public_key_pem,
            "public_key_hash": self.public_key_hash,
            "updated_at": datetime.utcnow().isoformat(),
        }


def _insert_sql(file_id, user_id, file_name, size, storage_path, original_hash,
                signature_b64, post_signature_hash, public_key_pem, public_key_hash) -> str:
    def q(text):
        if text is None:
            return "NULL"
        escaped = str(text).replace("'", "''")
        return f"'{escaped}'"

    return f"""
        INSERT INTO files (
            id, user_id, file_name, file_size, storage_path,
            original_hash, signature, post_signature_hash,
            public_key_pem, public_key_hash
        ) VALUES (
            '{file_id}'::uuid,
            '{user_id}'::uuid,
            {q(file_name)},
            {size},
            {q(storage_path)},
            {q(original_hash)},
            {q(signature_b64)},
            {q(post_signature_hash)},
            {q(public_key_pem)},
            {q(public_key_hash)}
        ) RETURNING id;
        """


# ---------------------------------------------------------------- saving

def save(db, record: FileRecord) -> Tuple[str, Optional[dict]]:
    """Insert the row, or update it if this user already has a file with this name.

    Returns (file_id, None) on success, or (file_id, error_body) for a 500 response.
    """
    file_id = record.id
    try:
        return _save_with_client(db, record), None
    except Exception as client_error:
        log.exception("Supabase client couldn't save the file row")
        error_str = str(client_error)

        if _is_invalid_key(error_str):
            return file_id, _invalid_key_body(client_error, record)

        if _is_connection_error(client_error):
            try:
                file_id = _save_over_rest(record) or file_id
            except Exception as http_error:
                log.exception("Plain HTTP retry failed too")
                return file_id, _both_failed_body(client_error, http_error, record)
            # Known gap, kept as-is: even when the HTTP retry saves the row, we still
            # fall through and report the client error below. See README "What it can't do yet".

        return file_id, _client_error_body(client_error, file_id)


def _save_with_client(db, record: FileRecord) -> str:
    files = lambda: db.client.table("files")  # noqa: E731
    existing = files().select("id").eq("user_id", record.user_id).eq("file_name", record.file_name).limit(1).execute()

    if existing.data and len(existing.data) > 0:
        existing_id = existing.data[0]["id"]
        updated = files().update(record.changes()).eq("id", existing_id).execute()
        if updated.data:
            return existing_id
        check = files().select("id").eq("id", existing_id).execute()
        if check.data and len(check.data) > 0:
            return existing_id
        raise Exception("Update failed - record not found")

    inserted = files().insert(record.row()).execute()
    if hasattr(inserted, "data") and inserted.data:
        return record.id
    check = files().select("id").eq("id", record.id).execute()
    if check.data and len(check.data) > 0:
        return record.id
    raise Exception("Client insert returned no data and verification failed")


def _save_over_rest(record: FileRecord) -> Optional[str]:
    """Same save as above, straight against Supabase's REST API. Returns a new id if the server gave one."""
    import requests

    url = os.getenv("SUPABASE_URL", "").strip()
    key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    if not url or not key:
        raise Exception("SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY not set")

    headers = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    response = requests.post(f"{url}/rest/v1/files", json=record.row(), headers=headers, timeout=10)

    if response.status_code in [200, 201]:
        data = response.json()
        if data and len(data) > 0:
            return data[0].get("id") if isinstance(data, list) else data.get("id")
        check = requests.get(f"{url}/rest/v1/files?id=eq.{record.id}&select=id", headers=headers, timeout=10)
        if check.status_code == 200 and check.json():
            return None
        raise Exception("Direct HTTP insert returned no data and verification failed")

    if response.status_code == 409:  # same user and file name already stored
        update = requests.patch(
            f"{url}/rest/v1/files?user_id=eq.{record.user_id}&file_name=eq.{record.file_name}",
            json=record.changes(), headers=headers, timeout=10,
        )
        if update.status_code == 200:
            data = update.json()
            if data and len(data) > 0:
                return data[0].get("id")
            raise Exception("Update returned no data")
        raise Exception(f"Update failed with status {update.status_code}: {update.text}")

    raise Exception(f"Direct HTTP request failed with status {response.status_code}: {response.text}")


# ---------------------------------------------------------------- error bodies

def _is_invalid_key(error_str: str) -> bool:
    return (
        "401" in error_str
        or "Invalid API key" in error_str
        or ("Invalid" in error_str and "API" in error_str and "key" in error_str.lower())
    )


def _is_connection_error(error: Exception) -> bool:
    s = str(error)
    return (
        "Device or resource busy" in s
        or "Errno 16" in s
        or "ConnectError" in s
        or "ConnectError" in type(error).__name__
        or "connection" in s.lower()
        or "Connection" in s
    )


def _invalid_key_body(error: Exception, record: FileRecord) -> dict:
    ref = SUPABASE_PROJECT_REF
    return {
        "error": "Failed to upload files to Supabase",
        "errors": [
            f"Supabase client error: {error}",
            f"Error type: {type(error).__name__}",
            "Invalid API key - the SUPABASE_SERVICE_ROLE_KEY in Vercel is incorrect or from wrong project",
            "",
            "To fix this:",
            f"1. Go to: https://supabase.com/dashboard/project/{ref}/settings/api",
            "2. Copy the 'service_role' key (secret key, NOT anon key)",
            "3. Run: vercel env add SUPABASE_SERVICE_ROLE_KEY production",
            "4. Paste the service_role key when prompted",
            "5. Redeploy: vercel --prod --yes",
            "",
            f"Make sure you're using the service_role key from project '{ref}' (Checkuvity Verifier)",
        ],
        "file_id": record.id,
        "error_type": "InvalidAPIKey",
        "sql_query": record.manual_sql,
        "file_record": record.row(),
        "suggestion": f"Update SUPABASE_SERVICE_ROLE_KEY in Vercel with the correct service_role key from project {ref}",
    }


def _both_failed_body(client_error: Exception, http_error: Exception, record: FileRecord) -> dict:
    return {
        "error": "Failed to upload files to Supabase",
        "errors": [
            f"Supabase client error: {client_error}",
            f"Direct HTTP request error: {str(http_error)}",
            f"Error type: {type(client_error).__name__}",
            "Both client and direct HTTP failed - this is a known httpx connection pool issue in serverless",
            "The file data has been prepared and can be inserted manually via Supabase MCP execute_sql",
            f"File ID: {record.id}",
            f"File name: {record.file_name}",
            f"User ID: {record.user_id}",
        ],
        "file_id": record.id,
        "error_type": type(client_error).__name__,
        "sql_query": record.manual_sql,
        "file_record": record.row(),
        "suggestion": "Use Supabase MCP execute_sql with the provided SQL query to insert the file record directly",
    }


def _client_error_body(error: Exception, file_id: str) -> dict:
    s = str(error)
    lower = s.lower()
    body = {
        "error": "Failed to upload files to Supabase",
        "errors": [f"Supabase client error: {s}", f"Error type: {type(error).__name__}"],
        "file_id": file_id,
        "error_type": type(error).__name__,
    }
    if "duplicate key" in lower or "23505" in s or "unique constraint" in lower:
        body["errors"] += ["Duplicate key error - file with same name already exists for this user",
                           "The file record may already exist in the database"]
    elif "permission" in lower or "rls" in lower or "row-level security" in lower:
        body["errors"] += ["Permission error - check SUPABASE_SERVICE_ROLE_KEY",
                           "Verify the service role key is correct and has proper permissions"]
    elif "not found" in lower or "404" in lower:
        body["errors"] += ["Not found error - check project configuration",
                           "Verify the Supabase project ID and table name are correct"]
    else:
        body["errors"].append("Check server console for detailed error information")
    return body


# ---------------------------------------------------------------- reading back

def check_saved(db, file_id: str) -> Optional[str]:
    """Make sure the row is there with what the agent needs. Returns an error message, or None if it's fine."""
    try:
        result = db.client.table("files").select("*").eq("id", file_id).limit(1).execute()
        if not result.data or len(result.data) == 0:
            raise Exception(f"File record {file_id} not found in database")
        record = result.data[0]
        missing = [f for f in ("original_hash", "signature", "public_key_pem") if not record.get(f)]
        if missing:
            raise Exception(f"File record missing required fields: {missing}")
        return None
    except Exception as e:
        log.exception("Saved file row failed its check")
        return str(e)


__all__ = ["DEFAULT_USER_ID", "FileRecord", "check_saved", "save"]
