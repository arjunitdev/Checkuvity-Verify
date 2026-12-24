"""Service settings, read from environment variables. See .env.example for the full list."""

from dataclasses import dataclass
from typing import Optional
import os


@dataclass
class SupabaseConfig:
    url: str
    service_role_key: str


@dataclass
class VerificationConfig:
    supabase: SupabaseConfig
    default_user_id: str
    email_recipients: Optional[list[str]] = None


def load_config() -> VerificationConfig:
    """Load configuration from environment variables."""

    # Strip whitespace and newlines from environment variables
    supabase_url = os.getenv("SUPABASE_URL", "").strip()
    supabase_service_role_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()

    if not supabase_url or not supabase_service_role_key:
        raise RuntimeError("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set")

    default_user_id = os.getenv(
        "VERIFICATION_DEFAULT_USER_ID",
        "00000000-0000-0000-0000-000000000000",
    ).strip()
    
    # Get email recipients from environment variable (comma-separated)
    email_recipients_str = os.getenv("VERIFICATION_EMAIL_RECIPIENTS", "")
    email_recipients = [r.strip() for r in email_recipients_str.split(",") if r.strip()] if email_recipients_str else []

    return VerificationConfig(
        supabase=SupabaseConfig(
            url=supabase_url,
            service_role_key=supabase_service_role_key,
        ),
        default_user_id=default_user_id,
        email_recipients=email_recipients,
    )


__all__ = ["VerificationConfig", "SupabaseConfig", "load_config"]

