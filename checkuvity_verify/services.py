"""The shared clients every request uses, built once when the app starts.

Each one is optional. If Supabase keys or the OpenAI key are missing, the app still
starts: the routes that need the missing piece return a clear error, and /health says
which piece is down. Supabase and the agent service are retried on the next upload,
because on serverless hosts a cold start can fail where a warm request succeeds.
"""

from __future__ import annotations

import logging
import os
from typing import List, Optional, Tuple

from .agents.service import SecurityVerificationService
from .agents.tools.database import SupabaseSecurityTools
from .notify import VerificationNotifier
from .settings import VerificationConfig, load_config
from .storage.gateway import StorageGateway

log = logging.getLogger(__name__)


def _env(name: str) -> Optional[str]:
    return os.getenv(name, "").strip() if os.getenv(name) else None


def _try(label: str, build):
    try:
        return build()
    except Exception as e:
        log.warning("%s not available: %s", label, e)
        return None


class Services:
    def __init__(self) -> None:
        self.config: Optional[VerificationConfig] = None
        self.supabase: Optional[SupabaseSecurityTools] = None   # database tables
        self.agent: Optional[SecurityVerificationService] = None  # trust scoring + AI agents
        self.storage: Optional[StorageGateway] = None            # stored file bodies
        self.notifier: Optional[VerificationNotifier] = None     # alert emails

    def start(self) -> "Services":
        self.config = _try("Config (SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)", load_config)
        self.agent = _try("Verification agent", SecurityVerificationService)
        if _env("SUPABASE_URL") and _env("SUPABASE_SERVICE_ROLE_KEY"):
            self.supabase = _try("Supabase client", lambda: SupabaseSecurityTools(use_service_role=True))
        else:
            log.warning("SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY not set")
        self.storage = _try("Storage gateway", StorageGateway.create)
        self.notifier = _try("Notifier", VerificationNotifier)
        return self

    def ensure_supabase(self) -> Tuple[Optional[SupabaseSecurityTools], List[str]]:
        """Return the client, building it now if startup couldn't. Also returns what went wrong."""
        if self.supabase is not None:
            return self.supabase, []

        url, key = _env("SUPABASE_URL"), _env("SUPABASE_SERVICE_ROLE_KEY")
        problems = []
        if not url:
            problems.append("SUPABASE_URL environment variable is not set")
        if not key:
            problems.append("SUPABASE_SERVICE_ROLE_KEY environment variable is not set")
        if url and key:
            try:
                self.supabase = SupabaseSecurityTools(use_service_role=True)
                log.info("Supabase client connected on retry")
            except Exception as e:
                problems.append(f"Failed to initialize Supabase client: {str(e)}")
        if self.supabase is None and not problems:
            problems = [
                "Failed to initialize Supabase client. Check SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY environment variables.",
                f"SUPABASE_URL: {'SET' if url else 'NOT SET'}",
                f"SUPABASE_SERVICE_ROLE_KEY: {'SET' if key else 'NOT SET'}",
            ]
        return self.supabase, problems

    def ensure_agent(self) -> Optional[SecurityVerificationService]:
        """Return the agent service, building it now if startup couldn't. None means uploads skip scoring."""
        if self.agent is None:
            self.agent = _try("Verification agent (retry)", SecurityVerificationService)
        return self.agent


services = Services()

__all__ = ["Services", "services"]
