"""Supabase storage helpers reused by the verification service."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

# Import from local build_scripts
try:
    from build_scripts.supabase_client import SupabaseFileManager
except ImportError as e:
    SupabaseFileManager = None
    print(f"WARNING: build_scripts.supabase_client not available: {e}")


@dataclass
class StorageGateway:
    """Thin wrapper around ``SupabaseFileManager`` for verification workflows."""

    client: SupabaseFileManager

    @classmethod
    def create(cls) -> "StorageGateway":
        if SupabaseFileManager is None:
            raise ImportError("SupabaseFileManager not available - build_scripts.supabase_client not found")
        manager = SupabaseFileManager(use_service_role=True)
        return cls(manager)

    # Convenience proxies -------------------------------------------------

    def get_file(self, file_id: str, user_id: str) -> Optional[Dict]:
        return self.client.get_file(file_id, user_id)

    def download_file(self, file_id: str, user_id: str) -> Optional[str]:
        return self.client.download_file(file_id, user_id)

    def get_user_files(self, user_id: str):
        return self.client.get_user_files(user_id)


__all__ = ["StorageGateway"]

