"""Reads stored file bodies back out of Supabase Storage."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .supabase_client import SupabaseFileManager


@dataclass
class StorageGateway:
    client: SupabaseFileManager

    @classmethod
    def create(cls) -> "StorageGateway":
        return cls(SupabaseFileManager(use_service_role=True))

    def download_file(self, file_id: str, user_id: str) -> Optional[str]:
        return self.client.download_file(file_id, user_id)


__all__ = ["StorageGateway"]
