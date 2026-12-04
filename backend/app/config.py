import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from supabase import Client, create_client

BACKEND_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BACKEND_DIR / ".env")


class Settings:
    """Application settings loaded from backend/.env."""

    def __init__(self) -> None:
        self.supabase_url: str = os.getenv("SUPABASE_URL", "").strip()
        self.supabase_service_role_key: str = os.getenv(
            "SUPABASE_SERVICE_ROLE_KEY", ""
        ).strip()
        self.google_client_id: str = os.getenv("GOOGLE_CLIENT_ID", "").strip()
        self.google_client_secret: str = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
        self.frontend_origins: list[str] = [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]

    @property
    def supabase_configured(self) -> bool:
        key = self.supabase_service_role_key
        return bool(self.supabase_url and key and not key.startswith("<"))

    @property
    def google_oauth_configured(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()


_supabase_admin: Client | None = None


def get_supabase_admin() -> Client:
    """Return a service-role Supabase client, raising if env vars are missing."""
    global _supabase_admin
    if _supabase_admin is not None:
        return _supabase_admin

    settings = get_settings()
    if not settings.supabase_configured:
        raise RuntimeError(
            "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be configured in backend/.env."
        )

    _supabase_admin = create_client(
        settings.supabase_url, settings.supabase_service_role_key
    )
    return _supabase_admin
