from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "OfflinePay"
    app_env: str = "development"
    debug: bool = True
    secret_key: str = "dev-only-change-in-production-offlinepay"

    # PostgreSQL in Docker/production; SQLite WAL fallback when Postgres is unavailable locally.
    database_url: str = "sqlite:///./offlinepay.db"
    test_database_url: str = "sqlite:///./offlinepay_test.db"

    # Security & replay protection windows
    payment_ttl_seconds: int = 300
    freshness_max_skew_seconds: int = 60
    default_mesh_ttl: int = 5

    # Key vault (never exposed over API or frontend)
    server_x25519_private_key_b64: str = ""
    keystore_path: str = "./.local_keys/keystore.json"

    log_level: str = "INFO"

    @property
    def base_dir(self) -> Path:
        return Path(__file__).resolve().parent.parent.parent

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith(("postgresql", "postgres"))

    @property
    def database_backend_label(self) -> str:
        if self.is_postgres:
            return "PostgreSQL"
        if self.database_url.startswith("sqlite"):
            return "SQLite (WAL)"
        return self.database_url.split(":")[0]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
