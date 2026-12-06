"""Environment-driven settings for MIRAGE."""

from functools import lru_cache
import secrets
import warnings
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_SECRET_KEY = "mirage-dev-secret-key-change-before-production-32b"
_DEV_SENSOR_API_KEY = "mirage-local-sensor-key"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "MIRAGE"
    app_env: str = "development"
    public_demo_mode: bool = True
    secret_key: str = _DEV_SECRET_KEY
    sensor_api_key: str = _DEV_SENSOR_API_KEY
    access_token_expire_minutes: int = 480

    database_url: str = "sqlite:///./mirage_local.db"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    llm_provider: str = ""
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_base_url: str = "https://api.openai.com/v1"

    correlation_window_minutes: int = 60

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in {"production", "prod"}

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["http://localhost:3000"]

    def validate_production_safety(self) -> None:
        """Fail fast when production runs would use unsafe defaults."""
        if not self.is_production:
            return
        if self.secret_key == _DEV_SECRET_KEY:
            raise RuntimeError(
                "SECRET_KEY is the development default; set a strong random value "
                "before running with APP_ENV=production."
            )
        if self.sensor_api_key == _DEV_SENSOR_API_KEY:
            raise RuntimeError(
                "SENSOR_API_KEY is the development default; set a strong random value "
                "before running with APP_ENV=production."
            )
        if self.database_url.startswith("sqlite"):
            raise RuntimeError(
                "SQLite is not supported in production (ephemeral container disk); "
                "set DATABASE_URL to a managed PostgreSQL connection string."
            )
        if "*" in self.cors_origin_list:
            raise RuntimeError(
                "CORS_ORIGINS must not contain '*' in production; list the exact "
                "frontend origin(s) instead."
            )


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if not settings.is_production:
        if settings.secret_key == _DEV_SECRET_KEY and settings.app_env != "development":
            settings.secret_key = secrets.token_hex(32)
            warnings.warn(
                "SECRET_KEY not set; generated an ephemeral key (JWTs will be "
                "invalidated on restart).",
                stacklevel=1,
            )
    settings.validate_production_safety()
    return settings
