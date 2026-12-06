"""Environment-driven settings for MIRAGE."""

from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "MIRAGE"
    app_env: str = "development"
    public_demo_mode: bool = True
    secret_key: str = "mirage-dev-secret-key-change-before-production-32b"
    sensor_api_key: str = "mirage-local-sensor-key"
    access_token_expire_minutes: int = 480

    database_url: str = "sqlite:///./mirage_local.db"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    llm_provider: str = ""
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_base_url: str = "https://api.openai.com/v1"

    correlation_window_minutes: int = 60

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["http://localhost:3000"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
