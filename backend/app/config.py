"""Application configuration loaded from environment variables."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "IronGate Agent"
    app_version: str = "0.1.0"
    secret_key: str = "irongate-dev-secret-key-please-change-in-production-32b"
    jwt_algorithm: str = "HS256"
    token_ttl_minutes: int = 120
    database_path: str = "./runtime/irongate.sqlite3"
    redis_url: str = ""

    model_config = SettingsConfigDict(
        env_prefix="IRONGATE_",
        env_file=".env",
        extra="ignore",
    )
