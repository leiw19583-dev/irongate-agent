"""Application configuration loaded from environment variables."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "IronGate Agent"
    app_version: str = "2.1.0"
    secret_key: str = "irongate-dev-secret-key-please-change-in-production-32b"
    jwt_algorithm: str = "HS256"
    token_ttl_minutes: int = 120
    approval_ttl_seconds: int = 300
    database_path: str = "./runtime/irongate.sqlite3"
    redis_url: str = ""
    # Optional real LLM config (OpenAI / DeepSeek / Qwen compatible)
    llm_api_key: str = ""
    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_model: str = "deepseek-chat"
    agent_max_steps: int = 6
    # Optional JSON file declaring external upstream MCP servers (stdio). Empty = built-ins only.
    mcp_upstream_config_path: str = ""

    model_config = SettingsConfigDict(
        env_prefix="IRONGATE_",
        env_file=".env",
        extra="ignore",
    )
