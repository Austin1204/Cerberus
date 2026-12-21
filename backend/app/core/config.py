"""Externalised settings loaded from environment variables."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    cerberus_env: str = "development"
    jwt_secret: str = "change-me-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    database_url: str = "sqlite:///./cerberus.db"
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "cerberus_neo4j"

    qdrant_url: str = "http://localhost:6333"
    qdrant_collection: str = "cerberus_knowledge"
    embedding_model: str = "BAAI/bge-small-en-v1.5"

    llm_base_url: str = "https://openrouter.ai/api/v1"
    llm_api_key: str = ""
    primary_model: str = "anthropic/claude-haiku-5.5"
    fallback_model: str = "meta-llama/llama-3.3-70b-instruct:free"
    llm_max_tokens: int = 95000

    n8n_webhook_base_url: str = "http://localhost:5678/webhook"


@lru_cache
def get_settings() -> Settings:
    return Settings()
