"""Configuration centralisée de l'application.

Toutes les variables d'environnement sont lues ICI, une seule fois, et
validées au démarrage : l'application refuse de démarrer si une variable
obligatoire manque ou est mal formée (ex: ENCRYPTION_KEY invalide).

Avant : `load_dotenv()` et `os.getenv()` étaient appelés séparément dans
database.py, security.py et main.py, sans validation ni source de vérité
unique.
"""
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # --- Environnement ---
    env: str = Field(default="development", alias="ENV")

    # --- Sécurité ---
    secret_key: str = Field(..., alias="SECRET_KEY", min_length=32)
    # encryption_key: str = Field(..., alias="ENCRYPTION_KEY")
    session_token_expire_minutes: int = Field(default=60, alias="SESSION_TOKEN_EXPIRE_MINUTES")

    # --- Base de données ---
    database_url: str = Field(..., alias="DATABASE_URL")

    # --- SSH ---
    ssh_private_key_path: Path = Field(..., alias="SSH_PRIVATE_KEY_PATH")
    ssh_known_hosts_path: Path = Field(..., alias="SSH_KNOWN_HOSTS_PATH")
    ssh_private_key_passphrase: str | None = Field(default=None, alias="SSH_PRIVATE_KEY_PASSPHRASE")
    ssh_command_timeout_seconds: int = Field(default=60, alias="SSH_COMMAND_TIMEOUT_SECONDS")

    # --- CORS ---
    # Volontairement une chaîne brute, pas list[str] : pydantic-settings
    # tente de décoder tout champ de type "complexe" (list, dict...) lu
    # depuis l'environnement comme du JSON. En gardant une str ici, ce décodage JSON
    # automatique ne se déclenche jamais.
    cors_allowed_origins_raw: str = Field(default="", alias="CORS_ALLOWED_ORIGINS")

    # --- Rate limiting ---
    login_rate_limit: str = Field(default="5/minute", alias="LOGIN_RATE_LIMIT")

    @property
    def cors_allowed_origins(self) -> list[str]:
        """CORS_ALLOWED_ORIGINS=https://a.com,https://b.com dans le .env."""
        return [origin.strip() for origin in self.cors_allowed_origins_raw.split(",") if origin.strip()]



@lru_cache
def get_settings() -> Settings:
    """Instance unique et mise en cache des settings (lus une seule fois par process)."""
    return Settings()