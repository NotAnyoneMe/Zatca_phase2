"""
config.py — Application Configuration
=====================================
Environment-based configuration using Pydantic Settings.
إدارة الإعدادات من متغيرات البيئة

Priority: environment variables > .env file > defaults
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    ZATCA E-Invoicing API settings.
    All values can be overridden via environment variables.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",  # allow extra env vars without error
    )

    # -- Application / التطبيق --
    app_name: str = Field(default="ZATCA E-Invoicing API", description="App display name")
    debug: bool = Field(default=False, description="Debug mode — يُفعل وضع التصحيح")
    log_level: str = Field(default="INFO", description="Logging level")

    # -- Database / قاعدة البيانات --
    database_url: str = Field(
        default="sqlite:///./zatca.db",
        description="SQLAlchemy database URL",
    )

    # -- ZATCA API / واجهة ZATCA --
    zatca_environment: Literal["sandbox", "simulation", "production"] = Field(
        default="sandbox",
        description="ZATCA environment — بيئة الاختبار أو الإنتاج",
    )
    zatca_timeout: int = Field(default=30, ge=1, description="HTTP timeout in seconds")
    zatca_max_retries: int = Field(default=3, ge=0, description="Max retry attempts")
    zatca_retry_delay: float = Field(default=1.0, ge=0.0, description="Base delay between retries (seconds)")

    # -- Security / الأمان --
    secret_key: str = Field(
        default="change-me-in-production",
        description="Secret for encryption — يجب تغييره في الإنتاج",
    )

    # -- Derived URLs (read-only) --
    @property
    def zatca_base_url(self) -> str:
        """Return the ZATCA API base URL for the selected environment."""
        urls = {
            "sandbox": "https://gw-fatoora.zatca.gov.sa/e-invoicing/developer-portal",
            "simulation": "https://gw-fatoora.zatca.gov.sa/e-invoicing/simulation",
            "production": "https://gw-fatoora.zatca.gov.sa/e-invoicing/core",
        }
        return urls.get(self.zatca_environment, urls["sandbox"])

    @property
    def is_production(self) -> bool:
        """True if running in production environment"""
        return self.zatca_environment == "production"

    @property
    def is_sandbox(self) -> bool:
        """True if running in sandbox/developer environment"""
        return self.zatca_environment == "sandbox"

    # -- Validators --
    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, v: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = v.upper()
        if upper not in allowed:
            raise ValueError(
                f"مستوى التسجيل غير صالح: {v} — يجب أن يكون واحداً من {allowed} | "
                f"Invalid log level: {v}. Must be one of {allowed}"
            )
        return upper

    @field_validator("zatca_timeout")
    @classmethod
    def _validate_timeout(cls, v: int) -> int:
        if v < 1:
            raise ValueError(
                "المدة الزمنية يجب أن تكون ≥ 1 | timeout must be ≥ 1 second"
            )
        return v


# Singleton instance — use this throughout the app
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
