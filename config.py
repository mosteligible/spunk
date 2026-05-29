from __future__ import annotations

from typing import Literal

from pydantic import (
    Field,
    SecretStr,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict


class SplunkSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="SPLUNK_",
        extra="ignore",
        str_strip_whitespace=True,
    )

    host: str = Field(min_length=1)
    port: int = Field(default=8089, ge=1, le=65535)
    scheme: Literal["http", "https"] = "https"
    username: str | None = Field(default=None, min_length=1)
    password: SecretStr | None = Field(default=None, min_length=1)
    token: SecretStr | None = Field(default=None, min_length=1)
    verify: bool = True

    @model_validator(mode="after")
    def validate_authentication(self) -> SplunkSettings:
        has_token = self.token is not None
        has_username_password = self.username is not None and self.password is not None

        if not has_token and not has_username_password:
            raise ValueError(
                "Set SPLUNK_TOKEN or both SPLUNK_USERNAME and SPLUNK_PASSWORD."
            )

        return self


settings = SplunkSettings()

__all__ = ["SplunkSettings", "settings"]
