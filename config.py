from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Any, Literal, Self, cast
from urllib.parse import urlparse

from pydantic import (
    AliasChoices,
    BaseModel,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from utils import (
    normalize_github_repository,
    normalize_repository_file_path,
    parse_string_list,
)


class SplunkSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="SPLUNK_",
        extra="ignore",
        str_strip_whitespace=True,
    )

    host: str = Field(default="localhost", min_length=1)
    port: int = Field(default=8089, ge=1, le=65535)
    scheme: Literal["http", "https"] = "https"
    username: str | None = Field(default=None, min_length=1)
    password: SecretStr | None = Field(default=None, min_length=1)
    token: SecretStr | None = Field(default=None, min_length=1)
    verify: bool = True
    owner: str = Field(default="nobody", min_length=1)
    app: str = Field(default="search", min_length=1)
    default_index: str = Field(default="main", min_length=1)
    default_earliest_time: str = Field(default="-30m", min_length=1)
    default_latest_time: str = Field(default="now", min_length=1)
    max_search_results: int = Field(default=100, ge=1)
    search_poll_interval_seconds: float = Field(default=0.5, gt=0)
    search_timeout_seconds: int = Field(default=120, ge=1)
    writeback_index: str | None = Field(default=None, min_length=1)
    writeback_source: str = Field(default="spunk:self_healing", min_length=1)
    writeback_sourcetype: str = Field(default="_json", min_length=1)

    @model_validator(mode="after")
    def validate_authentication(self) -> Self:
        has_username_password = self.username is not None and self.password is not None

        if self.token is None and not has_username_password:
            raise ValueError(
                "Set SPLUNK_TOKEN or both SPLUNK_USERNAME and SPLUNK_PASSWORD."
            )

        return self


class SplunkAIToolkitSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="SPLUNK_AI_",
        extra="ignore",
        str_strip_whitespace=True,
    )

    provider: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    result_field: str = Field(default="ai_result_1", min_length=1)
    max_events: int = Field(default=20, ge=1)
    incident_prompt: str = Field(
        default=(
            "You are a self-healing Splunk incident triage agent. Analyze the "
            "current search row as incident evidence. Return compact JSON with "
            "summary, likely_root_cause, affected_component, confidence, "
            "recommended_code_or_config_fix, rollback_risk, and validation_spl. "
            "Use field values when present: service='{service}', host='{host}', "
            "sourcetype='{sourcetype}', source='{source}', status='{status}', "
            "error='{error}', message='{message}', raw='{_raw}'."
        ),
        min_length=1,
    )

    @field_validator("result_field")
    @classmethod
    def validate_result_field(cls, value: str) -> str:
        if any(character.isspace() for character in value):
            raise ValueError("SPLUNK_AI_RESULT_FIELD cannot contain whitespace.")
        return value


class SourceControlSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="SOURCE_CONTROL_",
        extra="ignore",
        str_strip_whitespace=True,
    )

    provider: Literal["placeholder", "github"] = "placeholder"


class RemediationSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="REMEDIATION_",
        extra="ignore",
        str_strip_whitespace=True,
    )

    enable_patch_pr: bool = True
    min_confidence: float = Field(default=0.7, ge=0, le=1)
    max_patch_bytes: int = Field(default=200_000, ge=1)
    source_context_max_chars: int = Field(default=12_000, ge=100)
    allow_full_file_rewrite: bool = False
    allowed_file_extensions: Annotated[tuple[str, ...], NoDecode] = (
        ".cfg",
        ".ini",
        ".json",
        ".md",
        ".py",
        ".toml",
        ".txt",
        ".yaml",
        ".yml",
    )
    allowed_path_prefixes: Annotated[tuple[str, ...], NoDecode] = ()
    patch_commit_message: str = Field(
        default="Apply self-healing remediation",
        min_length=1,
    )

    @field_validator("allowed_file_extensions", mode="before")
    @classmethod
    def parse_allowed_file_extensions(cls, value: object) -> tuple[str, ...]:
        return parse_string_list(value)

    @field_validator("allowed_file_extensions")
    @classmethod
    def validate_allowed_file_extensions(
        cls,
        values: tuple[str, ...],
    ) -> tuple[str, ...]:
        normalized = tuple(value.lower() for value in values)
        invalid_values = [
            value
            for value in normalized
            if not value.startswith(".") or "/" in value or "\\" in value
        ]
        if invalid_values:
            raise ValueError(
                "REMEDIATION_ALLOWED_FILE_EXTENSIONS must contain file "
                "extensions such as .py or .yaml."
            )
        return normalized

    @field_validator("allowed_path_prefixes", mode="before")
    @classmethod
    def parse_allowed_path_prefixes(cls, value: object) -> tuple[str, ...]:
        return parse_string_list(value)

    @field_validator("allowed_path_prefixes")
    @classmethod
    def validate_allowed_path_prefixes(
        cls,
        values: tuple[str, ...],
    ) -> tuple[str, ...]:
        normalized_values: list[str] = []
        for value in values:
            normalized = normalize_repository_file_path(value)
            if normalized is None:
                raise ValueError(
                    "REMEDIATION_ALLOWED_PATH_PREFIXES must contain safe "
                    "repository-relative paths."
                )
            normalized_values.append(normalized)

        return tuple(normalized_values)


class GitHubSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="GITHUB_",
        extra="ignore",
        populate_by_name=True,
        str_strip_whitespace=True,
    )

    repository: str | None = Field(
        default=None,
        min_length=1,
        validation_alias=AliasChoices(
            "GITHUB_REPOSITORY",
            "SOURCE_CONTROL_REPOSITORY",
        ),
    )
    token: SecretStr | None = Field(default=None, min_length=1)
    api_base_url: str = Field(default="https://api.github.com", min_length=1)
    default_branch: str | None = Field(default=None, min_length=1)
    branch_prefix: str = Field(default="self-healing", min_length=1)
    investigation_dir: str = Field(default=".self-healing", min_length=1)
    recent_commit_count: int = Field(default=5, ge=1, le=25)
    max_file_bytes: int = Field(default=200_000, ge=1)
    timeout_seconds: int = Field(default=30, ge=1)
    commit_author_name: str | None = Field(default=None, min_length=1)
    commit_author_email: str | None = Field(default=None, min_length=1)
    pull_request_draft: bool = False

    @field_validator("repository")
    @classmethod
    def validate_repository(cls, value: str | None) -> str | None:
        if value is None:
            return value

        normalized = normalize_github_repository(value)
        if normalized is None:
            raise ValueError(
                "Set GITHUB_REPOSITORY in owner/repo format or as a GitHub "
                "repository URL."
            )
        return normalized

    @field_validator("api_base_url")
    @classmethod
    def validate_api_base_url(cls, value: str) -> str:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("GITHUB_API_BASE_URL must be an http or https URL.")
        return value.rstrip("/")

    @field_validator("branch_prefix")
    @classmethod
    def validate_branch_prefix(cls, value: str) -> str:
        normalized = value.strip("/")
        if not normalized:
            raise ValueError("GITHUB_BRANCH_PREFIX must not be only slashes.")
        return normalized

    @field_validator("investigation_dir")
    @classmethod
    def validate_investigation_dir(cls, value: str) -> str:
        if value.startswith("/"):
            raise ValueError(
                "GITHUB_INVESTIGATION_DIR must be a repository-relative path."
            )

        normalized = value.strip("/")
        if not normalized or ".." in normalized.split("/"):
            raise ValueError(
                "GITHUB_INVESTIGATION_DIR must be a safe repository directory."
            )
        return normalized

    @model_validator(mode="after")
    def validate_connection_pair(self) -> Self:
        if self.repository is None and self.token is not None:
            raise ValueError("Set GITHUB_REPOSITORY when GITHUB_TOKEN is set.")
        if self.repository is not None and self.token is None:
            raise ValueError("Set GITHUB_TOKEN when GITHUB_REPOSITORY is set.")
        return self


class ApiSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="API_",
        extra="ignore",
        str_strip_whitespace=True,
    )

    webhook_secret: SecretStr | None = Field(default=None, min_length=1)


class Settings(BaseModel):
    splunk: SplunkSettings = Field(default_factory=SplunkSettings)
    ai_toolkit: SplunkAIToolkitSettings = Field(
        default_factory=SplunkAIToolkitSettings
    )
    source_control: SourceControlSettings = Field(default_factory=SourceControlSettings)
    remediation: RemediationSettings = Field(default_factory=RemediationSettings)
    github: GitHubSettings = Field(default_factory=GitHubSettings)
    api: ApiSettings = Field(default_factory=ApiSettings)

    @model_validator(mode="after")
    def validate_provider_settings(self) -> Self:
        if self.source_control.provider == "github":
            if self.github.repository is None:
                raise ValueError(
                    "Set GITHUB_REPOSITORY or SOURCE_CONTROL_REPOSITORY when "
                    "SOURCE_CONTROL_PROVIDER=github."
                )
            if self.github.token is None:
                raise ValueError(
                    "Set GITHUB_TOKEN when SOURCE_CONTROL_PROVIDER=github."
                )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


class _SettingsProxy:
    def __getattr__(self, name: str) -> Any:
        return getattr(get_settings(), name)

    def __repr__(self) -> str:
        return repr(get_settings())


def validate_startup_settings() -> None:
    get_settings()


settings = cast(Settings, _SettingsProxy())

__all__ = [
    "ApiSettings",
    "GitHubSettings",
    "RemediationSettings",
    "Settings",
    "SourceControlSettings",
    "SplunkAIToolkitSettings",
    "SplunkSettings",
    "get_settings",
    "settings",
    "validate_startup_settings",
]
