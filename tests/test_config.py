from __future__ import annotations

import os
import unittest
from typing import Any
from unittest.mock import patch

from pydantic import ValidationError

from config import (
    GitHubSettings,
    RemediationSettings,
    Settings,
    SourceControlSettings,
    SplunkAIToolkitSettings,
    SplunkSettings,
)


def build_settings_model(settings_class: type[Any], **values: Any) -> Any:
    with patch.dict(os.environ, {}, clear=True):
        return settings_class(_env_file=None, **values)


def build_app_settings(**values: Any) -> Settings:
    with patch.dict(os.environ, {}, clear=True):
        return Settings(**values)


class SettingsValidationTest(unittest.TestCase):
    def test_splunk_settings_accept_token_authentication(self) -> None:
        settings = build_settings_model(SplunkSettings, token="splunk-token")

        self.assertIsNotNone(settings.token)

    def test_splunk_settings_accept_username_password_authentication(self) -> None:
        settings = build_settings_model(
            SplunkSettings,
            username="admin",
            password="splunk-password",
        )

        self.assertEqual(settings.username, "admin")
        self.assertIsNotNone(settings.password)

    def test_splunk_settings_require_authentication_at_initialization(self) -> None:
        with self.assertRaisesRegex(ValidationError, "SPLUNK_TOKEN"):
            build_settings_model(
                SplunkSettings,
                token=None,
                username=None,
                password=None,
            )

    def test_ai_toolkit_settings_reject_whitespace_result_field(self) -> None:
        with self.assertRaisesRegex(ValidationError, "SPLUNK_AI_RESULT_FIELD"):
            build_settings_model(SplunkAIToolkitSettings, result_field="ai result")

    def test_remediation_settings_parse_comma_separated_guardrails(self) -> None:
        with patch.dict(
            os.environ,
            {
                "REMEDIATION_ALLOWED_FILE_EXTENSIONS": ".py,.yaml",
                "REMEDIATION_ALLOWED_PATH_PREFIXES": "src,config",
            },
            clear=True,
        ):
            settings = RemediationSettings(_env_file=None)

        self.assertEqual(settings.allowed_file_extensions, (".py", ".yaml"))
        self.assertEqual(settings.allowed_path_prefixes, ("src", "config"))

    def test_remediation_settings_reject_invalid_file_extensions(self) -> None:
        with self.assertRaisesRegex(ValidationError, "file extensions"):
            build_settings_model(
                RemediationSettings,
                allowed_file_extensions=("py",),
            )

    def test_remediation_settings_reject_invalid_path_prefixes(self) -> None:
        with self.assertRaisesRegex(ValidationError, "repository-relative"):
            build_settings_model(
                RemediationSettings,
                allowed_path_prefixes=("../src",),
            )

    def test_github_settings_normalize_repository_url_at_initialization(self) -> None:
        settings = build_settings_model(
            GitHubSettings,
            repository="https://github.com/acme/widget.git",
            token="github-token",
        )

        self.assertEqual(settings.repository, "acme/widget")

    def test_github_settings_accept_source_control_repository_alias(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SOURCE_CONTROL_REPOSITORY": "https://github.com/acme/widget.git",
                "GITHUB_TOKEN": "github-token",
            },
            clear=True,
        ):
            settings = GitHubSettings(_env_file=None)

        self.assertEqual(settings.repository, "acme/widget")

    def test_github_settings_reject_invalid_repository_at_initialization(self) -> None:
        with self.assertRaisesRegex(ValidationError, "owner/repo"):
            build_settings_model(
                GitHubSettings,
                repository="not-a-repo",
                token="github-token",
            )

    def test_github_settings_require_repository_and_token_together(self) -> None:
        with self.assertRaisesRegex(ValidationError, "GITHUB_TOKEN"):
            build_settings_model(GitHubSettings, repository="acme/widget")

        with self.assertRaisesRegex(ValidationError, "GITHUB_REPOSITORY"):
            build_settings_model(GitHubSettings, token="github-token")

    def test_github_settings_reject_invalid_api_base_url(self) -> None:
        with self.assertRaisesRegex(ValidationError, "GITHUB_API_BASE_URL"):
            build_settings_model(
                GitHubSettings,
                repository="acme/widget",
                token="github-token",
                api_base_url="github.local/api/v3",
            )

    def test_settings_accept_placeholder_without_github_credentials(self) -> None:
        settings = build_app_settings(
            splunk=build_settings_model(SplunkSettings, token="splunk-token"),
            source_control=build_settings_model(
                SourceControlSettings,
                provider="placeholder",
            ),
            github=build_settings_model(GitHubSettings),
        )

        self.assertEqual(settings.source_control.provider, "placeholder")

    def test_settings_require_github_credentials_for_github_provider(self) -> None:
        with self.assertRaisesRegex(ValidationError, "GITHUB_REPOSITORY"):
            build_app_settings(
                splunk=build_settings_model(SplunkSettings, token="splunk-token"),
                source_control=build_settings_model(
                    SourceControlSettings,
                    provider="github",
                ),
                github=build_settings_model(GitHubSettings),
            )

    def test_settings_accept_github_provider_with_required_settings(self) -> None:
        settings = build_app_settings(
            splunk=build_settings_model(SplunkSettings, token="splunk-token"),
            source_control=build_settings_model(
                SourceControlSettings,
                provider="github",
            ),
            github=build_settings_model(
                GitHubSettings,
                repository="acme/widget",
                token="github-token",
            ),
        )

        self.assertEqual(settings.github.repository, "acme/widget")


if __name__ == "__main__":
    unittest.main()
