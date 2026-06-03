from __future__ import annotations

from config import SourceControlSettings, settings
from core.models import RemediationProposal, SourceChangeRequest, SourceFileContext
from utils import normalize_repository_file_path


class PlaceholderSourceControlClient:
    def __init__(
        self,
        source_control_settings: SourceControlSettings | None = None,
    ) -> None:
        self.settings = source_control_settings or settings.source_control

    def get_file_context(self, file_path: str | None) -> SourceFileContext | None:
        normalized_path = normalize_repository_file_path(file_path)
        if normalized_path is None:
            return None

        return SourceFileContext(
            path=normalized_path,
            branch=None,
            status="placeholder",
            error="GitHub source-control integration is not enabled.",
        )

    def get_recent_changes(
        self,
        service: str | None,
        *,
        file_path: str | None = None,
    ) -> list[dict[str, str]]:
        return [
            {
                "service": service or "unknown",
                "path": file_path or "unknown",
                "summary": "Source-control integration is intentionally stubbed.",
            }
        ]

    def open_change_request(
        self,
        proposal: RemediationProposal,
    ) -> SourceChangeRequest:
        return SourceChangeRequest(
            provider=self.settings.provider,
            title=proposal.title,
            body=proposal.body,
            status="placeholder_not_created",
            files=[change.path for change in proposal.file_changes],
            metadata={"target_file_path": proposal.target_file_path},
        )


__all__ = ["PlaceholderSourceControlClient"]
