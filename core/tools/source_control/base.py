from __future__ import annotations

from typing import Protocol

from core.models import RemediationProposal, SourceChangeRequest, SourceFileContext


class SourceControlClient(Protocol):
    def get_file_context(self, file_path: str | None) -> SourceFileContext | None:
        ...

    def get_recent_changes(
        self,
        service: str | None,
        *,
        file_path: str | None = None,
    ) -> list[dict[str, str]]:
        ...

    def open_change_request(
        self,
        proposal: RemediationProposal,
    ) -> SourceChangeRequest:
        ...


__all__ = ["SourceControlClient"]
