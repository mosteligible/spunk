from __future__ import annotations

from config import settings
from core.tools import (
    GitHubSourceControlClient,
    PlaceholderSourceControlClient,
    SplunkAIToolkit,
    SplunkClient,
)
from core.workflows import IncidentToChangeWorkflow


def build_workflow() -> IncidentToChangeWorkflow:
    splunk = SplunkClient(settings.splunk)
    ai_toolkit = SplunkAIToolkit(splunk, settings.ai_toolkit)
    if settings.source_control.provider == "github":
        source_control = GitHubSourceControlClient(settings.github)
    else:
        source_control = PlaceholderSourceControlClient(settings.source_control)

    return IncidentToChangeWorkflow(
        splunk=splunk,
        ai_toolkit=ai_toolkit,
        source_control=source_control,
        remediation_settings=settings.remediation,
    )


__all__ = ["build_workflow"]
