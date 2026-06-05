from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class IncidentPayload:
    search_name: str | None = None
    sid: str | None = None
    results_link: str | None = None
    owner: str | None = None
    app: str | None = None
    result: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_splunk_webhook(cls, payload: dict[str, Any]) -> IncidentPayload:
        result = payload.get("result")
        if not isinstance(result, dict):
            result = {}

        return cls(
            search_name=payload.get("search_name"),
            sid=payload.get("sid"),
            results_link=payload.get("results_link"),
            owner=payload.get("owner"),
            app=payload.get("app"),
            result=result,
        )

    def field_value(self, name: str) -> str | None:
        value = self.result.get(name)
        if value is None:
            return None
        return str(value)


@dataclass(frozen=True)
class SearchResponse:
    query: str
    results: list[dict[str, Any]]
    messages: list[str] = field(default_factory=list)
    sid: str | None = None


@dataclass(frozen=True)
class SourceFileContext:
    path: str
    branch: str | None
    sha: str | None = None
    url: str | None = None
    size: int | None = None
    content: str | None = None
    truncated: bool = False
    status: str = "available"
    error: str | None = None


@dataclass(frozen=True)
class SourceFileChange:
    path: str
    content: str
    message: str
    sha: str | None = None


@dataclass(frozen=True)
class RecommendedPatch:
    strategy: str
    target_file_path: str | None = None
    find: str | None = None
    replace: str | None = None
    full_content: str | None = None
    message: str | None = None


@dataclass(frozen=True)
class AIIncidentAnalysis:
    summary: str
    raw_response: str
    likely_root_cause: str | None = None
    affected_component: str | None = None
    confidence: float | None = None
    recommended_code_or_config_fix: str | None = None
    rollback_risk: str | None = None
    validation_spl: str | None = None
    target_file_path: str | None = None
    patch: RecommendedPatch | None = None


@dataclass(frozen=True)
class RemediationProposal:
    title: str
    body: str
    incident: IncidentPayload
    evidence: list[dict[str, Any]]
    ai_summary: str
    correlation_id: str | None = None
    target_file_path: str | None = None
    target_file: SourceFileContext | None = None
    recent_changes: list[dict[str, str]] = field(default_factory=list)
    file_changes: list[SourceFileChange] = field(default_factory=list)
    ai_analysis: AIIncidentAnalysis | None = None
    safety_notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SourceChangeRequest:
    provider: str
    title: str
    body: str
    status: str
    url: str | None = None
    branch: str | None = None
    files: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ValidationResult:
    status: str = "skipped"
    query: str | None = None
    result_count: int = 0
    results: list[dict[str, Any]] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    sid: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class WorkflowResult:
    incident: IncidentPayload
    evidence_query: str
    evidence: list[dict[str, Any]]
    ai_query: str
    ai_summary: str
    proposal: RemediationProposal
    change_request: SourceChangeRequest
    validation: ValidationResult = field(default_factory=ValidationResult)
