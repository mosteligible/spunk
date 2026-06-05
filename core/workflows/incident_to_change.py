from __future__ import annotations

from config import RemediationSettings, settings
from core.models import (
    AIIncidentAnalysis,
    IncidentPayload,
    RemediationProposal,
    SearchResponse,
    SourceFileChange,
    SourceFileContext,
    ValidationResult,
    WorkflowResult,
)
from core.remediation import (
    build_remediation_prompt,
    build_safe_file_changes,
    parse_ai_incident_analysis,
)
from core.tools.source_control import SourceControlClient
from core.tools.splunk_ai_toolkit import SplunkAIToolkit
from core.tools.splunk_client import SplunkClient
from utils import (
    find_failing_file_path,
    find_disallowed_spl_command,
    normalize_repository_file_path,
    splunk_search_value,
    stable_identifier,
    truncate_text,
)

STABLE_CORRELATION_FIELDS = (
    "index",
    "service",
    "host",
    "source",
    "sourcetype",
    "environment",
    "namespace",
    "pod",
    "container",
    "deployment_id",
    "release",
    "version",
    "build_id",
    "alert_name",
    "rule_name",
)


class IncidentToChangeWorkflow:
    def __init__(
        self,
        *,
        splunk: SplunkClient,
        ai_toolkit: SplunkAIToolkit,
        source_control: SourceControlClient,
        remediation_settings: RemediationSettings | None = None,
    ) -> None:
        self.splunk = splunk
        self.ai_toolkit = ai_toolkit
        self.source_control = source_control
        self.remediation_settings = remediation_settings or settings.remediation

    def run(
        self,
        incident: IncidentPayload,
        *,
        service: str | None = None,
        earliest_time: str | None = None,
        latest_time: str | None = None,
    ) -> WorkflowResult:
        service_name = service or incident.field_value("service")
        fallback_evidence_query = build_evidence_search(incident, service=service_name)
        evidence_response = fetch_incident_evidence(
            splunk=self.splunk,
            incident=incident,
            fallback_query=fallback_evidence_query,
            earliest_time=earliest_time,
            latest_time=latest_time,
        )
        evidence_query = evidence_response.query
        target_file_path = find_failing_file_path(
            incident.result,
            evidence_response.results,
        )
        target_file = self.source_control.get_file_context(target_file_path)
        recent_changes = self.source_control.get_recent_changes(
            service_name,
            file_path=target_file_path,
        )
        ai_response = self.ai_toolkit.analyze_incident_search(
            evidence_query,
            prompt=build_remediation_prompt(
                base_prompt=self.ai_toolkit.settings.incident_prompt,
                target_file=target_file,
                recent_changes=recent_changes,
                remediation_settings=self.remediation_settings,
            ),
            earliest_time=earliest_time,
            latest_time=latest_time,
        )
        ai_summary = self.ai_toolkit.extract_summary(ai_response)
        ai_analysis = parse_ai_incident_analysis(ai_summary)

        ai_target_file_path = normalize_repository_file_path(
            ai_analysis.target_file_path
        )
        if target_file_path is None and ai_target_file_path is not None:
            target_file_path = ai_target_file_path
            target_file = self.source_control.get_file_context(target_file_path)
            recent_changes = self.source_control.get_recent_changes(
                service_name,
                file_path=target_file_path,
            )
            ai_response = self.ai_toolkit.analyze_incident_search(
                evidence_query,
                prompt=build_remediation_prompt(
                    base_prompt=self.ai_toolkit.settings.incident_prompt,
                    target_file=target_file,
                    recent_changes=recent_changes,
                    remediation_settings=self.remediation_settings,
                ),
                earliest_time=earliest_time,
                latest_time=latest_time,
            )
            ai_summary = self.ai_toolkit.extract_summary(ai_response)
            ai_analysis = parse_ai_incident_analysis(ai_summary)

        file_changes, safety_notes = build_safe_file_changes(
            analysis=ai_analysis,
            target_file_path=target_file_path,
            target_file=target_file,
            remediation_settings=self.remediation_settings,
        )
        correlation_id = build_incident_correlation_id(
            incident=incident,
            target_file_path=target_file_path,
        )
        validation = execute_validation_search(
            splunk=self.splunk,
            validation_spl=ai_analysis.validation_spl,
            earliest_time=earliest_time,
            latest_time=latest_time,
        )

        proposal = build_remediation_proposal(
            incident=incident,
            evidence=evidence_response.results,
            ai_summary=ai_summary,
            ai_analysis=ai_analysis,
            correlation_id=correlation_id,
            target_file_path=target_file_path,
            target_file=target_file,
            recent_changes=recent_changes,
            file_changes=file_changes,
            safety_notes=safety_notes,
            validation=validation,
        )
        change_request = self.source_control.open_change_request(proposal)

        return WorkflowResult(
            incident=incident,
            evidence_query=evidence_query,
            evidence=evidence_response.results,
            ai_query=ai_response.query,
            ai_summary=ai_summary,
            proposal=proposal,
            change_request=change_request,
            validation=validation,
        )


def fetch_incident_evidence(
    *,
    splunk: SplunkClient,
    incident: IncidentPayload,
    fallback_query: str,
    earliest_time: str | None = None,
    latest_time: str | None = None,
) -> SearchResponse:
    if incident.sid:
        try:
            return splunk.get_results_for_sid(incident.sid)
        except Exception as exc:
            fallback_response = splunk.run_search(
                fallback_query,
                earliest_time=earliest_time,
                latest_time=latest_time,
            )
            return SearchResponse(
                query=fallback_response.query,
                results=fallback_response.results,
                messages=[
                    f"Failed to load Splunk job SID {incident.sid}: {exc}",
                    *fallback_response.messages,
                ],
                sid=fallback_response.sid,
            )

    return splunk.run_search(
        fallback_query,
        earliest_time=earliest_time,
        latest_time=latest_time,
    )


def build_incident_correlation_id(
    *,
    incident: IncidentPayload,
    target_file_path: str | None,
) -> str:
    stable_result_fields = {
        field_name: incident.result[field_name]
        for field_name in STABLE_CORRELATION_FIELDS
        if field_name in incident.result
    }
    return stable_identifier(
        {
            "sid": incident.sid,
            "search_name": incident.search_name,
            "results_link": None if incident.sid else incident.results_link,
            "target_file_path": target_file_path,
            "stable_result": stable_result_fields,
        }
    )


def execute_validation_search(
    *,
    splunk: SplunkClient,
    validation_spl: str | None,
    earliest_time: str | None = None,
    latest_time: str | None = None,
) -> ValidationResult:
    query = validation_spl.strip() if validation_spl else ""
    if not query:
        return ValidationResult(
            status="skipped",
            error="No validation SPL was returned by the AI Toolkit.",
        )

    disallowed_command = find_disallowed_spl_command(query)
    if disallowed_command is not None:
        return ValidationResult(
            status="blocked",
            query=query,
            error=(
                "Validation SPL was not executed because it uses disallowed "
                f"command: {disallowed_command}."
            ),
        )

    try:
        response = splunk.run_search(
            query,
            earliest_time=earliest_time,
            latest_time=latest_time,
        )
    except Exception as exc:
        return ValidationResult(status="error", query=query, error=str(exc))

    result_count = len(response.results)
    return ValidationResult(
        status="passed" if result_count == 0 else "failed",
        query=response.query,
        result_count=result_count,
        results=response.results,
        messages=response.messages,
        sid=response.sid,
    )


def build_evidence_search(
    incident: IncidentPayload,
    *,
    service: str | None = None,
) -> str:
    index = incident.field_value("index") or settings.splunk.default_index
    filters = [f'index={splunk_search_value(index)}']

    service_name = service or incident.field_value("service")
    host = incident.field_value("host")
    sourcetype = incident.field_value("sourcetype")

    if service_name:
        filters.append(f"service={splunk_search_value(service_name)}")
    if host:
        filters.append(f"host={splunk_search_value(host)}")
    if sourcetype:
        filters.append(f"sourcetype={splunk_search_value(sourcetype)}")

    filters.append('("error" OR "exception" OR "failed" OR status>=500)')
    return " ".join(filters) + " | sort - _time | head 100"


def build_remediation_proposal(
    *,
    incident: IncidentPayload,
    evidence: list[dict[str, object]],
    ai_summary: str,
    ai_analysis: AIIncidentAnalysis,
    correlation_id: str,
    target_file_path: str | None,
    target_file: SourceFileContext | None,
    recent_changes: list[dict[str, str]],
    file_changes: list[SourceFileChange],
    safety_notes: list[str],
    validation: ValidationResult,
) -> RemediationProposal:
    action = "Apply self-healing patch" if file_changes else "Investigate self-healing proposal"
    title = f"{action} for {incident.search_name or 'Splunk alert'}"
    source_file_lines = [
        f"- Path: {target_file_path or 'not supplied by Splunk evidence'}",
    ]
    if target_file is not None:
        source_file_lines.extend(
            [
                f"- Status: {target_file.status}",
                f"- Branch: {target_file.branch or 'unknown'}",
                f"- URL: {target_file.url or 'unavailable'}",
            ]
        )

    analysis_lines = [
        f"- Summary: {ai_analysis.summary}",
        f"- Likely root cause: {ai_analysis.likely_root_cause or 'unknown'}",
        f"- Affected component: {ai_analysis.affected_component or 'unknown'}",
        (
            "- Confidence: "
            f"{ai_analysis.confidence:.2f}"
            if ai_analysis.confidence is not None
            else "- Confidence: unknown"
        ),
        f"- Rollback risk: {ai_analysis.rollback_risk or 'unknown'}",
        (
            "- Recommended fix: "
            f"{ai_analysis.recommended_code_or_config_fix or 'not provided'}"
        ),
    ]
    safety_lines = [f"- {note}" for note in safety_notes] or [
        "- No remediation safety notes were emitted."
    ]
    file_change_lines = [f"- {change.path}" for change in file_changes] or [
        "- No direct file patch was generated; this PR will contain an investigation note."
    ]
    validation_lines = format_validation_result(validation)

    source_excerpt = ""
    if target_file is not None and target_file.content:
        source_excerpt = "\n\n".join(
            [
                "## Failing File Excerpt",
                f"```\n{truncate_text(target_file.content, max_chars=3000)}\n```",
            ]
        )

    body_sections = [
        "## Splunk Incident",
        f"- Search: {incident.search_name or 'unknown'}",
        f"- SID: {incident.sid or 'unknown'}",
        f"- Results: {incident.results_link or 'unavailable'}",
        "## AI Toolkit Analysis",
        "\n".join(analysis_lines),
        "## Validation SPL",
        ai_analysis.validation_spl or "No validation SPL returned.",
        "## Validation Execution",
        "\n".join(validation_lines),
        "## Patch Safety",
        "\n".join(safety_lines),
        "## Proposed File Changes",
        "\n".join(file_change_lines),
        "## Failing Source File",
        "\n".join(source_file_lines),
    ]
    if source_excerpt:
        body_sections.append(source_excerpt)
    body_sections.extend(
        [
            "## Evidence Sample",
            str(evidence[:5]),
            "## Recent Source-Control Context",
            str(recent_changes),
            "## Next Step",
            (
                "Review the generated GitHub patch PR, run the validation SPL, "
                "and merge when the checks confirm the incident is resolved."
                if file_changes
                else "Review the GitHub investigation PR before applying a "
                "manual fix; the workflow did not produce a safe automatic patch."
            ),
            "## Raw AI Toolkit Response",
            ai_summary,
        ]
    )
    body = "\n\n".join(body_sections)

    return RemediationProposal(
        title=title,
        body=body,
        incident=incident,
        evidence=evidence,
        ai_summary=ai_summary,
        correlation_id=correlation_id,
        target_file_path=target_file_path,
        target_file=target_file,
        recent_changes=recent_changes,
        file_changes=file_changes,
        ai_analysis=ai_analysis,
        safety_notes=safety_notes,
    )


def format_validation_result(validation: ValidationResult) -> list[str]:
    lines = [
        f"- Status: {validation.status}",
        f"- Result count: {validation.result_count}",
    ]
    if validation.sid:
        lines.append(f"- SID: {validation.sid}")
    if validation.error:
        lines.append(f"- Error: {validation.error}")
    if validation.query:
        lines.append(f"- Query: `{validation.query}`")
    if validation.results:
        lines.append(
            "- Sample: "
            f"{truncate_text(str(validation.results[:5]), max_chars=1000)}"
        )
    return lines
