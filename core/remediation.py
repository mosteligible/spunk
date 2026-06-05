from __future__ import annotations

import json
from pathlib import PurePosixPath
from typing import Any

from config import RemediationSettings
from core.models import (
    AIIncidentAnalysis,
    RecommendedPatch,
    SourceFileChange,
    SourceFileContext,
)
from utils import (
    coerce_float,
    extract_first_json_object,
    normalize_repository_file_path,
    truncate_text,
)


def build_remediation_prompt(
    *,
    base_prompt: str,
    target_file: SourceFileContext | None,
    recent_changes: list[dict[str, str]],
    remediation_settings: RemediationSettings,
) -> str:
    source_excerpt = truncate_text(
        target_file.content if target_file else None,
        max_chars=remediation_settings.source_context_max_chars,
    )
    source_context = {
        "path": target_file.path if target_file else None,
        "branch": target_file.branch if target_file else None,
        "sha": target_file.sha if target_file else None,
        "status": target_file.status if target_file else "missing",
        "truncated": target_file.truncated if target_file else False,
        "content_excerpt": source_excerpt,
    }

    instructions = {
        "response_contract": {
            "summary": "short incident summary",
            "likely_root_cause": "probable cause",
            "affected_component": "service or component",
            "confidence": "number from 0 to 1",
            "recommended_code_or_config_fix": "human-readable fix",
            "rollback_risk": "low, medium, or high",
            "validation_spl": (
                "Splunk SPL that returns rows only when incident symptoms still "
                "persist; zero rows means validation passed"
            ),
            "target_file_path": "repository-relative file path",
            "recommended_patch": {
                "strategy": "replace_text",
                "target_file_path": "same repository-relative file path",
                "find": "exact substring from source_context.content_excerpt",
                "replace": "replacement text",
                "message": "commit message",
            },
        },
        "patch_rules": [
            "Return only JSON.",
            "Use recommended_patch=null when an exact safe patch is not possible.",
            "For replace_text, find must be copied exactly from the source excerpt.",
            "Validation SPL must be read-only and must not use output, delete, "
            "alert, script, collect, map, or other mutating commands.",
            "Do not propose broad rewrites or unrelated files.",
        ],
        "safety_threshold": remediation_settings.min_confidence,
        "source_context": source_context,
        "recent_changes": recent_changes[:5],
    }

    return "\n\n".join(
        [
            base_prompt,
            "Use the following source-control context to produce a safe patch.",
            json.dumps(instructions, indent=2, default=str),
        ]
    )


def parse_ai_incident_analysis(raw_response: str) -> AIIncidentAnalysis:
    payload = extract_first_json_object(raw_response)
    if payload is None:
        return AIIncidentAnalysis(
            summary=raw_response,
            raw_response=raw_response,
        )

    patch = _parse_patch(payload)
    target_file_path = normalize_repository_file_path(
        _first_value(payload, "target_file_path", "file_path", "path")
    )

    return AIIncidentAnalysis(
        summary=_string_value(payload.get("summary")) or raw_response,
        raw_response=raw_response,
        likely_root_cause=_string_value(payload.get("likely_root_cause")),
        affected_component=_string_value(payload.get("affected_component")),
        confidence=coerce_float(payload.get("confidence")),
        recommended_code_or_config_fix=_string_value(
            _first_value(
                payload,
                "recommended_code_or_config_fix",
                "recommended_fix",
            )
        ),
        rollback_risk=_string_value(payload.get("rollback_risk")),
        validation_spl=_string_value(payload.get("validation_spl")),
        target_file_path=target_file_path,
        patch=patch,
    )


def build_safe_file_changes(
    *,
    analysis: AIIncidentAnalysis,
    target_file_path: str | None,
    target_file: SourceFileContext | None,
    remediation_settings: RemediationSettings,
) -> tuple[list[SourceFileChange], list[str]]:
    notes: list[str] = []
    patch = analysis.patch

    if not remediation_settings.enable_patch_pr:
        return [], ["Patch PR creation is disabled by REMEDIATION_ENABLE_PATCH_PR."]

    normalized_target_path = normalize_repository_file_path(target_file_path)
    patch_target_path = normalize_repository_file_path(
        patch.target_file_path if patch else None
    )
    if normalized_target_path is None and patch_target_path is not None:
        normalized_target_path = patch_target_path

    if normalized_target_path is None:
        return [], ["No safe patch was generated because no target file was known."]

    if patch_target_path is not None and patch_target_path != normalized_target_path:
        return [], [
            "No safe patch was generated because the AI patch target did not "
            "match the Splunk/GitHub target file."
        ]

    if target_file is None:
        return [], ["No safe patch was generated because the target file was missing."]

    normalized_context_path = normalize_repository_file_path(target_file.path)
    if normalized_context_path != normalized_target_path:
        return [], [
            "No safe patch was generated because the GitHub file context did "
            "not match the target file."
        ]

    if target_file.content is None:
        return [], [
            "No safe patch was generated because the target file content was "
            "unavailable."
        ]

    if target_file.truncated:
        return [], [
            "No safe patch was generated because the target file was truncated."
        ]

    if not _path_is_allowed(normalized_target_path, remediation_settings):
        return [], [
            "No safe patch was generated because the target file is outside "
            "the configured remediation allowlist."
        ]

    if analysis.confidence is None:
        return [], [
            "No safe patch was generated because the AI response did not "
            "include confidence."
        ]

    if analysis.confidence < remediation_settings.min_confidence:
        return [], [
            "No safe patch was generated because confidence "
            f"{analysis.confidence:.2f} is below the configured threshold "
            f"{remediation_settings.min_confidence:.2f}."
        ]

    if analysis.confidence > 1:
        return [], [
            "No safe patch was generated because confidence must be between 0 and 1."
        ]

    if patch is None:
        return [], ["No safe patch was generated because the AI response had no patch."]

    if patch.strategy == "replace_text":
        change, reason = _build_replace_text_change(
            patch=patch,
            target_file_path=normalized_target_path,
            target_file=target_file,
            remediation_settings=remediation_settings,
        )
    elif patch.strategy == "full_file":
        change, reason = _build_full_file_change(
            patch=patch,
            target_file_path=normalized_target_path,
            target_file=target_file,
            remediation_settings=remediation_settings,
        )
    else:
        change, reason = None, f"Unsupported patch strategy: {patch.strategy}."

    if change is None:
        return [], [f"No safe patch was generated because {reason}"]

    notes.append(f"Safe patch generated with {patch.strategy} strategy.")
    return [change], notes


def _parse_patch(payload: dict[str, Any]) -> RecommendedPatch | None:
    patch_payload = _first_dict(payload.get("recommended_patch"), payload.get("patch"))
    fix_payload = payload.get("recommended_code_or_config_fix")

    if patch_payload is None and isinstance(fix_payload, dict):
        nested_patch = _first_dict(fix_payload.get("recommended_patch"), fix_payload)
        if nested_patch is not None and _looks_like_patch(nested_patch):
            patch_payload = nested_patch

    if patch_payload is None or not _looks_like_patch(patch_payload):
        return None

    strategy = _string_value(
        _first_value(patch_payload, "strategy", "operation", "type")
    )
    strategy = (strategy or "replace_text").strip().lower()

    return RecommendedPatch(
        strategy=strategy,
        target_file_path=normalize_repository_file_path(
            _first_value(patch_payload, "target_file_path", "file_path", "path")
        ),
        find=_string_value(
            _first_value(patch_payload, "find", "old_text", "search"),
            strip=False,
        ),
        replace=_string_value(
            _first_value(patch_payload, "replace", "new_text", "replacement"),
            strip=False,
        ),
        full_content=_string_value(
            _first_value(patch_payload, "full_content", "content"),
            strip=False,
        ),
        message=_string_value(_first_value(patch_payload, "message", "commit_message")),
    )


def _build_replace_text_change(
    *,
    patch: RecommendedPatch,
    target_file_path: str,
    target_file: SourceFileContext,
    remediation_settings: RemediationSettings,
) -> tuple[SourceFileChange | None, str]:
    if not patch.find:
        return None, "replace_text patches require a non-empty find value."

    if patch.replace is None:
        return None, "replace_text patches require a replace value."

    existing_content = target_file.content or ""
    match_count = existing_content.count(patch.find)
    if match_count != 1:
        return None, f"find value matched {match_count} times instead of exactly once."

    updated_content = existing_content.replace(patch.find, patch.replace, 1)
    if updated_content == existing_content:
        return None, "the replacement did not change the target file."

    if _content_exceeds_limit(updated_content, remediation_settings):
        return None, "the patched file exceeds REMEDIATION_MAX_PATCH_BYTES."

    return (
        SourceFileChange(
            path=target_file_path,
            content=updated_content,
            message=patch.message or remediation_settings.patch_commit_message,
            sha=target_file.sha,
        ),
        "",
    )


def _build_full_file_change(
    *,
    patch: RecommendedPatch,
    target_file_path: str,
    target_file: SourceFileContext,
    remediation_settings: RemediationSettings,
) -> tuple[SourceFileChange | None, str]:
    if not remediation_settings.allow_full_file_rewrite:
        return None, "full_file patches are disabled."

    if patch.full_content is None:
        return None, "full_file patches require full_content."

    if patch.full_content == target_file.content:
        return None, "the full_file patch did not change the target file."

    if _content_exceeds_limit(patch.full_content, remediation_settings):
        return None, "the patched file exceeds REMEDIATION_MAX_PATCH_BYTES."

    return (
        SourceFileChange(
            path=target_file_path,
            content=patch.full_content,
            message=patch.message or remediation_settings.patch_commit_message,
            sha=target_file.sha,
        ),
        "",
    )


def _path_is_allowed(
    file_path: str,
    remediation_settings: RemediationSettings,
) -> bool:
    suffix = PurePosixPath(file_path).suffix.lower()
    if (
        remediation_settings.allowed_file_extensions
        and suffix not in remediation_settings.allowed_file_extensions
    ):
        return False

    prefixes = remediation_settings.allowed_path_prefixes
    if prefixes and not any(
        file_path == prefix or file_path.startswith(f"{prefix.rstrip('/')}/")
        for prefix in prefixes
    ):
        return False

    return True


def _content_exceeds_limit(
    content: str,
    remediation_settings: RemediationSettings,
) -> bool:
    return len(content.encode("utf-8")) > remediation_settings.max_patch_bytes


def _first_value(payload: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = payload.get(key)
        if value is not None:
            return value
    return None


def _first_dict(*values: object) -> dict[str, Any] | None:
    for value in values:
        if isinstance(value, dict):
            return value
    return None


def _looks_like_patch(value: dict[str, Any]) -> bool:
    return any(
        key in value
        for key in (
            "find",
            "old_text",
            "search",
            "replace",
            "new_text",
            "replacement",
            "full_content",
            "content",
        )
    )


def _string_value(value: object, *, strip: bool = True) -> str | None:
    if value is None:
        return None

    if isinstance(value, str):
        if not strip:
            return value
        return value.strip() or None

    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)

    return str(value)


__all__ = [
    "build_remediation_prompt",
    "build_safe_file_changes",
    "parse_ai_incident_analysis",
]
