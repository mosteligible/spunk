from __future__ import annotations

from dataclasses import asdict, is_dataclass
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlparse

import splunklib.results as splunk_results

FAILING_FILE_FIELD_NAMES = (
    "file_path",
    "filepath",
    "path",
    "file",
    "filename",
    "source_file",
    "code_file",
    "config_file",
    "failed_file",
    "failing_file",
    "repo_path",
    "github_file",
    "module_path",
)

DISALLOWED_VALIDATION_SPL_COMMANDS = (
    "collect",
    "delete",
    "dump",
    "map",
    "outputcsv",
    "outputlookup",
    "runshellscript",
    "script",
    "sendalert",
    "sendemail",
    "sendresults",
    "tscollect",
)


def dataclass_to_dict(value: Any) -> dict[str, Any]:
    if not is_dataclass(value) or isinstance(value, type):
        raise TypeError("Expected a dataclass instance.")
    return asdict(value)


def coerce_float(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None

    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def extract_first_json_object(value: str) -> dict[str, Any] | None:
    decoder = json.JSONDecoder()
    text = value.strip()

    for index, character in enumerate(text):
        if character != "{":
            continue

        try:
            parsed, _end = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue

        if isinstance(parsed, dict):
            return parsed

    return None


def parse_string_list(value: object) -> tuple[str, ...]:
    if value is None:
        return ()

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return ()
        return tuple(part.strip() for part in stripped.split(",") if part.strip())

    if isinstance(value, (list, tuple, set)):
        return tuple(str(item).strip() for item in value if str(item).strip())

    return (str(value).strip(),)


def stable_identifier(value: object, *, max_length: int = 16) -> str:
    serialized = json.dumps(
        value,
        default=str,
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:max_length]


def find_disallowed_spl_command(
    query: str,
    *,
    disallowed_commands: tuple[str, ...] = DISALLOWED_VALIDATION_SPL_COMMANDS,
) -> str | None:
    command_names = {command.lower() for command in disallowed_commands}
    for segment in query.split("|"):
        stripped = segment.strip()
        if not stripped:
            continue
        command = stripped.split(maxsplit=1)[0].lower()
        if command in command_names:
            return command
    return None


def add_time_window_args(
    parser: Any,
    *,
    earliest_time: str,
    latest_time: str,
) -> None:
    parser.add_argument("--earliest", default=earliest_time)
    parser.add_argument("--latest", default=latest_time)


def normalize_search(query: str) -> str:
    stripped = query.strip()
    if stripped.startswith("|") or stripped.startswith("search "):
        return stripped
    return f"search {stripped}"


def parse_json_results(stream: Any) -> tuple[list[dict[str, Any]], list[str]]:
    rows: list[dict[str, Any]] = []
    messages: list[str] = []

    for item in splunk_results.JSONResultsReader(stream):
        if isinstance(item, dict):
            rows.append(item)
        else:
            messages.append(str(item))

    return rows, messages


def normalize_repository_file_path(value: object) -> str | None:
    if value is None:
        return None

    path = str(value).strip()
    if not path:
        return None

    if path.startswith(("http://", "https://")):
        parsed = urlparse(path)
        parts = parsed.path.strip("/").split("/")
        if len(parts) >= 5 and parts[2] in {"blob", "raw"}:
            path = "/".join(parts[4:])
        else:
            return None

    if path.startswith("file://"):
        path = path.removeprefix("file://")

    path = path.split("#", 1)[0].split("?", 1)[0]
    path = re.sub(r":\d+(?::\d+)?$", "", path)
    path = path.replace("\\", "/").lstrip("/")

    parts: list[str] = []
    for part in path.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            return None
        parts.append(part)

    normalized = "/".join(parts)
    if not normalized or len(normalized) > 500:
        return None
    if any(character in normalized for character in ("\0", "\n", "\r", "\t")):
        return None

    return normalized


def normalize_github_repository(value: object) -> str | None:
    if value is None:
        return None

    repository = str(value).strip()
    if not repository:
        return None

    if repository.startswith(("http://", "https://")):
        parsed = urlparse(repository)
        repository = parsed.path.strip("/")
    repository = repository.removesuffix(".git").strip("/")

    parts = repository.split("/")
    if len(parts) != 2 or not all(parts):
        return None

    return f"{parts[0]}/{parts[1]}"


def find_failing_file_path(
    incident_result: dict[str, Any],
    evidence: list[dict[str, Any]],
) -> str | None:
    for record in [incident_result, *evidence]:
        for field_name in FAILING_FILE_FIELD_NAMES:
            path = normalize_repository_file_path(record.get(field_name))
            if path is not None:
                return path
    return None


def slugify_branch_component(value: str | None, *, max_length: int = 60) -> str:
    text = normalize_repository_file_path(value) or str(value or "incident")
    text = text.lower().replace("/", "-")
    text = re.sub(r"[^a-z0-9._-]+", "-", text)
    text = re.sub(r"-+", "-", text).strip("-.")
    if not text:
        return "incident"
    return text[:max_length].strip("-.") or "incident"


def truncate_text(value: str | None, *, max_chars: int) -> str:
    if value is None or len(value) <= max_chars:
        return value or ""
    return value[:max_chars] + "\n...[truncated]"


def splunk_search_value(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def splunk_string(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )
    return f'"{escaped}"'


__all__ = [
    "add_time_window_args",
    "coerce_float",
    "dataclass_to_dict",
    "extract_first_json_object",
    "find_failing_file_path",
    "find_disallowed_spl_command",
    "normalize_github_repository",
    "normalize_repository_file_path",
    "normalize_search",
    "parse_string_list",
    "parse_json_results",
    "slugify_branch_component",
    "splunk_search_value",
    "splunk_string",
    "stable_identifier",
    "truncate_text",
]
