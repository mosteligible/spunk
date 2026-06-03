from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from config import settings, validate_startup_settings
from core.bootstrap import build_workflow
from core.models import IncidentPayload
from core.tools import SplunkAIToolkit, SplunkClient
from utils import add_time_window_args, dataclass_to_dict


def run_ai_smoke(args: argparse.Namespace) -> dict[str, Any]:
    splunk = SplunkClient(settings.splunk)
    ai_toolkit = SplunkAIToolkit(splunk, settings.ai_toolkit)
    response = ai_toolkit.analyze_incident_search(
        '| makeresults | eval service="self-healing-scaffold", '
        'message="AI Toolkit smoke test"',
        prompt=args.prompt,
        earliest_time=args.earliest,
        latest_time=args.latest,
    )

    return {
        "query": response.query,
        "summary": ai_toolkit.extract_summary(response),
        "results": response.results,
        "messages": response.messages,
    }


def run_manual_investigation(args: argparse.Namespace) -> dict[str, Any]:
    result = {
        "index": args.index,
        "service": args.service,
        "host": args.host,
        "sourcetype": args.sourcetype,
        "file_path": args.file_path,
    }
    incident = IncidentPayload(
        search_name="manual-investigation",
        result={key: value for key, value in result.items() if value},
    )
    workflow_result = build_workflow().run(
        incident,
        earliest_time=args.earliest,
        latest_time=args.latest,
    )

    return dataclass_to_dict(workflow_result)


def run_webhook_investigation(args: argparse.Namespace) -> dict[str, Any]:
    payload = json.loads(Path(args.payload).read_text(encoding="utf-8"))
    incident = IncidentPayload.from_splunk_webhook(payload)
    workflow_result = build_workflow().run(
        incident,
        service=args.service,
        earliest_time=args.earliest,
        latest_time=args.latest,
    )

    return dataclass_to_dict(workflow_result)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Splunk self-healing scaffold using the Splunk SDK and AI Toolkit."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    smoke = subparsers.add_parser(
        "ai-smoke",
        help="Run a small AI Toolkit search through Splunk.",
    )
    smoke.add_argument(
        "--prompt",
        default="Reply with compact JSON confirming the Splunk AI Toolkit is reachable.",
    )
    add_time_window_args(
        smoke,
        earliest_time=settings.splunk.default_earliest_time,
        latest_time=settings.splunk.default_latest_time,
    )
    smoke.set_defaults(func=run_ai_smoke)

    investigate = subparsers.add_parser(
        "investigate",
        help="Run the incident-to-change workflow from manual service context.",
    )
    investigate.add_argument("--service", required=True)
    investigate.add_argument("--host")
    investigate.add_argument("--sourcetype")
    investigate.add_argument("--file-path")
    investigate.add_argument("--index", default=settings.splunk.default_index)
    add_time_window_args(
        investigate,
        earliest_time=settings.splunk.default_earliest_time,
        latest_time=settings.splunk.default_latest_time,
    )
    investigate.set_defaults(func=run_manual_investigation)

    webhook = subparsers.add_parser(
        "webhook",
        help="Run the workflow from a saved Splunk alert webhook payload JSON file.",
    )
    webhook.add_argument("--payload", required=True)
    webhook.add_argument("--service")
    add_time_window_args(
        webhook,
        earliest_time=settings.splunk.default_earliest_time,
        latest_time=settings.splunk.default_latest_time,
    )
    webhook.set_defaults(func=run_webhook_investigation)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    validate_startup_settings()
    output = args.func(args)
    print(json.dumps(output, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
