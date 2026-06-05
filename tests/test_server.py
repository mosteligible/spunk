from __future__ import annotations

import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from pydantic import SecretStr

from core.models import (
    AIIncidentAnalysis,
    IncidentPayload,
    RemediationProposal,
    SourceChangeRequest,
    ValidationResult,
    WorkflowResult,
)
import server


class FakeWritebackSplunk:
    def __init__(self, *, fail_submit: bool = False) -> None:
        self.events: list[str] = []
        self.fail_submit = fail_submit

    def submit_event(self, event: str) -> None:
        if self.fail_submit:
            raise RuntimeError("writeback unavailable")
        self.events.append(event)


class FakeWorkflow:
    def __init__(self, *, fail_writeback: bool = False) -> None:
        self.splunk = FakeWritebackSplunk(fail_submit=fail_writeback)

    def run(
        self,
        incident: IncidentPayload,
        *,
        service: str | None = None,
        earliest_time: str | None = None,
        latest_time: str | None = None,
    ) -> WorkflowResult:
        analysis = AIIncidentAnalysis(
            summary="checkout fixed",
            raw_response='{"summary":"checkout fixed"}',
            confidence=0.88,
            validation_spl='index=main service="checkout" error',
        )
        proposal = RemediationProposal(
            title="Apply self-healing patch for checkout-errors",
            body="body",
            incident=incident,
            evidence=[{"message": "failure"}],
            ai_summary=analysis.raw_response,
            ai_analysis=analysis,
            safety_notes=["Safe patch generated with replace_text strategy."],
        )
        change_request = SourceChangeRequest(
            provider="github",
            title=proposal.title,
            body=proposal.body,
            status="opened",
            url="https://github.com/acme/widget/pull/12",
            branch="self-healing/src-app.py",
            files=["src/app.py"],
        )
        return WorkflowResult(
            incident=incident,
            evidence_query='search index=main service="checkout"',
            evidence=proposal.evidence,
            ai_query="search ... | ai",
            ai_summary=analysis.raw_response,
            proposal=proposal,
            change_request=change_request,
            validation=ValidationResult(
                status="passed",
                query='search index=main service="checkout" error',
                result_count=0,
                sid="validation-sid",
            ),
        )


class ServerTest(unittest.TestCase):
    def test_splunk_webhook_writes_pr_metadata_back_to_splunk(self) -> None:
        workflow = FakeWorkflow()

        with patch.object(server, "validate_startup_settings", return_value=None):
            with patch.object(
                server,
                "settings",
                SimpleNamespace(api=SimpleNamespace(webhook_secret=None)),
            ):
                with patch.object(server, "build_workflow", return_value=workflow):
                    response = server.receive_splunk_webhook(
                        {
                            "search_name": "checkout-errors",
                            "result": {
                                "index": "main",
                                "service": "checkout",
                            },
                        }
                    )

        self.assertEqual(response["status"], "processed")
        self.assertEqual(len(workflow.splunk.events), 1)
        writeback = json.loads(workflow.splunk.events[0])
        self.assertEqual(
            writeback["change_request_url"],
            "https://github.com/acme/widget/pull/12",
        )
        self.assertEqual(writeback["confidence"], 0.88)
        self.assertEqual(writeback["change_request_status"], "opened")
        self.assertEqual(
            writeback["validation_spl"],
            'index=main service="checkout" error',
        )
        self.assertEqual(writeback["validation_status"], "passed")
        self.assertEqual(writeback["validation_result_count"], 0)
        self.assertIsNone(writeback["validation_error"])

    def test_splunk_webhook_returns_processed_when_writeback_fails(self) -> None:
        workflow = FakeWorkflow(fail_writeback=True)

        with patch.object(server, "validate_startup_settings", return_value=None):
            with patch.object(
                server,
                "settings",
                SimpleNamespace(api=SimpleNamespace(webhook_secret=None)),
            ):
                with patch.object(server, "build_workflow", return_value=workflow):
                    response = server.receive_splunk_webhook(
                        {
                            "search_name": "checkout-errors",
                            "result": {
                                "index": "main",
                                "service": "checkout",
                            },
                        }
                    )

        self.assertEqual(response["status"], "processed")
        self.assertEqual(response["writeback"], "failed")
        self.assertEqual(response["writeback_error"], "writeback unavailable")

    def test_splunk_webhook_rejects_invalid_secret(self) -> None:
        with patch.object(server, "validate_startup_settings", return_value=None):
            with patch.object(
                server,
                "settings",
                SimpleNamespace(
                    api=SimpleNamespace(webhook_secret=SecretStr("expected-secret"))
                ),
            ):
                with self.assertRaises(HTTPException) as context:
                    server.receive_splunk_webhook(
                        {"search_name": "checkout-errors", "result": {}},
                        webhook_secret="wrong-secret",
                    )

        self.assertEqual(context.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
