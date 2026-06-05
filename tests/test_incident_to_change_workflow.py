from __future__ import annotations

import json
import unittest

from config import RemediationSettings, SplunkAIToolkitSettings
from core.models import (
    IncidentPayload,
    RemediationProposal,
    SearchResponse,
    SourceChangeRequest,
    SourceFileContext,
)
from core.workflows.incident_to_change import (
    IncidentToChangeWorkflow,
    build_incident_correlation_id,
    execute_validation_search,
)


class FakeSplunk:
    def __init__(self) -> None:
        self.queries: list[str] = []
        self.loaded_sids: list[str] = []

    def run_search(
        self,
        query: str,
        *,
        earliest_time: str | None = None,
        latest_time: str | None = None,
        max_results: int | None = None,
    ) -> SearchResponse:
        self.queries.append(query)
        if query == 'index=main service="checkout" error':
            return SearchResponse(query=query, results=[])

        return SearchResponse(
            query=query,
            results=[
                {
                    "service": "checkout",
                    "file_path": "src/app.py",
                    "message": "handler returned a 500",
                }
            ],
        )

    def get_results_for_sid(
        self,
        sid: str,
        *,
        max_results: int | None = None,
    ) -> SearchResponse:
        self.loaded_sids.append(sid)
        return SearchResponse(
            query=f"| loadjob {sid}",
            results=[
                {
                    "service": "checkout",
                    "file_path": "src/app.py",
                    "message": "handler returned a 500 from saved alert",
                }
            ],
            sid=sid,
        )


class FakeAIToolkit:
    def __init__(self, response: str) -> None:
        self.settings = SplunkAIToolkitSettings()
        self.response = response
        self.prompts: list[str | None] = []

    def analyze_incident_search(
        self,
        evidence_search: str,
        *,
        prompt: str | None = None,
        earliest_time: str | None = None,
        latest_time: str | None = None,
    ) -> SearchResponse:
        self.prompts.append(prompt)
        return SearchResponse(
            query=f"{evidence_search} | ai",
            results=[{"ai_result_1": self.response}],
        )

    def extract_summary(self, response: SearchResponse) -> str:
        return str(response.results[0]["ai_result_1"])


class FakeSourceControl:
    def __init__(self) -> None:
        self.proposal: RemediationProposal | None = None

    def get_file_context(self, file_path: str | None) -> SourceFileContext | None:
        if file_path is None:
            return None
        return SourceFileContext(
            path=file_path,
            branch="main",
            sha="file-sha",
            url=f"https://github.com/acme/widget/blob/main/{file_path}",
            content="def handler():\n    return 'broken'\n",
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
                "sha": "abc123",
                "message": "Change checkout handler",
            }
        ]

    def open_change_request(
        self,
        proposal: RemediationProposal,
    ) -> SourceChangeRequest:
        self.proposal = proposal
        return SourceChangeRequest(
            provider="github",
            title=proposal.title,
            body=proposal.body,
            status="opened",
            url="https://github.com/acme/widget/pull/12",
            branch="self-healing/src-app.py",
            files=[change.path for change in proposal.file_changes],
            metadata={"patch_count": len(proposal.file_changes)},
        )


def build_ai_response(*, confidence: float = 0.91) -> str:
    return json.dumps(
        {
            "summary": "checkout handler returns the wrong value",
            "likely_root_cause": "bad return value",
            "affected_component": "checkout",
            "confidence": confidence,
            "recommended_code_or_config_fix": "replace the broken return value",
            "rollback_risk": "low",
            "validation_spl": 'index=main service="checkout" error',
            "target_file_path": "src/app.py",
            "recommended_patch": {
                "strategy": "replace_text",
                "target_file_path": "src/app.py",
                "find": "return 'broken'",
                "replace": "return 'fixed'",
                "message": "Fix checkout handler",
            },
        }
    )


class IncidentToChangeWorkflowTest(unittest.TestCase):
    def test_workflow_creates_file_change_when_ai_patch_is_safe(self) -> None:
        source_control = FakeSourceControl()
        ai_toolkit = FakeAIToolkit(build_ai_response())
        workflow = IncidentToChangeWorkflow(
            splunk=FakeSplunk(),
            ai_toolkit=ai_toolkit,
            source_control=source_control,
            remediation_settings=RemediationSettings(
                min_confidence=0.7,
                allowed_path_prefixes=("src",),
            ),
        )

        result = workflow.run(
            IncidentPayload(
                search_name="checkout-errors",
                result={
                    "index": "main",
                    "service": "checkout",
                    "file_path": "src/app.py",
                },
            )
        )

        self.assertEqual(result.change_request.status, "opened")
        self.assertEqual(result.change_request.files, ["src/app.py"])
        self.assertEqual(result.validation.status, "passed")
        self.assertIsNotNone(source_control.proposal)
        assert source_control.proposal is not None
        self.assertEqual(len(source_control.proposal.file_changes), 1)
        self.assertIsNotNone(source_control.proposal.correlation_id)
        self.assertIn("## Validation Execution", source_control.proposal.body)
        self.assertIn("return 'fixed'", source_control.proposal.file_changes[0].content)
        self.assertIn("source_context", ai_toolkit.prompts[0] or "")
        self.assertIn("return 'broken'", ai_toolkit.prompts[0] or "")

    def test_workflow_uses_sid_results_before_rebuilding_evidence_search(self) -> None:
        splunk = FakeSplunk()
        ai_toolkit = FakeAIToolkit(build_ai_response())
        workflow = IncidentToChangeWorkflow(
            splunk=splunk,
            ai_toolkit=ai_toolkit,
            source_control=FakeSourceControl(),
            remediation_settings=RemediationSettings(min_confidence=0.7),
        )

        result = workflow.run(
            IncidentPayload(
                search_name="checkout-errors",
                sid="scheduler__admin__search__RMD5",
                result={
                    "index": "main",
                    "service": "checkout",
                },
            )
        )

        self.assertEqual(splunk.loaded_sids, ["scheduler__admin__search__RMD5"])
        self.assertEqual(result.evidence_query, "| loadjob scheduler__admin__search__RMD5")
        self.assertTrue(ai_toolkit.prompts)
        self.assertNotIn('("error" OR "exception"', result.evidence_query)

    def test_workflow_falls_back_to_investigation_when_patch_is_unsafe(self) -> None:
        source_control = FakeSourceControl()
        workflow = IncidentToChangeWorkflow(
            splunk=FakeSplunk(),
            ai_toolkit=FakeAIToolkit(build_ai_response(confidence=0.2)),
            source_control=source_control,
            remediation_settings=RemediationSettings(min_confidence=0.7),
        )

        result = workflow.run(
            IncidentPayload(
                search_name="checkout-errors",
                result={
                    "index": "main",
                    "service": "checkout",
                    "file_path": "src/app.py",
                },
            )
        )

        self.assertEqual(result.change_request.status, "opened")
        self.assertEqual(result.change_request.files, [])
        self.assertIsNotNone(source_control.proposal)
        assert source_control.proposal is not None
        self.assertEqual(source_control.proposal.file_changes, [])
        self.assertIn(
            "below the configured threshold",
            source_control.proposal.safety_notes[0],
        )

    def test_correlation_id_ignores_dynamic_alert_fields(self) -> None:
        base_incident = IncidentPayload(
            search_name="checkout-errors",
            result={
                "index": "main",
                "service": "checkout",
                "file_path": "src/app.py",
                "_time": "2026-06-04T10:00:00Z",
                "count": 17,
            },
        )
        retry_incident = IncidentPayload(
            search_name="checkout-errors",
            result={
                "index": "main",
                "service": "checkout",
                "file_path": "src/app.py",
                "_time": "2026-06-04T10:01:00Z",
                "count": 21,
            },
        )

        self.assertEqual(
            build_incident_correlation_id(
                incident=base_incident,
                target_file_path="src/app.py",
            ),
            build_incident_correlation_id(
                incident=retry_incident,
                target_file_path="src/app.py",
            ),
        )

    def test_validation_search_blocks_mutating_spl(self) -> None:
        splunk = FakeSplunk()

        validation = execute_validation_search(
            splunk=splunk,
            validation_spl='index=main service="checkout" | outputlookup incidents.csv',
        )

        self.assertEqual(validation.status, "blocked")
        self.assertIn("outputlookup", validation.error or "")
        self.assertEqual(splunk.queries, [])


if __name__ == "__main__":
    unittest.main()
