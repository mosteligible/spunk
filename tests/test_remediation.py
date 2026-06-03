from __future__ import annotations

import json
import unittest

from config import RemediationSettings
from core.models import SourceFileContext
from core.remediation import (
    build_safe_file_changes,
    parse_ai_incident_analysis,
)


def build_analysis_response(
    *,
    confidence: float = 0.91,
    target_file_path: str = "src/app.py",
    find: str = "return 'broken'",
    replace: str = "return 'fixed'",
) -> str:
    return json.dumps(
        {
            "summary": "checkout handler returns the wrong value",
            "likely_root_cause": "bad return value",
            "affected_component": "checkout",
            "confidence": confidence,
            "recommended_code_or_config_fix": "replace the broken return value",
            "rollback_risk": "low",
            "validation_spl": 'index=main service="checkout" error',
            "target_file_path": target_file_path,
            "recommended_patch": {
                "strategy": "replace_text",
                "target_file_path": target_file_path,
                "find": find,
                "replace": replace,
                "message": "Fix checkout handler",
            },
        }
    )


class RemediationTest(unittest.TestCase):
    def test_parse_ai_incident_analysis_from_json_response(self) -> None:
        analysis = parse_ai_incident_analysis(build_analysis_response())

        self.assertEqual(analysis.summary, "checkout handler returns the wrong value")
        self.assertEqual(analysis.confidence, 0.91)
        self.assertEqual(analysis.validation_spl, 'index=main service="checkout" error')
        self.assertIsNotNone(analysis.patch)
        assert analysis.patch is not None
        self.assertEqual(analysis.patch.strategy, "replace_text")
        self.assertEqual(analysis.patch.find, "return 'broken'")

    def test_build_safe_file_changes_applies_exact_replace_text_patch(self) -> None:
        analysis = parse_ai_incident_analysis(build_analysis_response())
        target_file = SourceFileContext(
            path="src/app.py",
            branch="main",
            sha="file-sha",
            content="def handler():\n    return 'broken'\n",
        )

        changes, notes = build_safe_file_changes(
            analysis=analysis,
            target_file_path="src/app.py",
            target_file=target_file,
            remediation_settings=RemediationSettings(
                min_confidence=0.7,
                allowed_path_prefixes=("src",),
            ),
        )

        self.assertEqual(notes, ["Safe patch generated with replace_text strategy."])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0].path, "src/app.py")
        self.assertEqual(changes[0].sha, "file-sha")
        self.assertEqual(changes[0].message, "Fix checkout handler")
        self.assertIn("return 'fixed'", changes[0].content)

    def test_build_safe_file_changes_rejects_low_confidence_patch(self) -> None:
        analysis = parse_ai_incident_analysis(build_analysis_response(confidence=0.4))
        target_file = SourceFileContext(
            path="src/app.py",
            branch="main",
            sha="file-sha",
            content="def handler():\n    return 'broken'\n",
        )

        changes, notes = build_safe_file_changes(
            analysis=analysis,
            target_file_path="src/app.py",
            target_file=target_file,
            remediation_settings=RemediationSettings(min_confidence=0.7),
        )

        self.assertEqual(changes, [])
        self.assertIn("below the configured threshold", notes[0])

    def test_build_safe_file_changes_rejects_ambiguous_find_value(self) -> None:
        analysis = parse_ai_incident_analysis(build_analysis_response(find="broken"))
        target_file = SourceFileContext(
            path="src/app.py",
            branch="main",
            sha="file-sha",
            content="# broken\ndef handler():\n    return 'broken'\n",
        )

        changes, notes = build_safe_file_changes(
            analysis=analysis,
            target_file_path="src/app.py",
            target_file=target_file,
            remediation_settings=RemediationSettings(min_confidence=0.7),
        )

        self.assertEqual(changes, [])
        self.assertIn("matched 2 times", notes[0])

    def test_build_safe_file_changes_rejects_patch_target_mismatch(self) -> None:
        analysis = parse_ai_incident_analysis(
            build_analysis_response(target_file_path="src/other.py")
        )
        target_file = SourceFileContext(
            path="src/app.py",
            branch="main",
            sha="file-sha",
            content="def handler():\n    return 'broken'\n",
        )

        changes, notes = build_safe_file_changes(
            analysis=analysis,
            target_file_path="src/app.py",
            target_file=target_file,
            remediation_settings=RemediationSettings(min_confidence=0.7),
        )

        self.assertEqual(changes, [])
        self.assertIn("patch target did not match", notes[0])


if __name__ == "__main__":
    unittest.main()
