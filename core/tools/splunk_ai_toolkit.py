from __future__ import annotations

from config import SplunkAIToolkitSettings, settings
from core.models import SearchResponse
from core.tools.splunk_client import SplunkClient
from utils import splunk_string


class SplunkAIToolkit:
    def __init__(
        self,
        splunk: SplunkClient,
        ai_settings: SplunkAIToolkitSettings | None = None,
    ) -> None:
        self.splunk = splunk
        self.settings = ai_settings or settings.ai_toolkit

    def analyze_incident_search(
        self,
        evidence_search: str,
        *,
        prompt: str | None = None,
        earliest_time: str | None = None,
        latest_time: str | None = None,
    ) -> SearchResponse:
        analysis_query = self.build_ai_search(
            evidence_search=evidence_search,
            prompt=prompt or self.settings.incident_prompt,
        )

        return self.splunk.run_search(
            analysis_query,
            earliest_time=earliest_time,
            latest_time=latest_time,
            max_results=1,
        )

    def build_ai_search(self, *, evidence_search: str, prompt: str) -> str:
        provider = self._option("provider", self.settings.provider)
        model = self._option("model", self.settings.model)
        ai_options = " ".join(option for option in (provider, model) if option)

        return (
            f"{evidence_search.strip()} "
            f"| head {self.settings.max_events} "
            f"| stats values(*) as * "
            f"| ai prompt={splunk_string(prompt)} {ai_options}"
        ).strip()

    def extract_summary(self, response: SearchResponse) -> str:
        if not response.results:
            return "No AI Toolkit response was returned."

        first = response.results[0]
        for field_name in (self.settings.result_field, "ai_result_1", "ai_result"):
            value = first.get(field_name)
            if value:
                return str(value)

        return str(first)

    @staticmethod
    def _option(name: str, value: str | None) -> str:
        if value is None:
            return ""
        return f"{name}={splunk_string(value)}"
