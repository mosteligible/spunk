from __future__ import annotations

import time
from typing import Any

import splunklib.client as splunk_client

from config import SplunkSettings, settings
from core.models import SearchResponse
from utils import normalize_search, parse_json_results


class SplunkSearchError(RuntimeError):
    pass


class SplunkClient:
    def __init__(self, splunk_settings: SplunkSettings | None = None) -> None:
        self.settings = splunk_settings or settings.splunk
        self._service: splunk_client.Service | None = None

    @property
    def service(self) -> splunk_client.Service:
        if self._service is None:
            self._service = self.connect()
        return self._service

    def connect(self) -> splunk_client.Service:
        kwargs: dict[str, Any] = {
            "host": self.settings.host,
            "port": self.settings.port,
            "scheme": self.settings.scheme,
            "verify": self.settings.verify,
            "owner": self.settings.owner,
            "app": self.settings.app,
        }

        if self.settings.token is not None:
            kwargs["token"] = self.settings.token.get_secret_value()
        else:
            kwargs["username"] = self.settings.username
            kwargs["password"] = self.settings.password.get_secret_value()

        return splunk_client.connect(**kwargs)

    def run_search(
        self,
        query: str,
        *,
        earliest_time: str | None = None,
        latest_time: str | None = None,
        max_results: int | None = None,
    ) -> SearchResponse:
        normalized_query = normalize_search(query)
        job = self.service.jobs.create(
            normalized_query,
            earliest_time=earliest_time or self.settings.default_earliest_time,
            latest_time=latest_time or self.settings.default_latest_time,
        )

        self._wait_for_job(job)

        result_count = max_results or self.settings.max_search_results
        stream = job.results(output_mode="json", count=result_count)
        rows, messages = parse_json_results(stream)

        return SearchResponse(
            query=normalized_query,
            results=rows,
            messages=messages,
            sid=job.sid,
        )

    def get_results_for_sid(
        self,
        sid: str,
        *,
        max_results: int | None = None,
    ) -> SearchResponse:
        job = self.service.jobs[sid]
        result_count = max_results or self.settings.max_search_results
        stream = job.results(output_mode="json", count=result_count)
        rows, messages = parse_json_results(stream)

        return SearchResponse(
            query=f"| loadjob {sid}",
            results=rows,
            messages=messages,
            sid=sid,
        )

    def submit_event(
        self,
        event: str,
        *,
        index: str | None = None,
        host: str | None = None,
        source: str | None = None,
        sourcetype: str | None = None,
    ) -> None:
        index_name = index or self.settings.writeback_index or self.settings.default_index
        self.service.indexes[index_name].submit(
            event,
            host=host,
            source=source or self.settings.writeback_source,
            sourcetype=sourcetype or self.settings.writeback_sourcetype,
        )

    def _wait_for_job(self, job: splunk_client.Job) -> None:
        deadline = time.monotonic() + self.settings.search_timeout_seconds

        while not job.is_done():
            if time.monotonic() >= deadline:
                job.cancel()
                raise SplunkSearchError(
                    f"Splunk search timed out after "
                    f"{self.settings.search_timeout_seconds} seconds."
                )

            time.sleep(self.settings.search_poll_interval_seconds)
            job.refresh()
