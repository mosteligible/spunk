from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import json
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, status

from config import settings, validate_startup_settings
from core.bootstrap import build_workflow
from core.models import IncidentPayload
from utils import dataclass_to_dict


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    validate_startup_settings()
    yield


app = FastAPI(title="Spunk Self-Healing Agent", lifespan=lifespan)


@app.post("/webhooks/splunk")
def receive_splunk_webhook(
    payload: dict[str, Any],
    service: str | None = Query(default=None),
    earliest: str | None = Query(default=None),
    latest: str | None = Query(default=None),
    webhook_secret: str | None = Header(default=None, alias="X-Webhook-Secret"),
) -> dict[str, Any]:
    expected_secret = settings.api.webhook_secret
    if (
        expected_secret is not None
        and webhook_secret != expected_secret.get_secret_value()
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook secret.",
        )

    workflow = build_workflow()
    incident = IncidentPayload.from_splunk_webhook(payload)

    try:
        workflow_result = workflow.run(
            incident,
            service=service,
            earliest_time=earliest,
            latest_time=latest,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    result_payload = dataclass_to_dict(workflow_result)
    ai_analysis = workflow_result.proposal.ai_analysis
    writeback_status = "submitted"
    writeback_error = None
    try:
        workflow.splunk.submit_event(
            json.dumps(
                {
                    "event": "self_healing_investigation",
                    "status": "processed",
                    "change_request_status": workflow_result.change_request.status,
                    "change_request_url": workflow_result.change_request.url,
                    "change_request_branch": workflow_result.change_request.branch,
                    "confidence": (
                        ai_analysis.confidence if ai_analysis is not None else None
                    ),
                    "validation_spl": (
                        ai_analysis.validation_spl if ai_analysis is not None else None
                    ),
                    "validation_status": workflow_result.validation.status,
                    "validation_result_count": (
                        workflow_result.validation.result_count
                    ),
                    "validation_error": workflow_result.validation.error,
                    "safety_notes": workflow_result.proposal.safety_notes,
                    "workflow": result_payload,
                },
                default=str,
            ),
        )
    except Exception as exc:
        writeback_status = "failed"
        writeback_error = str(exc)

    return {
        "status": "processed",
        "writeback": writeback_status,
        "writeback_error": writeback_error,
        "workflow": result_payload,
    }
