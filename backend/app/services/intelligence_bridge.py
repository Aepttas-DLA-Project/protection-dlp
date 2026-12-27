import logging
import os
from typing import List

import httpx

from app.models.event import EndpointEvent

logger = logging.getLogger("intelligence_bridge")


async def forward_events(events: List[EndpointEvent]) -> dict:
    """Forward ingested endpoint events to the Intelligence DLP backend.

    Controlled by environment variables:
      - INTELLIGENCE_BACKEND_URL (e.g. http://127.0.0.1:8001)
      - INTELLIGENCE_INGEST_API_KEY (must match INGEST_API_KEY on Intelligence backend)

    Failures are logged and returned in metadata without breaking local ingestion.
    """
    base_url = os.getenv("INTELLIGENCE_BACKEND_URL", "").strip().rstrip("/")
    api_key = os.getenv("INTELLIGENCE_INGEST_API_KEY", "").strip()

    if not base_url:
        return {"forwarded": False, "reason": "INTELLIGENCE_BACKEND_URL not set"}

    if not api_key:
        logger.warning("INTELLIGENCE_BACKEND_URL is set, but INTELLIGENCE_INGEST_API_KEY is missing.")
        return {"forwarded": False, "reason": "INTELLIGENCE_INGEST_API_KEY not set"}

    payload = [event.model_dump(mode="json") for event in events]
    url = f"{base_url}/ingest/events"

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                url,
                json=payload,
                headers={"X-API-Key": api_key},
            )
        if response.status_code >= 400:
            logger.error(
                "Intelligence backend rejected %d event(s) with HTTP %s: %s",
                len(events),
                response.status_code,
                response.text[:300],
            )
            return {
                "forwarded": False,
                "status_code": response.status_code,
                "error": response.text[:300],
            }
        return {"forwarded": True, "response": response.json()}
    except Exception as exc:
        logger.error("Failed to forward events to %s: %s", url, exc)
        return {"forwarded": False, "error": str(exc)}
