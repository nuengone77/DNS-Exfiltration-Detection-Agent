"""P0 walking skeleton of the server (contract sections 3, 5, 6). NOT ready for the lab.

Works: token + HMAC over the raw body, body size limit, replay window, batch_seq and
duplicate rules, per-event validation, store before scoring, per-query alerts,
GET /api/v1/alerts and /v1/health.
Missing, for the server role (docs/04_server.md): rate limit (V-1), heartbeat (V-3),
M2 windows and scoring timeout (V-5), login and the other dashboard routes (V-6), audit
log (V-7), reading agents and settings from configs/server.yaml.

There is no login yet, so dashboard routes refuse everyone unless the caller of
create_app passes its own `require_analyst`. Only tests do that.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from common.schema import event_reject_reason, first_error, format_utc, parse_utc
from detection.engine import Detector
from server.store import Store

log = logging.getLogger("server")


@dataclass(frozen=True)
class AgentCredential:
    token_sha256: str
    hmac_key: bytes


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        self.status, self.code, self.message = status, code, message


def deny_everyone() -> None:
    raise ApiError(401, "not_logged_in", "Log in first.")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status)


def create_app(agents: Mapping[str, AgentCredential], detector: Detector, db_path: Path,
               require_analyst: Callable[[], None] = deny_everyone,
               now: Callable[[], datetime] = _now,
               max_body_bytes: int = 1024 * 1024, replay_window_s: int = 300) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    store = Store(db_path)

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, e: ApiError) -> JSONResponse:
        return _error(e.status, e.code, e.message)

    @app.exception_handler(HTTPException)
    async def _http_error(_: Request, e: HTTPException) -> JSONResponse:
        return _error(e.status_code, f"http_{e.status_code}", "Request refused.")

    @app.exception_handler(RequestValidationError)
    async def _bad_params(_: Request, __: RequestValidationError) -> JSONResponse:
        return _error(400, "bad_parameters", "Invalid query parameters.")

    @app.exception_handler(Exception)
    async def _crash(_: Request, __: Exception) -> JSONResponse:
        return _error(500, "internal_error", "Internal error.")

    async def read_body(request: Request) -> bytes:
        body = bytearray()
        async for chunk in request.stream():  # do not trust Content-Length
            body += chunk
            if len(body) > max_body_bytes:
                raise ApiError(413, "body_too_large", "Body is too large.")
        return bytes(body)

    def authenticate(authorization: str) -> tuple[str, AgentCredential]:
        token = authorization.removeprefix("Bearer ") if authorization.startswith("Bearer ") else ""
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        found = None
        for agent_id, credential in agents.items():  # no early exit
            if hmac.compare_digest(digest, credential.token_sha256):
                found = agent_id, credential
        if not token or found is None:
            raise ApiError(401, "unauthorized", "Authentication failed.")
        return found

    def ingest(agent_id: str, body: bytes) -> dict[str, Any]:
        try:
            batch = json.loads(body)
        except (ValueError, RecursionError):
            raise ApiError(400, "invalid_json", "Body is not valid JSON.") from None
        problem = first_error("batch", batch)
        if problem:
            raise ApiError(400, "schema_invalid", problem)
        if batch["agent_id"] != agent_id:
            raise ApiError(403, "agent_id_mismatch", "agent_id does not belong to this token.")
        received = now()
        try:
            sent = parse_utc(batch["ts_sent_utc"])
        except ValueError:
            raise ApiError(400, "schema_invalid", "ts_sent_utc: impossible date") from None
        if abs((received - sent).total_seconds()) > replay_window_s:
            raise ApiError(400, "stale_timestamp", "ts_sent_utc is outside the allowed window.")

        good, rejected = [], []
        for event in batch["events"]:
            reason = event_reject_reason(event, agent_id)
            if reason is None:
                good.append(event)
            else:
                event_id = event.get("event_id")
                known = isinstance(event_id, str) and len(event_id) == 36 and event_id.isascii()
                rejected.append({"event_id": event_id if known else None, "reason": reason})
        reply = {"batch_seq": batch["batch_seq"], "rejected": rejected}
        outcome, new = store.add_batch(agent_id, batch["batch_seq"],
                                       hashlib.sha256(body).hexdigest(), good)
        if outcome == "conflict":
            raise ApiError(409, "batch_seq_conflict", "batch_seq was already used or goes back.")
        if outcome == "accepted":
            # The events are already saved: a scoring failure must not lose them (A6).
            try:
                score(agent_id, new, received)
            except Exception:
                log.exception("scoring failed for batch %s of %s", batch["batch_seq"], agent_id)
        return {"status": outcome, **reply, "accepted": len(new),
                "duplicate_events": len(good) - len(new), "server_time_utc": format_utc(now())}

    def score(agent_id: str, events: list[dict[str, Any]], received: datetime) -> None:
        alerts = []
        for event, verdict in zip(events, detector.judge([e["dns"]["qname"] for e in events])):
            if verdict is None:
                continue
            process = event["process"]
            alerts.append({
                "kind": "query", "created_utc": format_utc(received), "severity": verdict.severity,
                "status": "new", "agent_id": agent_id, "event_id": event["event_id"],
                "qname": event["dns"]["qname"], "registered_domain": verdict.registered_domain,
                "p_exfil": verdict.p_exfil, "allowlisted": verdict.allowlisted,
                "top_features": verdict.top_features, "window": None, "scoring": detector.scoring,
                "source_process": process and {k: process[k] for k in ("pid", "guid", "name", "image_path")}
                | {"tags": []},
                "triage": {"by": None, "at": None, "note": None},
            })
        store.add_scores(agent_id, [e["event_id"] for e in events], alerts)

    @app.post("/v1/events")
    async def post_events(request: Request) -> dict[str, Any]:
        # Token first, so an unknown client cannot make the server buffer a body.
        agent_id, credential = authenticate(request.headers.get("authorization", ""))
        body = await read_body(request)
        expected = "sha256=" + hmac.new(credential.hmac_key, body, hashlib.sha256).hexdigest()
        given = request.headers.get("x-signature", "")
        if not hmac.compare_digest(expected.encode(), given.encode("utf-8")):
            raise ApiError(401, "unauthorized", "Authentication failed.")
        return await run_in_threadpool(ingest, agent_id, body)

    @app.get("/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/alerts", dependencies=[Depends(require_analyst)])
    def get_alerts(since: str | None = None, severity: str | None = None,
                   agent_id: str | None = None, registered_domain: str | None = None,
                   status: str | None = None, limit: int = Query(50, ge=1, le=200),
                   cursor: str | None = Query(None, pattern=r"^[0-9]{1,15}$")) -> dict[str, Any]:
        if since is not None:
            try:
                since = format_utc(parse_utc(since))
            except ValueError:
                raise ApiError(400, "bad_parameters", "Invalid query parameters.") from None
        filters = {"severity": severity, "agent_id": agent_id, "status": status,
                   "registered_domain": registered_domain}
        alerts, after = store.alerts(filters, since, limit, int(cursor) if cursor else None)
        return {"alerts": alerts, "next_cursor": after}

    return app
