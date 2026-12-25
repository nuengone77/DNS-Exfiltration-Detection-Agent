"""The server (contract sections 3 to 6). Stages V-1 to V-7 are done; NOT ready for the lab.

Works: token + HMAC over the raw body, body size and rate limits, replay window, batch_seq and
duplicate rules, per-event validation, store before scoring, query and window alerts
(server/scoring.py), heartbeats and silent agents, login (server/accounts.py) and the
dashboard routes.
Audit log: starts and changed settings, every batch and its result, refused requests, agents
going silent, scoring problems, logins and triage. The pages in dashboard/static/ are served
without a login: they hold no data.
The rate limit is per registered agent. Requests without a valid token are refused before their
body is read, but are not counted; slow or idle connections are not limited.

Every /api/v1 route needs a session cookie. The lab uses plain HTTP, so passwords and cookies can
be read by anyone who can listen on the lab network (decision D7 is still open).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import math
import mimetypes
import sqlite3
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from common.schema import event_reject_reason, first_error, format_utc, parse_utc
from detection.engine import Detector
from server.accounts import LIFETIME, Accounts, User
from server.config import ROOT, AgentCredential
from server.ratelimit import RateLimiter
from server.refusals import RefusalCounter
from server.scoring import ScoringWorker
from server.store import MAX_SEQ, Store

log = logging.getLogger("server")
COOKIE = "session"
STATIC = ROOT / "dashboard" / "static"
mimetypes.add_type("text/javascript", ".js")  # Windows may say text/plain, which browsers then refuse to run
STATUSES = ("new", "ack", "false_positive", "true_positive")
MAX_NOTE = 2000
MAX_FORM_BYTES = 16 * 1024
SUMMARY_BUCKETS = 96
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_HEADERS = [(b"content-security-policy", b"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
            (b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer"),
            (b"cache-control", b"no-store")]
Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[str | None, Query(pattern=r"^[0-9]{1,15}$")]
CLOCK_WARNING_S = 5  # log a warning when an agent's clock differs by more than this


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict[str, str] | None = None) -> None:
        self.status, self.code, self.message, self.headers = status, code, message, headers


class SafeHeaders:
    """Adds the browser security headers to every reply."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        async def add_headers(message: Any) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), *_HEADERS]
            await send(message)
        await self.app(scope, receive, add_headers if scope["type"] == "http" else send)


def bucket_seconds(span_s: float) -> int:
    """A round bucket size that gives at most SUMMARY_BUCKETS + 1 buckets."""
    for size in (60, 300, 900, 3600, 6 * 3600, 86400):
        if span_s <= size * SUMMARY_BUCKETS:
            return size
    return 86400 * math.ceil(span_s / 86400 / SUMMARY_BUCKETS)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _refuse_constant(_: str) -> None:
    raise ValueError("NaN and Infinity are not JSON")


def _is_text(value: str) -> bool:
    try:  # a lone surrogate is valid JSON but cannot be stored or sent as UTF-8
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _batch_seq(body: bytes) -> dict[str, int]:
    """The number of a refused batch, if it can be read."""
    try:
        seq = json.loads(body).get("batch_seq")
    except (ValueError, RecursionError, AttributeError):
        return {}
    return {"batch_seq": seq} if type(seq) is int and 1 <= seq <= MAX_SEQ else {}


def _error(status: int, code: str, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status, headers)


def create_app(agents: Mapping[str, AgentCredential], detector: Detector | None, db_path: Path,
               now: Callable[[], datetime] = _now,
               max_body_bytes: int = 1024 * 1024, replay_window_s: int = 300,
               requests_per_s: float = 5, burst: int = 20,
               agent_silent_after_s: int = 120, scoring_timeout_s: float = 10, scoring_retry_s: float = 1,
               not_started: str = "detection is not started",
               settings: Mapping[str, Any] | None = None) -> FastAPI:
    """detector None = save events without scoring them, for the reason in `not_started`.

    settings: what the audit log should say about the server config; it must hold no secrets.
    """
    started = now()
    store = Store(db_path, agents, format_utc(started), detector.incident_gap_s if detector else 120)
    accounts = Accounts(store)
    if not store.accounts():
        log.warning("no dashboard account exists: create one with python -m server.accounts add")
    limiter = RateLimiter(requests_per_s, burst)
    login_limiter = RateLimiter(1 / 12, 5)  # per client address: 5 tries, then 5 per minute
    scoring = ScoringWorker(store, detector, now, scoring_timeout_s, scoring_retry_s, not_started)
    refusals = RefusalCounter()
    changed = store.note_start(format_utc(started), {
        **(settings or {}), "agents": {a: c.fingerprint for a, c in agents.items()},
        "allowlist_sha256": detector.allowlist_sha256 if detector else None,
        **{k: detector.scoring[k] if detector else None
           for k in ("model_id", "model_sha256", "detection_config_sha256", "engine_version")}})
    if changed:
        log.warning("settings changed since the last start: %s", ", ".join(changed))
    if detector is not None:
        store.audit(format_utc(started), "detection_started", {
            **{k: v for k, v in detector.scoring.items() if k != "scorer"},
            "allowlist_sha256": detector.allowlist_sha256})

    def is_silent(last_heartbeat_utc: str | None, moment: datetime) -> bool:
        return (last_heartbeat_utc is None
                or (moment - parse_utc(last_heartbeat_utc)).total_seconds() > agent_silent_after_s)

    def note_silent_agents() -> None:
        moment = now()
        if (moment - started).total_seconds() <= agent_silent_after_s:
            return  # just started: agents had no chance to report while the server was off
        for agent_id in agents:
            last = store.last_heartbeat_utc(agent_id)
            if is_silent(last, moment) and store.note_silent(agent_id, last, format_utc(moment)):
                log.warning("agent %s is silent, last heartbeat: %s", agent_id, last or "never")

    def write_refusals() -> None:
        rows = refusals.take()
        if rows:
            store.audit_many(format_utc(now()), rows)

    async def repeat(check: Callable[[], None], every_s: float) -> None:
        while True:
            await asyncio.sleep(every_s)
            try:
                await run_in_threadpool(check)
            except Exception as e:  # keep watching
                log.error("%s failed: %s", check.__name__, type(e).__name__)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        scoring.start()
        tasks = [asyncio.create_task(repeat(note_silent_agents, min(10, agent_silent_after_s / 4))),
                 asyncio.create_task(repeat(write_refusals, 60)),
                 asyncio.create_task(repeat(scoring.check, min(1, scoring_timeout_s / 2)))]
        yield
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await run_in_threadpool(scoring.stop)
        await run_in_threadpool(write_refusals)
        await run_in_threadpool(store.audit, format_utc(now()), "server_stopped", {})

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(SafeHeaders)
    app.state.note_silent_agents = note_silent_agents
    app.state.scoring = scoring
    app.state.accounts = accounts
    app.state.write_refusals = write_refusals
    app.state.now = now

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, e: ApiError) -> JSONResponse:
        return _error(e.status, e.code, e.message, e.headers)

    @app.exception_handler(sqlite3.Error)
    async def _no_storage(_: Request, e: sqlite3.Error) -> JSONResponse:
        log.error("database error: %s", type(e).__name__)
        return _error(503, "storage_unavailable", "Try again later.")

    @app.exception_handler(HTTPException)
    async def _http_error(_: Request, e: HTTPException) -> JSONResponse:
        return _error(e.status_code, f"http_{e.status_code}", "Request refused.")

    @app.exception_handler(RequestValidationError)
    async def _bad_params(_: Request, __: RequestValidationError) -> JSONResponse:
        return _error(400, "bad_parameters", "Invalid query parameters.")

    @app.exception_handler(Exception)
    async def _crash(_: Request, __: Exception) -> JSONResponse:
        return _error(500, "internal_error", "Internal error.")

    async def read_body(request: Request, limit: int = max_body_bytes) -> bytes:
        body = bytearray()
        async for chunk in request.stream():  # do not trust Content-Length
            body += chunk
            if len(body) > limit:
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

    def open_message(kind: str, time_field: str, agent_id: str,
                     body: bytes) -> tuple[dict[str, Any], datetime, float]:
        """(message, server time, agent clock minus server clock in seconds) of a verified body."""
        try:
            message = json.loads(body, parse_constant=_refuse_constant)
        except (ValueError, RecursionError):
            raise ApiError(400, "invalid_json", "Body is not valid JSON.") from None
        problem = first_error(kind, message)
        if problem:
            raise ApiError(400, "schema_invalid", problem)
        if message["agent_id"] != agent_id:
            raise ApiError(403, "agent_id_mismatch", "agent_id does not belong to this token.")
        received = now()
        try:
            offset = (parse_utc(message[time_field]) - received).total_seconds()
        except ValueError:
            raise ApiError(400, "schema_invalid", f"{time_field}: impossible date") from None
        if abs(offset) > replay_window_s:
            # Expected for a batch that waited. For a heartbeat it means the clocks disagree.
            log.warning("%s from %s refused: its time is %+.0f s from the server's", kind, agent_id, offset)
            raise ApiError(400, "stale_timestamp", f"{time_field} is outside the allowed window.")
        return message, received, offset

    def heartbeat(agent_id: str, body: bytes) -> dict[str, Any]:
        message, received, offset = open_message("heartbeat", "ts_utc", agent_id, body)
        if not _is_text(message["agent_version"]):
            raise ApiError(400, "schema_invalid", "agent_version: not valid text")
        if abs(offset) > CLOCK_WARNING_S:
            log.warning("clock of %s differs from the server by %+.1f s", agent_id, offset)
        new = store.add_heartbeat(agent_id, message, round(offset * 1000), format_utc(received))
        return {"status": "accepted" if new else "duplicate", "server_time_utc": format_utc(now())}

    def ingest(agent_id: str, body: bytes) -> dict[str, Any]:
        batch, received, _ = open_message("batch", "ts_sent_utc", agent_id, body)
        good, rejected, refused = [], [], []
        for position, event in enumerate(batch["events"]):
            reason = event_reject_reason(event, agent_id)
            if reason is None:
                good.append(event)
            else:
                event_id = event.get("event_id")
                known = isinstance(event_id, str) and len(event_id) == 36 and event_id.isascii()
                rejected.append({"event_id": event_id if known else None, "reason": reason})
                refused.append((position, event.get("seq"), reason))
        reply = {"batch_seq": batch["batch_seq"], "rejected": rejected}
        # Events only: a re-signed batch has a new ts_sent_utc but is the same batch (CR-004).
        content = json.dumps(batch["events"], sort_keys=True, separators=(",", ":")).encode()
        outcome, new = store.add_batch(agent_id, batch["batch_seq"],
                                       hashlib.sha256(content).hexdigest(), batch["ts_sent_utc"],
                                       format_utc(received), good, refused)
        if outcome == "conflict":
            raise ApiError(409, "batch_seq_conflict", "batch_seq was already used or goes back.")
        if outcome == "accepted":
            scoring.wake()  # the events are saved; the reply does not wait for the model (A6)
        return {"status": outcome, **reply, "accepted": len(new),
                "duplicate_events": len(good) - len(new), "server_time_utc": format_utc(now())}

    def client_address(request: Request) -> str | None:
        return request.client.host if request.client else None

    async def receive(request: Request, handler: Callable[[str, bytes], dict[str, Any]],
                      allowance: str) -> dict[str, Any]:
        agent_id = None
        try:
            # Token first, so an unknown client cannot make the server buffer a body.
            agent_id, credential = authenticate(request.headers.get("authorization", ""))
            wait = limiter.retry_after(f"{allowance}/{agent_id}")
            if wait:
                raise ApiError(429, "rate_limited", "Too many requests.", {"Retry-After": str(wait)})
            body = await read_body(request)
            expected = "sha256=" + hmac.new(credential.hmac_key, body, hashlib.sha256).hexdigest()
            given = request.headers.get("x-signature", "")
            if not hmac.compare_digest(expected.encode(), given.encode("utf-8")):
                raise ApiError(401, "bad_signature", "Authentication failed.")
        except ApiError as e:
            refusals.add(f"{allowance}_refused", agent_id, client_address(request), e.code, format_utc(now()))
            if e.code == "bad_signature":  # the audit log says which part was wrong, the reply does not
                e.code = "unauthorized"
            raise

        def handle() -> dict[str, Any]:
            try:
                return handler(agent_id, body)
            except ApiError as e:  # signed by the agent, so the rate limit bounds these rows
                store.audit(format_utc(now()), f"{allowance}_refused",
                            {"agent_id": agent_id, "reason": e.code, **_batch_seq(body)}, f"agent:{agent_id}")
                raise
        return await run_in_threadpool(handle)

    @app.post("/v1/events")
    async def post_events(request: Request) -> dict[str, Any]:
        return await receive(request, ingest, "batch")

    @app.post("/v1/heartbeat")
    async def post_heartbeat(request: Request) -> dict[str, Any]:
        # Own allowance, so sending many batches cannot make an agent look silent.
        return await receive(request, heartbeat, "heartbeat")

    @app.get("/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    def same_origin(request: Request) -> None:
        """Another web page must not be able to act with the analyst's cookie."""
        origin = request.headers.get("origin")
        if origin is not None and origin != f"{request.url.scheme}://{request.headers.get('host', '')}":
            raise ApiError(403, "wrong_origin", "Request refused.")

    async def read_form(request: Request, fields: set[str]) -> dict[str, Any]:
        """A JSON object with exactly these fields."""
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise ApiError(415, "json_required", "Send application/json.")
        try:
            form = json.loads(await read_body(request, MAX_FORM_BYTES), parse_constant=_refuse_constant)
        except (ValueError, RecursionError):
            raise ApiError(400, "invalid_json", "Body is not valid JSON.") from None
        if not isinstance(form, dict) or form.keys() != fields:
            raise ApiError(400, "schema_invalid", f"Send exactly these fields: {', '.join(sorted(fields))}.")
        return form

    def logged_in(request: Request) -> User:
        user = accounts.user(request.cookies.get(COOKIE, ""), now())
        if user is None:
            raise ApiError(401, "not_logged_in", "Log in first.")
        return user

    def admin(user: User = Depends(logged_in)) -> User:
        if user.role != "admin":
            raise ApiError(403, "admin_only", "This needs the admin role.")
        return user

    def start_time(since: str | None) -> str:
        """`since` checked, or 24 hours ago."""
        if since is None:
            return format_utc(now() - timedelta(days=1))
        try:
            return format_utc(parse_utc(since))
        except ValueError:
            raise ApiError(400, "bad_parameters", "Invalid query parameters.") from None

    def alert_number(alert_id: str) -> int:
        digits = alert_id.removeprefix("a-")
        number = int(digits) if digits.isascii() and digits.isdigit() and len(digits) <= 15 else 0
        if alert_id != f"a-{number:06d}":
            raise ApiError(404, "not_found", "No such alert.")
        return number

    @app.post("/auth/login", dependencies=[Depends(same_origin)])
    async def login(request: Request, response: Response) -> dict[str, str]:
        wait = login_limiter.retry_after(client_address(request) or "")
        if wait:
            refusals.add("login_refused", None, client_address(request), "rate_limited", format_utc(now()))
            raise ApiError(429, "rate_limited", "Too many login attempts.", {"Retry-After": str(wait)})
        form = await read_form(request, {"username", "password"})
        if not all(isinstance(v, str) for v in form.values()):
            raise ApiError(400, "schema_invalid", "username and password must be text.")
        opened = await run_in_threadpool(accounts.login, form["username"], form["password"], now())
        if opened is None:
            raise ApiError(401, "login_failed", "Wrong username or password.")
        token, user = opened
        response.set_cookie(COOKIE, token, max_age=int(LIFETIME.total_seconds()), httponly=True, samesite="strict",
                            secure=request.url.scheme == "https")
        return {"username": user.username, "role": user.role}

    @app.post("/auth/logout", dependencies=[Depends(same_origin)])
    def logout(request: Request, response: Response) -> dict[str, str]:
        accounts.logout(request.cookies.get(COOKIE, ""), now())
        response.delete_cookie(COOKIE, httponly=True, samesite="strict")
        return {"status": "ok"}

    @app.get("/api/v1/summary", dependencies=[Depends(logged_in)])
    def get_summary(since: str | None = None) -> dict[str, Any]:
        since, moment = start_time(since), now()
        first = max((parse_utc(since) - _EPOCH).total_seconds(), 0)
        last = (moment - _EPOCH).total_seconds()
        size = bucket_seconds(last - first)
        events, counted = store.counts(since, size)
        buckets = {n: dict.fromkeys(("HIGH", "MEDIUM", "INFO"), 0)
                   for n in range(int(first // size), int(last // size) + 1)}
        total = dict.fromkeys(("HIGH", "MEDIUM", "INFO"), 0)
        for n, severity, alerts in counted:
            total[severity] += alerts
            if n in buckets:  # not if the server clock was set back
                buckets[n][severity] += alerts
        silent = sum(is_silent(store.last_heartbeat_utc(a), moment) for a in agents)
        return {
            "since": since, "server_time_utc": format_utc(moment), "alerts_by_severity": total,
            "alerts_over_time": [{"start_utc": format_utc(_EPOCH + timedelta(seconds=n * size)), **b}
                                 for n, b in buckets.items()],
            "events": events, "agents_online": len(agents) - silent, "agents_silent": silent,
            "scoring_available": scoring.problem is None,
            # null when detection did not start (CR-006)
            "model": {k: detector.info[k] for k in ("model_id", "model_sha256", "created_utc")} if detector else None,
        }

    @app.get("/api/v1/alerts", dependencies=[Depends(logged_in)])
    def get_alerts(since: str | None = None, severity: Literal["HIGH", "MEDIUM", "INFO"] | None = None,
                   agent_id: str | None = None, registered_domain: str | None = None,
                   status: Literal["new", "ack", "false_positive", "true_positive"] | None = None,
                   limit: Limit = 50, cursor: Cursor = None) -> dict[str, Any]:
        filters = {"severity": severity, "agent_id": agent_id, "status": status,
                   "registered_domain": registered_domain}
        alerts, after = store.alerts(filters, start_time(since) if since is not None else None, limit,
                                     int(cursor) if cursor else None)
        return {"alerts": alerts, "next_cursor": after}

    @app.get("/api/v1/alerts/{alert_id}", dependencies=[Depends(logged_in)])
    def get_alert(alert_id: str) -> dict[str, Any]:
        detail = store.alert_detail(alert_number(alert_id))
        if detail is None:
            raise ApiError(404, "not_found", "No such alert.")
        return detail

    @app.post("/api/v1/alerts/{alert_id}/triage", dependencies=[Depends(same_origin)])
    async def triage(request: Request, alert_id: str, user: User = Depends(logged_in)) -> dict[str, Any]:
        number = alert_number(alert_id)
        form = await read_form(request, {"status", "note"})
        status, note = form["status"], form["note"]
        if status not in STATUSES:
            raise ApiError(400, "schema_invalid", f"status must be one of: {', '.join(STATUSES)}.")
        if note is not None and (not isinstance(note, str) or len(note) > MAX_NOTE or not _is_text(note)):
            raise ApiError(400, "schema_invalid", f"note must be null or text of at most {MAX_NOTE} characters.")
        alert = await run_in_threadpool(store.triage, number, user.username, status, note, format_utc(now()))
        if alert is None:
            raise ApiError(404, "not_found", "No such alert.")
        return alert

    @app.get("/api/v1/incidents", dependencies=[Depends(logged_in)])
    def get_incidents(since: str | None = None, limit: Limit = 50, cursor: Cursor = None) -> dict[str, Any]:
        incidents, after = store.incidents(start_time(since), limit, int(cursor) if cursor else None)
        return {"incidents": incidents, "next_cursor": after}

    @app.get("/api/v1/model", dependencies=[Depends(logged_in)])
    def get_model() -> dict[str, Any]:
        if detector is None:
            raise ApiError(503, "model_unavailable", "Detection is not started. See the server log.")
        return detector.info

    @app.get("/api/v1/audit", dependencies=[Depends(admin)])
    def get_audit(since: str | None = None, limit: Limit = 50, cursor: Cursor = None) -> dict[str, Any]:
        entries, after = store.audit_rows(start_time(since), limit, int(cursor) if cursor else None)
        return {"entries": entries, "next_cursor": after}

    @app.get("/api/v1/agents", dependencies=[Depends(logged_in)])
    def get_agents() -> dict[str, Any]:
        moment, result = now(), []
        for agent_id in sorted(agents):
            last, beat, missing = store.agent_state(agent_id)
            shown = {k: beat[k] if beat else None
                     for k in ("agent_version", "forward_mode", "spool_bytes", "events_dropped", "prefilter_dropped")}
            # The agent's own count and the numbers the server never received overlap, so they are
            # not added: the larger one is shown (CR-005).
            gap = max(beat["gap_events"], missing) if beat else (missing or None)
            result.append({"agent_id": agent_id, "silent": is_silent(last, moment),
                           "last_heartbeat_utc": last, "gap_events": gap, **shown})
        return {"agents": result}

    if STATIC.is_dir():
        app.mount("/", StaticFiles(directory=STATIC, html=True))  # last, so it cannot hide a route
    return app
