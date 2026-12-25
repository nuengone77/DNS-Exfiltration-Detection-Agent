# CR-006: login, triage and audit messages of the dashboard API (contract section 5)

- Raised by: coordinator during V-6, 2026-12-22
- Status: APPROVED by the students 2026-12-22; docs/01_contract.md and contract/schemas/api.schema.json edited the same day.
- Reason: section 5 names these routes but does not say what is sent or returned. The dashboard (UI-2, UI-4) needs it.

## Proposed change

1. **Login.** `POST /auth/login` with `{"username": "...", "password": "..."}` answers 200
   `{"username": "...", "role": "analyst" | "admin"}` and sets the cookie `session` (HttpOnly, SameSite=Strict).
   - 401 `login_failed` for every wrong combination, without saying which part was wrong.
   - 429 `rate_limited` with `Retry-After` after 5 tries from one address, then 5 per minute.
   - A session ends after 30 minutes without use, after 8 hours, or when the password changes.
2. **Logout.** `POST /auth/logout` answers 200 `{"status": "ok"}`, also without a session.
3. **Triage.** `POST /api/v1/alerts/{alert_id}/triage` with `{"status": "...", "note": "..." | null}`. Both fields are
   required; `note` has at most 2000 characters and replaces the earlier note. The answer is the changed alert.
   Earlier notes stay in the audit log.
4. **Audit.** `GET /api/v1/audit` answers
   `{"entries": [{"id", "at_utc", "actor", "action", "detail"}], "next_cursor"}`. It also accepts `cursor`.
5. **`since`.** `summary`, `incidents` and `audit` use the last 24 hours if it is missing. `alerts` returns all.
6. **No model loaded.** If detection did not start, `model` in the summary is `null` and `GET /api/v1/model` answers
   503 `model_unavailable`. The schema did not allow `null` here before this change. The alternative, failing the whole summary, would hide that scoring is not working.
7. **Error codes:** 401 `not_logged_in`, 403 `admin_only`, 403 `wrong_origin` (request from another web page),
   404 `not_found`, 415 `json_required`.

Also for information: `configs/detection.yaml` has had `manifest_sha256` since V-4. Section 9 now lists it.

## Effect

- Roles affected: dashboard (UI-1, UI-2, UI-4, UI-6), server (done in V-6).
- Schema: new `login_request`, `login_response`, `logout_response`, `triage_request` and `audit` definitions; `summary.model` may be `null`.
