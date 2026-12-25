# CR-005: heartbeat reply, and what gap_events means (contract sections 3, 4 and 5)

- Raised by: coordinator during V-3, 2026-12-22
- Status: APPROVED by the students 2026-12-22; docs/01_contract.md and contract/schemas/api.schema.json edited the same day. The optional `clock_offset_ms` was not added.
- Reason: building V-3 showed three things the contract does not say.

## Proposed change

1. **Heartbeat reply (section 4).** The contract gives none.
   `POST /v1/heartbeat` answers 200 with `{"status": "accepted" | "duplicate", "server_time_utc": "..."}`.
   Errors are the same as for `POST /v1/events`, except that 409 is never used.
   - `ts_utc` must be within `replay_window_s` of the server clock, or the answer is 400 `stale_timestamp`.
   - A heartbeat that is not newer than the last one is a `duplicate` and does not count as a sign of life. Otherwise
     someone who recorded a heartbeat could send it again and hide a silent agent for up to 5 minutes.
   - Heartbeats and batches have separate rate allowances, so a busy agent does not look silent.
2. **`seq` and the pre-filter (sections 1 and 2).** The server finds lost events from missing `seq` numbers. In
   `prefilter` mode the agent does not send dropped events. The agent must give `seq` only to events it will send,
   or every filtered event will look lost.
3. **`gap_events` in `GET /api/v1/agents` (section 5).** Two counts exist: the one the agent reports, and the numbers the
   server never received. They overlap, so adding them would count an event twice. The server shows the larger one.

Optional: add `clock_offset_ms` to `GET /api/v1/agents`, so the dashboard can show a clock difference. The server already
stores it with every heartbeat.

## Effect

- Roles affected: agent (AG-2, AG-5), server (V-3), dashboard (UI-3).
- Schema: a new `heartbeat_response` in `contract/schemas/api.schema.json`; `clock_offset_ms` only if the option is taken.
- The server already works as in points 1 and 3. Point 2 is for the agent (AG-2).
