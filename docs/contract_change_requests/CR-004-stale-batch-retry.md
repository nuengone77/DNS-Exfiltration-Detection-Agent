# CR-004: a batch that waits longer than the replay window can never be delivered (contract section 3)

- Raised by: coordinator during P0, 2026-12-22
- Status: APPROVED by the students 2026-12-22; docs/01_contract.md section 3 and the P0 server skeleton edited the same day. The agent side is still to be built (AG-4).
- Reason: section 3 says a re-sent batch must be byte-identical, and that `ts_sent_utc` (inside the body) must be within `replay_window_s` (300 s) of the server clock. If the server or network is down for more than 5 minutes, the waiting batch is always refused. Batches are sent in order, so the agent is stuck for good. This breaks S7 (server restart) and A3 (no event loss).
- Proposed change:
  1. The server refuses such a batch with HTTP 400 and code `stale_timestamp`.
  2. On `stale_timestamp` only, the agent re-signs the same events under the same `batch_seq` with a new `ts_sent_utc`.
  3. The server decides "same content" from the events, not from the whole body. Same `batch_seq` and same events = `duplicate`; same `batch_seq` and different events = 409, as now.
- Security effect: replay protection stays. A captured batch is still refused after 300 s, and before that it is a `duplicate`. Only the holder of the HMAC key can re-sign.
- Fields affected: none. Rules in section 3 only.
- Roles affected: agent (AG-4), server (V-1), devops (O-6, test S7), security_review.
- Clock error: if the re-signed batch is refused again, the agent logs it and keeps retrying with backoff. It never drops the events.
