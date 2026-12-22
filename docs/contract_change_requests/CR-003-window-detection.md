# CR-003: window detection M2 (contract 6.1, 7.2, 9)

- Raised by: coordinator, 2026-12-22
- Status: APPROVED by the students 2026-12-22; docs/01_contract.md and contract/schemas/ edited the same day. For `window` alerts `source_process` is also null (the names are in `window.processes`).
- Reason: docs/M2_design.md adds a fixed rule over time windows. The contract has one `window_s`, no F signal, and an alert object that needs exactly one event.
- Proposed change:
  1. 7.2 window features: add `V` = sum of `sub_len` over distinct subs, and `F` = number of distinct subs with M1 score >= `t_med`. The existing list stays reserved and unused. M1 features and `FEATURE_SPEC_VERSION` do not change.
  2. 9 `configs/detection.yaml`: replace `window_s` (default 60) with `windows_s: [600, 3600]`; add `v_min`, `f_min`, `m2_high_enabled: false`, `max_names_per_window`, `max_names_per_agent`.
  3. 6.1 alert: add `kind`: `query` | `window`. For `window`, `event_id`, `qname`, `p_exfil` and `top_features` are null, and a `window` object is added: `{window_s, start_utc, volume, flagged, level, truncated, example_qnames[], processes[]}`. `scoring.scorer` gets the value `window_rule`; the model fields stay filled because F depends on the M1 model.
  4. 6.2 incident grouping: unchanged; window alerts join by `(agent_id, registered_domain)`.
- Roles affected: server (detection, storage, API), dashboard (alert view must accept a null `qname`), data_model (calibration), security_review.
