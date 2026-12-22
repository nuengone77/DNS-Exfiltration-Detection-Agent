# CR-002: split grouping key for GraphTunnel (contract section 8 manifest example)

- Raised by: data_model (DM-1), filed by the coordinator, 2026-12-07
- Status: accepted by the students on 2026-12-07; contract text not yet edited
- Reason: every tunnel capture in the dataset uses the single registered domain ggy666.tk, so `split.group_key = "registered_domain"` would put all attacks into one split.
- Proposed change: the manifest example in docs/01_contract.md (line ~270) becomes `"split": {"group_key": {"positive": "tool_family", "negative": "registered_domain"}, ...}`; add a note to 7.2 that positives are grouped by tool family for this dataset.
- Roles affected: data_model (split, manifest), security_review (leakage checks).
