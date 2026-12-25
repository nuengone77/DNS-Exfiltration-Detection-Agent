# CR-001: handling non-ASCII bytes in qnames (contract 7.1)

- Raised by: data_model (DM-1), filed by the coordinator, 2026-12-07
- Status: **approved in the revised form below on 2026-12-23**, built the same day (`common.domain.wire_name`, contract 7.1 step 0).
- Reason: 14.9% of tunnel/ queries (iodine) contain bytes outside printable ASCII. Contract 7.1 does not say how to normalize them. The agent (Windows event log) and the dataset loader (raw PCAP bytes) must produce the same string, or features differ between training and production.
- Proposed change: add a rule to 7.1: decode the qname bytes as latin-1, then escape every byte outside printable ASCII as `\xHH` before lowercasing; the escape characters count toward `other_ratio`. Before final wording, verify what Sysmon Event ID 22 shows for such names [ตรวจสอบ].
- Fields affected: 7.1 normalization; `feature_golden.json` needs a non-ASCII case.
- Roles affected: data_model (loader, features), agent (event parsing), server (feature build).

## Revised proposal, 2026-12-23 (approved)

**What was measured** (lab VMs, 2026-12-23, asked with Resolve-DnsName, one run):

| Name | Sysmon Event ID 22 | Bytes at the lab DNS server |
|---|---|---|
| Thai text | the Thai characters | their UTF-8 bytes |
| `caf` + e with accent | the character | its two UTF-8 bytes |
| U+0001 in the name | `_` instead | **no query arrived** |
| space in the name | the space | **no query arrived** |

So Sysmon shows text, and the wire carries the UTF-8 bytes of that text. The training data (`ml/datasets.py`) was read as
latin-1: **one character per byte on the wire, not escaped**. The frozen model has therefore never seen `\xHH`, and the
escape proposed above would make production differ from training.

**Proposed rule for 7.1, instead of the escape.** Before anything else, the server turns the name from the agent into one
character per byte: `qname.encode("utf-8").decode("latin-1")`. Then normalization goes on as today.

- Plain ASCII names do not change at all, so golden values, stored results and the frozen model stay valid.
- No length problem: a name on the wire has at most 253 bytes, while the escape made them up to four times longer.
- Where: one function in `common/`, called by the server for agent events only. The dataset loader already has bytes.
- Display: the dashboard keeps showing the name as the agent sent it. A registered domain that itself has non-ASCII
  characters is stored and shown in byte form, because it is what gets compared (allowlist, grouping).
- Not known: what Sysmon shows for bytes that are not valid UTF-8. Such names (iodine) are normally sent by programs that
  Sysmon does not see at all (L4 in docs/known_limitations.md).
