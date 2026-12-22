# CR-001: handling non-ASCII bytes in qnames (contract 7.1)

- Raised by: data_model (DM-1), filed by the coordinator, 2026-12-07
- Status: accepted in principle by the students on 2026-12-07. The exact wording in docs/01_contract.md is still to be written and approved.
- Reason: 14.9% of tunnel/ queries (iodine) contain bytes outside printable ASCII. Contract 7.1 does not say how to normalize them. The agent (Windows event log) and the dataset loader (raw PCAP bytes) must produce the same string, or features differ between training and production.
- Proposed change: add a rule to 7.1: decode the qname bytes as latin-1, then escape every byte outside printable ASCII as `\xHH` before lowercasing; the escape characters count toward `other_ratio`. Before final wording, verify what Sysmon Event ID 22 shows for such names [ตรวจสอบ].
- Fields affected: 7.1 normalization; `feature_golden.json` needs a non-ASCII case.
- Roles affected: data_model (loader, features), agent (event parsing), server (feature build).
