# Threat model

Trusted: independently reviewed policy, as-of clock, normalized evidence provenance/completeness, host and release artifact. Untrusted: JSON structure and candidate changes. Inputs are not authenticated by this application. Use relying-party RPKI software and reviewed collection/conversion pipeline.

| Threat | Control | Residual risk |
|---|---|---|
| Malformed JSON / duplicate keys / hostile types | strict field and type validation, bounded reads | not a multi-tenant parser service |
| Stale or inconsistent collection | age, future, skew and baseline-order checks | attacker can falsify timestamps; caller must trust source |
| Partial VRPs / RIBs | empty VRP refusal, required exact prefix check | partial snapshots may produce false results; all covering records required |
| Overly permissive ROA or hijacked origin | ROV plus independent origin contracts | Valid does not validate path; allowed ASN impersonation is not detected |
| Hidden regression | absolute audit + new identities + transition rules + impact | unchanged findings excluded from compare gate; evaluate audit too |
| Resource exhaustion | 16 MiB, bounded records and indexed ancestor queries | process memory/time still finite; local operator only |
| Path/terminal injection | canonical IP/ASN, generic errors, final symlink refusal | no sandbox; operator controls input path |
| Pipeline supply chain | SHA-pinned actions, read-only test permissions, publish only after CI and exact main check | trusted GitHub/admin/build dependencies; no independent audit |

Non-goals: BGP session monitoring, AS_PATH/AS_SET parsing, BGPsec, ASPA, cryptographic ROA validation, RTR, IRR verification, automatic filtering, proof of prefix ownership, route leak detection. Never publish private topology or credentials in issue reports.
