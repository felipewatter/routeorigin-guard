# Normalized schema v1

Each file: strict UTF-8 JSON, <=16 MiB, no duplicate keys, floats, NaN, Infinity, unknown keys, or bool-as-int. All fields required. Canonical CIDRs (lowercase compressed IPv6, no host bits or scoped addresses); ASN integer 1..4294967295 for routes/contracts, 0..4294967295 for VRPs. No inference about reserved ASNs beyond rejecting route AS0. UTC timestamp exactly YYYY-MM-DDTHH:MM:SSZ (no leap seconds/fractions/offsets).

## Policy

- `schema_version`: integer 1.
- `max_age_seconds`: 1..604800; both collection timestamps must be <= as_of and not older than this limit.
- `max_skew_seconds`: 0..max_age_seconds; absolute difference between route and VRP timestamps.
- `deny_unlisted`: boolean.
- `contracts`: 1..10000 objects: `prefix`, `allowed_origins` (1..32 unique ASNs), `required` and `require_valid` (booleans). Prefix unique.

## Snapshot

- `schema_version`: integer 1; `routes_at`, `vrps_at`: timestamps.
- `routes`: 0..10000 distinct `{prefix,origin}` pairs. Multiple origins for one prefix allowed.
- `vrps`: 1..100000 distinct `{prefix,max_length,origin}` triples. max_length between prefix length and family width inclusive. Include all covering VRPs, not just exact ones. VRP AS0 allowed. Empty dataset rejected.
- Compare: both snapshots must meet same freshness policy/as_of; each baseline timestamp <= corresponding candidate timestamp. File paths local, final symlinks refused; not a filesystem sandbox.

## Outputs

JSON: schema_version, mode, as_of, routes_at, vrps_at, threshold, gate, finding_count, findings, routes. Each route contains prefix/origin/state/reason/covering_vrps/matching_vrps. Findings include rule/severity/message/prefix/origin (null for missing compliant prefix)/fingerprint. Fingerprint hashes compact JSON array [rule,prefix,origin]. Compare adds baseline timestamps/count, candidate count/all findings, added/removed VRP counts and impact. Each impact item has route pair, baseline_present/candidate_present and both VRP classification results. SARIF has rules and findings, properties, no fabricated source locations. Output may contain sensitive network identifiers; store appropriately.
