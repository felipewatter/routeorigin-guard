# NOC operational runbook

1. Scope prefixes and approved origin ASNs from independent ownership/inventory records; review required prefixes and whether Valid is mandatory. Protect policy separately from candidate snapshot authors.
2. Collect RIB/route-origin pairs from authorized sources and VRPs from a trusted relying party. Normalize/deduplicate exact triples with reviewed converter; include every VRP covering each observed/contract prefix, including ancestors. Preserve evidence provenance separately. This project does not provide collector or conversion tooling.
3. Timestamp collection in UTC. Check maximum age/skew and use current trusted UTC as `--as-of`. Retain baseline only within permitted age. For reproducible simulations use explicit historical time and label simulation.
4. Run absolute audit and comparison. Exit 1 or 2 blocks change. Investigate ROG001/003/005 first, then impact, ROG006/007 and other findings. Validate findings with NOC and authoritative RPKI records. Don't relax policy or delete VRPs to make gate pass.
5. Store JSON in restricted evidence storage. SARIF can be used as an interchange artifact, not necessarily accepted by every code-scanning ingestion service. Never submit real network inventories in public issues.
6. Recollect and revalidate before actual changes. Gate is advisory; use reviewed change control, live monitoring and rollback procedures.
