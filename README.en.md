# RouteOrigin Guard

[Português](README.md) | English

Offline routing-security gate for normalized BGP route-origin snapshots and prevalidated RPKI VRPs. It combines RFC 6811-style coverage/ASN/maxLength matching, independent exact-prefix routing contracts, freshness/skew validation and before/after regression analysis. It supports IPv4/IPv6, deterministic JSON, text and SARIF, and has no runtime dependencies.

**Experimental, not independently audited.** Not a relying party, RTR server, router, BGP path validator, live monitor or cryptographic ROA validator. A Valid origin does not prove a legitimate AS path. Completeness, provenance, timestamps and authorization of inputs are external trust requirements. Use a scoped VRP export containing every covering VRP (including AS0), not an incomplete sample; the 100,000-record limit is not intended for a full global dataset.

## Usage

Python >=3.11. Install locally with `python -m pip install .`. Run `routeorigin --version`.

```bash
routeorigin audit --policy examples/policy.json --snapshot examples/baseline.json --as-of 2026-12-03T11:00:00Z
routeorigin compare --policy examples/policy.json --baseline examples/baseline.json --snapshot examples/candidate.json --as-of 2026-12-03T11:00:00Z --format json
```

Use current trusted UTC for operational runs; the fixed timestamp is for synthetic fixtures. Baseline passes; candidate reports 11 findings across seven rules. Exit 0 = threshold passed; 1 = blocked; 2 = invalid or incomplete, must block. `--fail-on high` blocks high and critical; `none` is diagnostic only.

| Rule | Meaning |
|---|---|
| ROG001 | Invalid RPKI origin |
| ROG002 | Valid required but not achieved |
| ROG003 | Origin outside independent contract |
| ROG004 | Unlisted exact prefix when deny_unlisted is true |
| ROG005 | Required prefix lacks a compliant origin |
| ROG006 | New origin on previously observed prefix (compare) |
| ROG007 | Persistent route lost Valid status (compare) |

Contracts match exact prefixes. Required means at least one compliant allowed origin; Invalid never satisfies a required contract. Both snapshots must pass freshness and skew limits and baseline timestamps cannot exceed candidate timestamps. Compare flags new finding identities and transition rules, not unchanged risk; run audit for absolute compliance. JSON contains all candidate findings plus route-presence and before/after VRP results, including counterfactual results on absent routes. See [schema](docs/SCHEMA.md) and [threat model](docs/THREAT_MODEL.md).

## Testing and release

Run `python -m unittest discover -s tests -v`. CI is configured for nine OS/Python combinations and an exact-main-SHA gated release job with wheel/sdist and SHA-256 verification. Remote success and release availability must be checked in GitHub Actions. See [validation](docs/VALIDATION.md), [architecture](docs/ARCHITECTURE.md), [operations](docs/OPERATIONS.md), [security](SECURITY.md), [contributing](CONTRIBUTING.md) and [MIT license](LICENSE).
