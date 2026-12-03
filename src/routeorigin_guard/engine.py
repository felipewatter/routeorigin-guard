"""Indexed ROV (RFC 6811 matching) and independent exact-prefix contracts."""
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from .model import iso, netkey

RULES = {
    "ROG001": ("critical", "Route is RPKI Invalid"),
    "ROG002": ("high", "Contract requires RPKI Valid"),
    "ROG003": ("critical", "Origin is outside the independent contract"),
    "ROG004": ("high", "Route prefix has no exact contract"),
    "ROG005": ("critical", "Required prefix has no compliant origin"),
    "ROG006": ("high", "An additional origin appeared for a previously observed prefix"),
    "ROG007": ("high", "Previously Valid observed route lost RPKI Valid status under changed VRPs"),
}
LEVEL = {"high": 1, "critical": 2}

class VRPIndex:
    def __init__(self, vrps):
        groups = defaultdict(lambda: defaultdict(list))
        for v in vrps:
            groups[netkey(v.prefix)][v.origin].append(v.max_length)
        self.groups = {key: (sum(map(len, origins.values())), {a: sorted(lengths) for a, lengths in origins.items()}) for key, origins in groups.items()}
        self.lengths = {family: sorted({key[2] for key in groups if key[0] == family}) for family in (4, 6)}

    def classify(self, route):
        net = route.prefix
        address = int(net.network_address)
        covers = matches = same_origin = 0
        for length in self.lengths[net.version]:
            if length > net.prefixlen:
                break
            shift = net.max_prefixlen - length
            key = (net.version, (address >> shift) << shift, length)
            group = self.groups.get(key)
            if group is not None:
                count, origins = group
                covers += count
                lengths = origins.get(route.origin, ())
                same_origin += len(lengths)
                matches += len(lengths) - bisect_left(lengths, net.prefixlen)
        state = "Valid" if matches else "Invalid" if covers else "NotFound"
        reason = "matched" if matches else "no-cover" if not covers else "max-length" if same_origin else "origin-mismatch"
        return {"state": state, "reason": reason, "covering_vrps": covers, "matching_vrps": matches}

def finding(rule, prefix, origin=None):
    severity, message = RULES[rule]
    identity = [rule, str(prefix), origin]
    return {"rule": rule, "severity": severity, "message": message, "prefix": str(prefix), "origin": origin,
            "fingerprint": sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()}

def evaluate(policy, snapshot, index=None):
    index = index or VRPIndex(snapshot.vrps)
    rows, findings = [], []
    compliant = set()
    for route in sorted(snapshot.routes, key=lambda r: r.key()):
        result = index.classify(route)
        prefix, origin = route.prefix, route.origin
        contract = policy.contracts.get(prefix)
        state = result["state"]
        rows.append({"prefix": str(prefix), "origin": origin, **result})
        if state == "Invalid":
            findings.append(finding("ROG001", prefix, origin))
        if contract is None:
            if policy.deny_unlisted:
                findings.append(finding("ROG004", prefix, origin))
            continue
        allowed = origin in contract.origins
        if not allowed:
            findings.append(finding("ROG003", prefix, origin))
        if contract.require_valid and state != "Valid":
            findings.append(finding("ROG002", prefix, origin))
        if allowed and state != "Invalid" and (not contract.require_valid or state == "Valid"):
            compliant.add(prefix)
    for prefix, contract in sorted(policy.contracts.items(), key=lambda p: netkey(p[0])):
        if contract.required and prefix not in compliant:
            findings.append(finding("ROG005", prefix))
    return rows, findings

def compare(policy, baseline, candidate):
    old_index, new_index = VRPIndex(baseline.vrps), VRPIndex(candidate.vrps)
    _, old_findings = evaluate(policy, baseline, old_index)
    rows, candidate_findings = evaluate(policy, candidate, new_index)
    prior = {f["fingerprint"] for f in old_findings}
    new = [f for f in candidate_findings if f["fingerprint"] not in prior]
    old_origins = defaultdict(set)
    for route in baseline.routes:
        old_origins[route.prefix].add(route.origin)
    impact = []
    for route in sorted(baseline.routes | candidate.routes, key=lambda r: r.key()):
        old_present, new_present = route in baseline.routes, route in candidate.routes
        old = old_index.classify(route)
        current = new_index.classify(route)
        if old_present != new_present or old != current:
            impact.append({"prefix": str(route.prefix), "origin": route.origin, "baseline_present": old_present,
                           "candidate_present": new_present, "baseline_vrp_result": old, "candidate_vrp_result": current})
        if new_present and not old_present and old_origins[route.prefix] and route.origin not in old_origins[route.prefix]:
            new.append(finding("ROG006", route.prefix, route.origin))
        if old_present and new_present and old["state"] == "Valid" and current["state"] != "Valid":
            new.append(finding("ROG007", route.prefix, route.origin))
    return rows, new, {"baseline_finding_count": len(old_findings), "candidate_finding_count": len(candidate_findings),
                       "candidate_findings": candidate_findings, "vrps_added": len(candidate.vrps - baseline.vrps),
                       "vrps_removed": len(baseline.vrps - candidate.vrps), "impact": impact}

def report(policy, candidate, threshold, as_of, baseline=None):
    if baseline is None:
        rows, findings = evaluate(policy, candidate)
        details = {}
    else:
        rows, findings, details = compare(policy, baseline, candidate)
        details.update(baseline_routes_at=iso(baseline.routes_at), baseline_vrps_at=iso(baseline.vrps_at))
    blocked = threshold != "none" and any(LEVEL[f["severity"]] >= LEVEL[threshold] for f in findings)
    return {"schema_version": 1, "mode": "compare" if baseline else "audit", "as_of": iso(as_of),
            "routes_at": iso(candidate.routes_at), "vrps_at": iso(candidate.vrps_at), "threshold": threshold,
            "gate": "blocked" if blocked else "passed", "finding_count": len(findings), "findings": findings,
            "routes": rows, **details}

def sarif(data):
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": "RouteOrigin Guard", "rules": [{"id": k, "shortDescription": {"text": v[1]}} for k, v in RULES.items()]}},
        "properties": {k: v for k, v in data.items() if k not in ("routes", "findings", "impact", "candidate_findings")},
        "results": [{"ruleId": f["rule"], "level": "error" if f["severity"] == "critical" else "warning", "message": {"text": f["message"]},
                     "partialFingerprints": {"routeorigin/v1": f["fingerprint"]}, "properties": {"prefix": f["prefix"], "origin": f["origin"]}} for f in data["findings"]]}]}
