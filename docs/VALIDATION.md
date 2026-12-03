# Validation — initial candidate

Local environment: Linux, Python 3.13.5. 76 unittest cases passed. Coverage.py branch-enabled combined coverage: 98% rounded (package implementation, including CLI entry point). The indexed classifier was compared to a naive covering/matching VRP oracle for 800 seeded route classifications across IPv4/IPv6. This is randomized testing, not formal verification. Other cases cover AS0, overlapping VRPs, exact and host/default prefixes, independent contracts, regression transitions, stale/future/skewed evidence, duplicates, invalid types, strict JSON, limits, symlinks and CLI behavior.

Baseline: 0 findings / exit 0. Candidate comparison: 11 findings / exit 1. Matrix CI and release publication remain unverified until executed remotely. No independent security audit.
