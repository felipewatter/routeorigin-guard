"""Local CLI; no network, configuration writes, or command execution."""
import argparse
import json
import sys
from . import __version__
from .model import InputError, load, parse_policy, parse_snapshot, timestamp
from .engine import report, sarif

class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "RouteOrigin Guard: invalid arguments; use --help\n")

def main(argv=None):
    p = Parser(prog="routeorigin", allow_abbrev=False, description="Offline RPKI and routing contract gate; normalized snapshots only")
    p.add_argument("--version", action="version", version=f"RouteOrigin Guard {__version__}")
    sub = p.add_subparsers(dest="mode", required=True, parser_class=Parser)
    for mode in ("audit", "compare"):
        c = sub.add_parser(mode, allow_abbrev=False)
        c.add_argument("--policy", required=True)
        c.add_argument("--snapshot", required=True)
        c.add_argument("--as-of", required=True)
        if mode == "compare": c.add_argument("--baseline", required=True)
        c.add_argument("--format", choices=("text", "json", "sarif"), default="text")
        c.add_argument("--fail-on", choices=("high", "critical", "none"), default="high")
    a = p.parse_args(argv)
    try:
        as_of = timestamp(a.as_of)
        policy = parse_policy(load(a.policy))
        candidate = parse_snapshot(load(a.snapshot), policy, as_of)
        baseline = parse_snapshot(load(a.baseline), policy, as_of) if a.mode == "compare" else None
        if baseline is not None and (baseline.routes_at > candidate.routes_at or baseline.vrps_at > candidate.vrps_at):
            raise InputError("baseline is newer than candidate")
        data = report(policy, candidate, a.fail_on, as_of, baseline)
        if a.format == "json": print(json.dumps(data, sort_keys=True, indent=2))
        elif a.format == "sarif": print(json.dumps(sarif(data), sort_keys=True, indent=2))
        else:
            print(f"RouteOrigin Guard {__version__} | {a.mode} | {data['gate']} | {data['finding_count']} findings")
            for f in data["findings"]:
                print(f"{f['rule']} [{f['severity']}] {f['prefix']} AS{f['origin'] if f['origin'] is not None else '-'} | {f['message']}")
        return 1 if data["gate"] == "blocked" else 0
    except InputError as exc:
        print(f"RouteOrigin Guard: {exc}", file=sys.stderr)
        return 2
    except (OSError, OverflowError, RecursionError):
        print("RouteOrigin Guard: incomplete analysis", file=sys.stderr)
        return 2
