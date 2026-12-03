"""Strict input boundary for local, normalized evidence. No trust-anchor validation."""
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import ipaddress
import json
import os
import re
import stat

MAX_BYTES = 16 * 1024 * 1024
MAX_VRPS = 100_000
MAX_ROUTES = 10_000
MAX_CONTRACTS = 10_000
MAX_ORIGINS = 32
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

class InputError(ValueError):
    """Incomplete or invalid analysis; never approval."""

def need(condition, message):
    if not condition:
        raise InputError(message)

def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def bad_number(_):
    raise InputError("non-integer JSON number")

def load(path):
    try:
        need(stat.S_ISREG(os.lstat(path).st_mode), "input must be a regular non-symlink file")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as file:
            need(stat.S_ISREG(os.fstat(file.fileno()).st_mode), "input must be regular")
            raw = file.read(MAX_BYTES + 1)
        need(len(raw) <= MAX_BYTES, "input exceeds size limit")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_float=bad_number, parse_constant=bad_number)
    except InputError:
        raise
    except (OSError, ValueError, RecursionError, UnicodeError):
        raise InputError("cannot read strict UTF-8 JSON") from None

def obj(value, keys):
    need(type(value) is dict and set(value) == set(keys), "invalid object fields")
    return value

def array(value, maximum, minimum=0):
    need(type(value) is list and minimum <= len(value) <= maximum, "invalid array size")
    return value

def integer(value, minimum, maximum):
    need(type(value) is int and minimum <= value <= maximum, "invalid bounded integer")
    return value

def boolean(value):
    need(type(value) is bool, "expected boolean")
    return value

def timestamp(value):
    need(type(value) is str and STAMP.fullmatch(value) is not None, "expected UTC timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise InputError("invalid UTC timestamp") from None

def iso(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")

def network(value):
    need(type(value) is str and len(value) <= 43 and "/" in value and "%" not in value, "invalid CIDR")
    try:
        result = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise InputError("invalid CIDR") from None
    need(str(result) == value, "CIDR must be canonical")
    return result

def asn(value, allow_zero=False):
    number = integer(value, 0 if allow_zero else 1, 4294967295)
    # AS_TRANS and private ASNs may appear in curated inventories; no special-AS
    # policy is inferred. AS0 is not a usable route origin.
    return number

def netkey(net):
    return net.version, int(net.network_address), net.prefixlen

@dataclass(frozen=True)
class Route:
    prefix: object
    origin: int
    def key(self): return (*netkey(self.prefix), self.origin)

@dataclass(frozen=True)
class VRP:
    prefix: object
    max_length: int
    origin: int
    def key(self): return (*netkey(self.prefix), self.origin, self.max_length)

@dataclass(frozen=True)
class Contract:
    prefix: object
    origins: frozenset
    required: bool
    require_valid: bool

@dataclass(frozen=True)
class Policy:
    max_age_seconds: int
    max_skew_seconds: int
    deny_unlisted: bool
    contracts: dict

@dataclass(frozen=True)
class Snapshot:
    routes_at: datetime
    vrps_at: datetime
    routes: frozenset
    vrps: frozenset

def unique(items):
    result = frozenset(items)
    need(len(result) == len(items), "duplicate record")
    return result

def parse_policy(data):
    obj(data, ("schema_version", "max_age_seconds", "max_skew_seconds", "deny_unlisted", "contracts"))
    integer(data["schema_version"], 1, 1)
    age = integer(data["max_age_seconds"], 1, 604800)
    skew = integer(data["max_skew_seconds"], 0, age)
    contracts = {}
    for row in array(data["contracts"], MAX_CONTRACTS, 1):
        obj(row, ("prefix", "allowed_origins", "required", "require_valid"))
        prefix = network(row["prefix"])
        need(prefix not in contracts, "duplicate contract prefix")
        origins = unique([asn(a) for a in array(row["allowed_origins"], MAX_ORIGINS, 1)])
        contracts[prefix] = Contract(prefix, origins, boolean(row["required"]), boolean(row["require_valid"]))
    return Policy(age, skew, boolean(data["deny_unlisted"]), contracts)

def parse_snapshot(data, policy, as_of):
    obj(data, ("schema_version", "routes_at", "vrps_at", "routes", "vrps"))
    integer(data["schema_version"], 1, 1)
    routes_at, vrps_at = timestamp(data["routes_at"]), timestamp(data["vrps_at"])
    for t in (routes_at, vrps_at):
        need(t <= as_of and as_of - t <= timedelta(seconds=policy.max_age_seconds), "snapshot is stale or future-dated")
    need(abs(routes_at - vrps_at) <= timedelta(seconds=policy.max_skew_seconds), "snapshot timestamps exceed allowed skew")
    routes = []
    for row in array(data["routes"], MAX_ROUTES):
        obj(row, ("prefix", "origin"))
        routes.append(Route(network(row["prefix"]), asn(row["origin"])))
    vrps = []
    # An empty VRP dataset is refused: absent validation evidence must not
    # masquerade as an ordinary NotFound result for every route.
    for row in array(data["vrps"], MAX_VRPS, 1):
        obj(row, ("prefix", "max_length", "origin"))
        prefix = network(row["prefix"])
        vrps.append(VRP(prefix, integer(row["max_length"], prefix.prefixlen, prefix.max_prefixlen), asn(row["origin"], True)))
    return Snapshot(routes_at, vrps_at, unique(routes), unique(vrps))
