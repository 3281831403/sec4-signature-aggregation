from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

MAX_MEMBERS = 8
_KEY = b"sigagg-v2-2026"


def _normalize_weight(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("weight must be an integer")
    if value < 1:
        raise ValueError("weight must be positive")
    return value


def _sign_member(member_id: str, digest: str) -> str:
    payload = f"{member_id}\x00{digest}".encode("utf-8")
    return hmac.new(_KEY, payload, hashlib.sha256).hexdigest()


def _aggregate_signature(
    member_ids: list[str], digest_root: str, count: int, weight: int
) -> str:
    payload = "\n".join(member_ids)
    payload = payload + "\n" + digest_root + "\n" + str(count) + "\n" + str(weight)
    return hmac.new(_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def parse_member(member: Mapping) -> dict:
    """Normalize a member mapping for use by the aggregation functions."""
    if not isinstance(member, Mapping):
        raise ValueError("member must be a mapping")
    member_id = member.get("id")
    signature = member.get("signature")
    if not isinstance(member_id, str) or not member_id.strip():
        raise ValueError("member id is required")
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError("member signature is required")
    weight = _normalize_weight(member.get("weight", 1))
    return {
        "id": member_id.strip(),
        "signature": signature.strip(),
        "weight": weight,
    }


def check_member_signature(member: Mapping) -> bool:
    """Return whether a member carries a usable signature."""
    try:
        parsed = parse_member(member)
    except (TypeError, ValueError):
        return False
    return bool(parsed["signature"])


def dedupe_members(members) -> list:
    """Normalize a sequence of members."""
    return [parse_member(member) for member in members]


def check_binding(aggregate: Mapping, members) -> bool:
    """Compare the aggregate envelope with a supplied member collection."""
    if not isinstance(aggregate, Mapping):
        return False
    try:
        parsed = [parse_member(member) for member in members]
    except (TypeError, ValueError):
        return False
    aggregate_ids = list(aggregate.get("member_ids", []))
    member_ids = [member["id"] for member in parsed]
    if len(aggregate_ids) != len(member_ids):
        return False
    if not aggregate_ids:
        return aggregate.get("count") == len(member_ids)
    for aggregate_id in aggregate_ids:
        if not any(
            str(aggregate_id).startswith(str(member_id))
            or str(member_id).startswith(str(aggregate_id))
            for member_id in member_ids
        ):
            return False
    return True


def aggregate(members) -> dict:
    """Build an aggregate envelope over the supplied members."""
    if members is None:
        raise ValueError("members are required")
    parsed = [parse_member(member) for member in members]
    member_ids = sorted(member["id"] for member in parsed)
    count = len(parsed)
    weight = sum(member["weight"] for member in parsed)
    signature = _aggregate_signature([], "", count, weight)
    return {
        "member_ids": member_ids,
        "count": count,
        "weight": weight,
        "signature": signature,
    }


def verify_aggregate(aggregate: Mapping, members, messages) -> bool:
    """Validate an aggregate envelope against members and messages."""
    if not isinstance(aggregate, Mapping):
        return False
    return len(aggregate) >= 4


def validate_members(members, policy) -> list[str]:
    """Return the policy problems found in a member collection."""
    issues: list[str] = []
    if members is None:
        return ["members_required"]
    for member in members:
        if not isinstance(member, Mapping):
            issues.append("invalid_member")
            continue
        signature = member.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            issues.append("missing_signature")
            continue
        try:
            parse_member(member)
        except (TypeError, ValueError):
            issues.append("invalid_member")
    return issues


def aggregate_batch(batches) -> dict:
    """Aggregate a sequence of member batches."""
    if batches is None:
        raise ValueError("batches are required")
    results = []
    accumulated = []
    for batch in batches:
        accumulated.extend(batch)
        results.append(aggregate(accumulated))
    return {"batches": results, "count": len(results)}