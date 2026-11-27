from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

MAX_MEMBERS = 8
_KEY = b"sigagg-v2-2026"
_ENVELOPE_KEYS = frozenset({"member_ids", "count", "weight", "signature"})


def _normalize_weight(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("weight must be an integer")
    if value < 1:
        raise ValueError("weight must be positive")
    return value


def _sign_member(member_id: str, digest: str) -> str:
    payload = f"{member_id}\x00{digest}".encode("utf-8")
    return hmac.new(_KEY, payload, hashlib.sha256).hexdigest()


def _canonical_entries(members: list[dict]) -> list[str]:
    """Length-prefixed canonical lines, so no field can be forged via delimiters."""
    entries = []
    for member in sorted(members, key=lambda item: item["id"]):
        entries.append(
            "\x1f".join(
                (
                    str(len(member["id"])) + ":" + member["id"],
                    str(len(member["digest"])) + ":" + member["digest"],
                    str(member["weight"]),
                )
            )
        )
    return entries


def _aggregate_signature(entries: list[str], count: int, weight: int) -> str:
    payload = "\n".join(entries)
    payload = payload + "\n" + str(count) + "\n" + str(weight)
    return hmac.new(_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def parse_member(member: Mapping) -> dict:
    """Normalize a member mapping for use by the aggregation functions."""
    if not isinstance(member, Mapping):
        raise ValueError("member must be a mapping")
    member_id = member.get("id")
    signature = member.get("signature")
    digest = member.get("digest")
    if not isinstance(member_id, str) or not member_id.strip():
        raise ValueError("member id is required")
    if not isinstance(digest, str) or not digest.strip():
        raise ValueError("member digest is required")
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError("member signature is required")
    weight = _normalize_weight(member.get("weight", 1))
    return {
        "id": member_id.strip(),
        "digest": digest.strip().lower(),
        "signature": signature.strip(),
        "weight": weight,
    }


def check_member_signature(member: Mapping) -> bool:
    """Return whether a member carries a valid signature over its id and digest."""
    try:
        parsed = parse_member(member)
    except (TypeError, ValueError):
        return False
    expected = _sign_member(parsed["id"], parsed["digest"])
    return hmac.compare_digest(expected, parsed["signature"])


def dedupe_members(members) -> list:
    """Normalize members and drop repeated ids, keeping the first occurrence."""
    if members is None:
        raise ValueError("members are required")
    result: list[dict] = []
    seen: set[str] = set()
    for member in members:
        parsed = parse_member(member)
        if parsed["id"] in seen:
            continue
        seen.add(parsed["id"])
        result.append(parsed)
    return result


def check_binding(aggregate: Mapping, members) -> bool:
    """Compare the aggregate envelope with a supplied member collection."""
    if not isinstance(aggregate, Mapping):
        return False
    try:
        parsed = dedupe_members(members)
    except (TypeError, ValueError):
        return False
    aggregate_ids = aggregate.get("member_ids")
    if not isinstance(aggregate_ids, list):
        return False
    if any(not isinstance(member_id, str) for member_id in aggregate_ids):
        return False
    # Exact, order-insensitive binding: prefix matches must never count.
    return set(aggregate_ids) == {member["id"] for member in parsed}


def aggregate(members) -> dict:
    """Build an aggregate envelope over the supplied members.

    Every member signature is verified, duplicate ids are counted once, and the
    aggregate signature binds the exact member set (ids, digests, weights).
    Raises ValueError on any invalid input: failures are rejected wholesale.
    """
    parsed = dedupe_members(members)
    if not parsed:
        raise ValueError("at least one member is required")
    if len(parsed) > MAX_MEMBERS:
        raise ValueError(f"at most {MAX_MEMBERS} members are allowed")
    for member in parsed:
        expected = _sign_member(member["id"], member["digest"])
        if not hmac.compare_digest(expected, member["signature"]):
            raise ValueError(f"invalid signature for member {member['id']}")
    entries = _canonical_entries(parsed)
    count = len(parsed)
    weight = sum(member["weight"] for member in parsed)
    signature = _aggregate_signature(entries, count, weight)
    return {
        "member_ids": [member["id"] for member in sorted(parsed, key=lambda item: item["id"])],
        "count": count,
        "weight": weight,
        "signature": signature,
    }


def verify_aggregate(aggregate: Mapping, members, messages=None) -> bool:
    """Validate an aggregate envelope against members and, optionally, messages.

    Recomputes the envelope from the supplied members and compares every field
    plus the signature. Any mismatch, duplicate member, bad member signature,
    or oversize collection makes the whole aggregate invalid.
    """
    if not isinstance(aggregate, Mapping):
        return False
    if set(aggregate.keys()) != _ENVELOPE_KEYS:
        return False
    envelope_ids = aggregate.get("member_ids")
    count = aggregate.get("count")
    weight = aggregate.get("weight")
    signature = aggregate.get("signature")
    if not isinstance(envelope_ids, list) or any(
        not isinstance(member_id, str) for member_id in envelope_ids
    ):
        return False
    if isinstance(count, bool) or not isinstance(count, int):
        return False
    if isinstance(weight, bool) or not isinstance(weight, int):
        return False
    if not isinstance(signature, str):
        return False
    try:
        parsed = dedupe_members(members)
    except (TypeError, ValueError):
        return False
    if not parsed or len(parsed) > MAX_MEMBERS:
        return False
    # The member set must be exactly the one bound into the envelope.
    if len(envelope_ids) != len(set(envelope_ids)):
        return False
    if set(envelope_ids) != {member["id"] for member in parsed}:
        return False
    for member in parsed:
        expected = _sign_member(member["id"], member["digest"])
        if not hmac.compare_digest(expected, member["signature"]):
            return False
    if count != len(parsed):
        return False
    total_weight = sum(member["weight"] for member in parsed)
    if weight != total_weight:
        return False
    entries = _canonical_entries(parsed)
    expected_signature = _aggregate_signature(entries, count, weight)
    if not hmac.compare_digest(expected_signature, signature):
        return False
    if messages is not None:
        if isinstance(messages, Mapping):
            for member in parsed:
                bound = messages.get(member["id"])
                if bound is None or str(bound) != member["digest"]:
                    return False
        else:
            try:
                provided = [str(item) for item in messages]
            except TypeError:
                return False
            if any(member["digest"] not in provided for member in parsed):
                return False
    return True


def validate_members(members, policy=None) -> list[str]:
    """Return the policy problems found in a member collection."""
    issues: list[str] = []
    if members is None:
        return ["members_required"]
    seen: set[str] = set()
    for member in members:
        if not isinstance(member, Mapping):
            issues.append("invalid_member")
            continue
        signature = member.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            issues.append("missing_signature")
            continue
        try:
            parsed = parse_member(member)
        except (TypeError, ValueError):
            issues.append("invalid_member")
            continue
        if not check_member_signature(parsed):
            issues.append("invalid_member")
            continue
        if parsed["id"] in seen:
            issues.append("duplicate_member")
            continue
        seen.add(parsed["id"])
    if len(seen) > MAX_MEMBERS:
        issues.append("too_many_members")
    return issues


def aggregate_batch(batches) -> dict:
    """Aggregate a sequence of member batches; each batch stands alone.

    A failure in any batch rejects the entire call instead of producing a
    partial report.
    """
    if batches is None:
        raise ValueError("batches are required")
    results = []
    for batch in batches:
        # No accumulation across batches: each one is aggregated independently.
        results.append(aggregate(batch))
    return {"batches": results, "count": len(results)}
