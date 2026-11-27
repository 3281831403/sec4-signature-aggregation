from __future__ import annotations

import pytest

from sigagg.agg import (
    _sign_member,
    aggregate,
    aggregate_batch,
    check_member_signature,
    dedupe_members,
    parse_member,
)


def make_member(member_id: str, digest: str, weight: int = 1) -> dict:
    return {
        "id": member_id,
        "signature": _sign_member(member_id, digest),
        "digest": digest,
        "weight": weight,
    }


def test_parse_member_normalizes_fields():
    digest = "abcdef"
    raw = {
        "id": " m1 ",
        "digest": "ABCDEF",
        "signature": _sign_member("m1", digest),
        "weight": 2,
    }

    parsed = parse_member(raw)

    assert parsed["id"] == "m1"
    assert parsed["digest"] == digest
    assert parsed["signature"] == raw["signature"]
    assert parsed["weight"] == 2
    with pytest.raises(ValueError):
        parse_member({"id": "m2", "digest": "d2"})


def test_check_member_signature_rejects_tampered_signature():
    good = make_member("m1", "digest-a")
    tampered = dict(good)
    tampered["signature"] = _sign_member("m1", "digest-b")

    assert check_member_signature(good) is True
    assert check_member_signature(tampered) is False


def test_dedupe_members_keeps_first_occurrence():
    first = make_member("m1", "digest-a")
    second = make_member("m1", "digest-b")
    other = make_member("m2", "digest-c")

    result = dedupe_members([first, second, other])

    assert [member["id"] for member in result] == ["m1", "m2"]


def test_aggregate_signature_binds_member_set():
    first = make_member("m1", "digest-a")
    second = make_member("m2", "digest-b")
    replacement = make_member("m3", "digest-c")

    left = aggregate([first, second])
    right = aggregate([first, replacement])

    assert left["count"] == 2
    assert left["weight"] == 2
    assert left["member_ids"] == ["m1", "m2"]
    assert left["signature"] != right["signature"]


def test_aggregate_batch_keeps_batches_independent():
    first = make_member("m1", "digest-a")
    second = make_member("m2", "digest-b")

    report = aggregate_batch([[first], [second]])

    assert report["count"] == 2
    assert report["batches"][0]["member_ids"] == ["m1"]
    assert report["batches"][1]["member_ids"] == ["m2"]
    assert report["batches"][1]["weight"] == 1