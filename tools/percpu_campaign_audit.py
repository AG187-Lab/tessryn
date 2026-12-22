#!/usr/bin/env python3
"""Audit an operator-declared sequence of offline workload capture packets."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import percpu_workload_capture as capture
from tools import percpu_workload_media as media
from tools.k02_region_protocol import portable_path, strict_json
from tools.run_scheduled_arrivals import canonical, regular_bytes, require, sha, write_new

INDEX_FORMAT = "tessryn-percpu-campaign-index/v1"
FORMAT = "tessryn-percpu-campaign-audit/v1"
SCOPE = "Offline receipt population and declared order for the 13-slot workload campaign."
MAX_ATTEMPTS = 128
MAX_INDEX_BYTES = 256 << 10
MAX_RECEIPT_BYTES = 64 << 10
SLOTS = tuple(range(1, 14))


def _digest(value):
    require(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value),
            "campaign SHA-256 must be 64 lowercase hexadecimal characters")
    return value


def _attempt(row, ordinal, parent, bundle, registration_sha256, manifest_sha256):
    require(type(row) is dict and set(row) == {"packet", "receipt_sha256"},
            "invalid campaign attempt fields")
    name = row["packet"]
    require(type(name) is str and len(name) <= 256, "invalid campaign packet path")
    relative = portable_path(name)
    require(relative.parts, "campaign packet must name a relative directory")
    expected = _digest(row["receipt_sha256"])
    packet = parent / relative
    receipt_path = packet / capture.RECEIPT
    before = regular_bytes(receipt_path, MAX_RECEIPT_BYTES)
    require(sha(before) == expected, "campaign receipt differs from its external index")
    verified = capture._verify_packet(packet, bundle, registration_sha256)
    after = regular_bytes(receipt_path, MAX_RECEIPT_BYTES)
    require(before == after and sha(after) == expected
            and canonical(strict_json(before)) == canonical(verified),
            "campaign receipt changed during verification")
    require(verified["campaign"]["canonical_manifest_sha256"] == manifest_sha256,
            "capture belongs to another campaign")
    require(verified["physical_qualified"] is False
            and verified["measurement_authorized"] is False
            and verified["capture_authentication"] == "unverified_offline",
            "capture qualification differs")
    return {
        "ordinal": ordinal,
        "slot": verified["run"]["number"],
        "declared_outcome": verified["declared_outcome"],
        "origin": verified["origin"],
        "capture_sha256": verified["capture"]["sha256"],
        "capture_size_bytes": verified["capture"]["size_bytes"],
        "receipt_sha256": expected,
        "media_binding": verified["media_binding"]["status"],
        "transcript": verified["transcript"]["status"],
    }


def _reused(attempts, field, *, nonempty=False):
    groups = {}
    for attempt in attempts:
        if not nonempty or attempt["capture_size_bytes"] != 0:
            groups.setdefault(attempt[field], []).append(attempt["ordinal"])
    return [ordinals for ordinals in groups.values() if len(ordinals) > 1]


def audit_campaign(bundle_path, registration_sha256, index_path, *, out=None):
    """Verify every indexed packet and report all declared attempts.

    The index binds receipt bytes and declares their order. A complete report
    establishes the requested receipt population, with capture origin and
    physical qualification retaining the individual packet's offline scope.
    """
    try:
        bundle_path, index_path = Path(bundle_path).absolute(), Path(index_path).absolute()
        bundle = media.verify(bundle_path, registration_sha256)
        manifest_sha256 = sha(canonical(bundle))
        data = regular_bytes(index_path, MAX_INDEX_BYTES)
        index = strict_json(data)
        require(type(index) is dict and set(index) == {
            "format", "canonical_manifest_sha256", "attempts"
        } and index["format"] == INDEX_FORMAT, "invalid campaign index fields or format")
        require(_digest(index["canonical_manifest_sha256"]) == manifest_sha256,
                "campaign index names another media manifest")
        require(type(index["attempts"]) is list and len(index["attempts"]) <= MAX_ATTEMPTS,
                "campaign index must contain zero to 128 attempts")
        attempts = [
            _attempt(row, ordinal, index_path.parent, bundle, registration_sha256, manifest_sha256)
            for ordinal, row in enumerate(index["attempts"], 1)
        ]
        require(regular_bytes(index_path, MAX_INDEX_BYTES) == data,
                "campaign index changed during verification")
        require(sha(canonical(media.verify(bundle_path, registration_sha256))) == manifest_sha256,
                "campaign media changed during verification")
    except (OSError, TypeError, KeyError, OverflowError, RecursionError) as error:
        raise ValueError("campaign input is unavailable or malformed") from error

    counts = {slot: 0 for slot in SLOTS}
    for attempt in attempts:
        counts[attempt["slot"]] += 1
    diagnostics = {
        "missing_slots": [slot for slot, count in counts.items() if count == 0],
        "retry_slots": [slot for slot, count in counts.items() if count > 1],
        "failed_attempts": [a["ordinal"] for a in attempts if a["declared_outcome"] != "completed"],
        "reused_receipts": _reused(attempts, "receipt_sha256"),
        "reused_captures": _reused(attempts, "capture_sha256", nonempty=True),
        "mixed_origins": len({a["origin"] for a in attempts}) > 1,
        "order_matches": [a["slot"] for a in attempts] == list(SLOTS),
        "invalid_capture_attempts": [
            a["ordinal"] for a in attempts
            if a["media_binding"] != "matched" or a["transcript"] != "complete"
        ],
    }
    complete = diagnostics["order_matches"] and not any(
        value for key, value in diagnostics.items() if key != "order_matches"
    )
    result = {
        "format": FORMAT,
        "scope": SCOPE,
        "status": "complete" if complete else "review-required",
        "capture_authentication": "unverified_offline",
        "physical_qualified": False,
        "measurement_authorized": False,
        "probe_registration_sha256": registration_sha256,
        "canonical_manifest_sha256": manifest_sha256,
        "index_sha256": sha(data),
        "attempts": attempts,
        **diagnostics,
    }
    if out is not None:
        # Use the same verified index as the report, never a second parse.
        packets = [index_path.parent / row["packet"] for row in index["attempts"]]
        write_new(Path(out), canonical(result), outside=[bundle_path, *packets])
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--registration-sha256", required=True,
                        help="independently reviewed selector-probe registration digest")
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="write a new report outside the media bundle and capture packets")
    args = parser.parse_args(argv)
    try:
        result = audit_campaign(args.bundle, args.registration_sha256, args.index, out=args.out)
        if args.out is None:
            sys.stdout.buffer.write(canonical(result))
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        print(f"Campaign audit rejected: {type(error).__name__}", file=sys.stderr)
        return 2
    return int(result["status"] != "complete")


if __name__ == "__main__":
    raise SystemExit(main())
