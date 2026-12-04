#!/usr/bin/env python3
"""Prepare an offline 4/16 workload plan and check local registration bindings."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.run_scheduled_arrivals import (
    PROFILE, ROOT, SCENARIOS, canonical, read_json, regular_bytes, require, sha, validate_profile,
    write_new,
)

REGISTRATION = ROOT / "planning/physical-percpu-comparison.json"
FORMAT = "tessryn-physical-percpu-registration/v1"
PROFILE_REVISION = "14ca57734eada5b8bbe991aa9b6c6fda29a6573f"
PROFILE_SHA256 = "940916c8f90de732bfff6848dcf43e806c6b1efda53f67704a752fd32f4e1cbe"
PREREQUISITES = (
    "owner_approval", "platform_admission", "recovery_rehearsal", "native_preflight",
    "clock_calibration",
)
DIRECTED = [
    {"id": 1, "domain": 1, "arrival": 0, "work": 64, "cancel": 1, "class": "prefill"},
    {"id": 2, "domain": 2, "arrival": 0, "work": 1, "cancel": 1, "class": "decode"},
    {"id": 3, "domain": 3, "arrival": 4, "work": 1, "cancel": None, "class": "control"},
]
ARM_ORDER = (4, 16, 16, 4)


def fields(value, expected, label):
    require(type(value) is dict and set(value) == set(expected), f"invalid {label} fields")


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def verify_reference(reference, label, registration_path, seen, limit):
    fields(reference, ("path", "sha256"), label)
    name = reference["path"]
    require(isinstance(name, str) and len(name) <= 256 and all(
        matches(part, r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*") for part in name.split("/")
    ), f"{label} requires a relative path beside the registration")
    path = registration_path.parent / name
    key = name.casefold()
    require(key not in seen, f"{label} must reference a distinct file")
    seen.add(key)
    require(matches(reference["sha256"], r"[a-f0-9]{64}"), f"invalid {label} SHA-256")
    try:
        data = regular_bytes(path, limit)
    except OSError as error:
        raise ValueError(f"could not read {label}") from error
    require(data and sha(data) == reference["sha256"], f"{label} digest differs")


def check_registration(registration, path):
    fields(registration, ("format", "source_profile_sha256", "target", "runtime", "prerequisites"),
           "registration")
    require(registration["format"] == FORMAT, "unknown registration format")
    require(registration["source_profile_sha256"] == PROFILE_SHA256, "source profile digest differs")
    refs = registration["prerequisites"]
    fields(refs, PREREQUISITES, "prerequisites")

    missing = [key for key in ("target", "runtime") if registration[key] is None]
    seen = {path.name.casefold()}
    target = registration["target"]
    if target is not None:
        fields(target, ("kind", "architecture", "profile"), "target")
        require(target["kind"] in ("owned_lab", "borrowed_lab") and target["architecture"] == "x86_64"
                and matches(target["profile"], r"[a-z0-9][a-z0-9_-]{0,63}"),
                "target must be an owned or borrowed x86_64 lab profile")
    runtime = registration["runtime"]
    if runtime is not None:
        fields(runtime, ("source_revision", "selector", "image"), "runtime")
        require(matches(runtime["source_revision"], r"[a-f0-9]{40}")
                and runtime["selector"] == "uefi_boot_input", "runtime requires a source revision and UEFI selector")
        verify_reference(runtime["image"], "runtime.image", path, seen, 128 << 20)
    for key in PREREQUISITES:
        label = f"prerequisites.{key}"
        if refs[key] is None:
            missing.append(label)
        else:
            verify_reference(refs[key], label, path, seen, 16 << 20)
    return missing


def prepare(registration_path):
    profile_bytes = regular_bytes(ROOT / PROFILE, 8192)
    require(sha(profile_bytes) == PROFILE_SHA256, "checked-out workload differs from PR #70")
    profile = validate_profile(read_json(profile_bytes))
    registration_path = registration_path.absolute()
    registration_bytes = regular_bytes(registration_path, 16 << 10)
    missing = check_registration(read_json(registration_bytes), registration_path)
    offers = {"directed": DIRECTED, **profile["scenarios"]}
    runs = [{"case": "directed", "quantum": 4, "pair": None}]
    runs.extend(
        {"case": case, "quantum": quantum, "pair": index // 2 + 1}
        for case in SCENARIOS
        for index, quantum in enumerate(ARM_ORDER)
    )
    return {
        "format": "tessryn-physical-percpu-plan/v1",
        "status": "blocked" if missing else "registration-complete",
        "measurement_authorized": False,
        "missing": missing,
        "registration_sha256": sha(registration_bytes),
        "source_profile": {"path": PROFILE, "revision": PROFILE_REVISION, "sha256": PROFILE_SHA256},
        "offer_tick_ns": 10_000_000,
        "work_iterations_per_unit": 64_000,
        "placement": {"bsp": "coordinator", "ap": "one protected CPL3 worker"},
        "arms": {str(q): {"hard_grant_ns": q * 20_000_000, "timer_target_ns": q * 5_000_000}
                 for q in profile["quantums"]},
        "offers": offers,
        "offer_sha256": {case: sha(canonical(rows)) for case, rows in offers.items()},
        "runs": runs,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registration", type=Path, default=REGISTRATION)
    parser.add_argument("--out", type=Path, help="write a new plan instead of stdout")
    parser.add_argument("--require-complete", action="store_true",
                        help="exit nonzero on incomplete registration; operator review is still required")
    args = parser.parse_args()
    try:
        plan = prepare(args.registration)
        data = canonical(plan)
        if args.out is None:
            sys.stdout.buffer.write(data)
        else:
            write_new(args.out, data)
    except (OSError, ValueError, RecursionError) as error:
        print(f"Physical comparison preparation failed: {error}", file=sys.stderr)
        return 2
    return int(args.require_complete and plan["status"] == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
