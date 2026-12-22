#!/usr/bin/env python3
"""Retain one offline campaign capture and its declared boot-slot identity."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import percpu_workload_media as media
from tools.k02_region_protocol import strict_json
from tools.k03_native_arrivals_protocol import MAX_LOG_BYTES
from tools.run_scheduled_arrivals import canonical, directory_fd, regular_bytes, require, sha, write_new

FORMAT = "tessryn-percpu-workload-capture/v1"
SCOPE = "Offline capture retention and marker observations; no runtime or performance qualification."
OUTCOMES = ("completed", "failed", "timeout", "aborted")
ORIGINS = ("fixture", "qemu_rehearsal", "physical_operator")
CAPTURE = "capture.log"
RECEIPT = "receipt.json"
ENTRY = b"TESSRYN_K01_ENTRY"
BEGIN = b"TESSRYN_K03_WORKLOAD_BEGIN"
PASS = b"TESSRYN_K03_WORKLOAD_PASS"
NUMBER = rb"(0|[1-9][0-9]{0,19})"
BEGIN_PATTERN = re.compile(BEGIN + b" " + b" ".join(
    name.encode("ascii") + b"=" + NUMBER for name in (
        "scenario", "quantum", "epoch", "tick_ns", "quantum_unit_ns", "unit_iterations",
        "worker_cpu", "worker_slot", "jobs", "limit_ns", "run_limit_ns")))
PASS_PATTERN = re.compile(PASS + b" " + b" ".join(
    name.encode("ascii") + b"=" + NUMBER
    for name in ("offers", "cancels", "completions", "canceled", "stops", "end")))


def observe(data, selector):
    """Check transport markers only, preserving rejection separately from outcome.

    No middle records, clock units, accounting, payload or physical provenance
    are validated here. Even a complete result is only an offline observation.
    """
    def rejected(reason):
        return {"status": "rejected", "reason": reason}

    if not data or not data.endswith(b"\n"):
        return rejected("empty-or-truncated-capture")
    lines = [line.removesuffix(b"\r") for line in data.split(b"\n")[:-1]]
    entries = [i for i, line in enumerate(lines) if ENTRY in line]
    begins = [i for i, line in enumerate(lines) if BEGIN in line]
    terminals = [i for i, line in enumerate(lines) if PASS in line]
    if len(entries) != 1 or lines[entries[0]] != ENTRY:
        return rejected("entry-marker-count-or-layout")
    # Firmware output (for example OVMF screen-control sequences) is opaque.
    # Preserve it unchanged and validate only the kernel portion as text.
    if any(any(byte < 32 or byte > 126 for byte in line) for line in lines[entries[0]:]):
        return rejected("unsupported-capture-bytes")
    if len(begins) != 1:
        return rejected("begin-marker-count")
    begin = BEGIN_PATTERN.fullmatch(lines[begins[0]])
    if begin is None:
        return rejected("begin-marker-layout")
    if (int(begin[1]), int(begin[2])) != tuple(selector):
        return rejected("selector-differs-from-slot")
    if len(terminals) != 1 or PASS_PATTERN.fullmatch(lines[terminals[0]]) is None:
        return rejected("terminal-marker-count-or-layout")
    if not entries[0] < begins[0] < terminals[0] == len(lines) - 1:
        return rejected("marker-order-or-trailing-output")
    if any(line.startswith(b"TESSRYN_K01_FAIL") for line in lines):
        return rejected("kernel-failure-marker")
    return {"status": "complete", "reason": None,
            "scenario_selector": selector[0], "quantum": selector[1],
            "terminal_marker": PASS.decode("ascii")}


def receipt(bundle, registration_sha256, slot, selected_iso_sha256, data, outcome, origin):
    require(type(slot) is int and 1 <= slot <= len(bundle["runs"]), "slot must be in the frozen boot order")
    require(type(outcome) is str and outcome in OUTCOMES, "unknown declared outcome")
    require(type(origin) is str and origin in ORIGINS, "explicit capture origin required")
    require(type(data) is bytes and len(data) <= MAX_LOG_BYTES, "capture exceeds byte bound")
    run = bundle["runs"][slot - 1]
    selected = bundle["media"][run["media"]]
    require(type(selected_iso_sha256) is str and re.fullmatch(r"[a-f0-9]{64}", selected_iso_sha256),
            "selected ISO SHA-256 must be an explicit lowercase digest")
    iso_matches = selected_iso_sha256 == selected["iso"]["sha256"]
    selector = bytes.fromhex(selected["selector_hex"])
    return {
        "format": FORMAT, "scope": SCOPE, "capture_authentication": "unverified_offline",
        "physical_qualified": False, "measurement_authorized": False,
        "origin": origin, "declared_outcome": outcome,
        "selected_iso_sha256": selected_iso_sha256,
        "media_binding": {"status": "matched" if iso_matches else "rejected",
                          "reason": None if iso_matches else "selected-iso-differs-from-slot"},
        "campaign": {
            "probe_registration_sha256": registration_sha256,
            "canonical_manifest_sha256": sha(canonical(bundle)),
            "source_revision": bundle["source_revision"], "profile_sha256": bundle["profile_sha256"],
            "image": bundle["image"],
        },
        "run": {**run, "iso": selected["iso"], "selector_hex": selected["selector_hex"],
                "selector_sha256": selected["selector_sha256"]},
        "capture": media.reference(CAPTURE, data),
        "transcript": observe(data, selector),
    }


def intake(bundle_path, registration_sha256, slot, selected_iso_sha256, capture_path, outcome, origin, out):
    bundle = media.verify(bundle_path, registration_sha256)
    data = regular_bytes(Path(capture_path).absolute(), MAX_LOG_BYTES)
    result = receipt(bundle, registration_sha256, slot, selected_iso_sha256, data, outcome, origin)
    out = Path(out).absolute()
    parent = directory_fd(out.parent)
    try:
        os.mkdir(out.name, mode=0o700, dir_fd=parent)
    finally:
        os.close(parent)
    # Retain raw bytes even when a declared completed attempt has bad markers.
    # The receipt records that rejection; it never changes the declared outcome.
    write_new(out / CAPTURE, data)
    write_new(out / RECEIPT, canonical(result))
    return result


def _verify_packet(out, bundle, registration_sha256):
    """Verify one packet against a freshly fully verified media manifest.

    The caller must obtain bundle from media.verify with the reviewed pin;
    this private helper does not validate the media directory itself.
    """
    out = Path(out).absolute()
    retained = strict_json(regular_bytes(out / RECEIPT, 64 << 10))
    require(type(retained) is dict and type(retained.get("run")) is dict, "invalid capture receipt")
    run = retained["run"]
    data = regular_bytes(out / CAPTURE, MAX_LOG_BYTES)
    result = receipt(bundle, registration_sha256, run.get("number"), retained.get("selected_iso_sha256"),
                     data, retained.get("declared_outcome"), retained.get("origin"))
    require(canonical(retained) == canonical(result), "capture receipt or retained bytes differ")
    descriptor = directory_fd(out)
    try:
        require(set(os.listdir(descriptor)) == {CAPTURE, RECEIPT}, "capture packet inventory differs")
    finally:
        os.close(descriptor)
    return result


def verify(out, bundle_path, registration_sha256):
    bundle = media.verify(bundle_path, registration_sha256)
    return _verify_packet(out, bundle, registration_sha256)


def completed_capture_rejected(result):
    return result["declared_outcome"] == "completed" and result["transcript"]["status"] != "complete"


def attempt_rejected(result):
    return result["media_binding"]["status"] != "matched" or completed_capture_rejected(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--capture", type=Path, help="existing offline raw capture; no device is opened")
    source.add_argument("--verify", type=Path, help="retained capture packet")
    parser.add_argument("--media", type=Path, required=True, help="verified campaign media bundle")
    parser.add_argument("--registration-sha256", required=True, help="independently reviewed probe digest")
    parser.add_argument("--slot", type=int)
    parser.add_argument("--selected-iso-sha256", help="digest independently checked for the attached ISO")
    parser.add_argument("--outcome", choices=OUTCOMES)
    parser.add_argument("--origin", choices=ORIGINS)
    parser.add_argument("--out", type=Path, help="fresh output directory")
    args = parser.parse_args()
    inputs = (args.slot, args.selected_iso_sha256, args.outcome, args.origin, args.out)
    if args.capture is not None and any(value is None for value in inputs):
        parser.error("--capture requires --slot, --selected-iso-sha256, --outcome, --origin and --out")
    if args.verify is not None and any(value is not None for value in inputs):
        parser.error("capture input options cannot be used with --verify")
    try:
        result = (verify(args.verify, args.media, args.registration_sha256) if args.verify is not None
                  else intake(args.media, args.registration_sha256, args.slot, args.selected_iso_sha256,
                              args.capture, args.outcome, args.origin, args.out))
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        print(f"Capture intake rejected: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    rejected = attempt_rejected(result)
    print(canonical({"status": "retained-attempt-rejected" if rejected else "retained",
                     "receipt_sha256": sha(canonical(result)),
                     "slot": result["run"]["number"], "origin": result["origin"],
                     "declared_outcome": result["declared_outcome"], "transcript": result["transcript"],
                     "media_binding": result["media_binding"],
                     "capture_authentication": "unverified_offline",
                     "physical_qualified": False, "measurement_authorized": False}).decode(), end="")
    return int(rejected)


if __name__ == "__main__":
    raise SystemExit(main())
