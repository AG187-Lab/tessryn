#!/usr/bin/env python3
"""Publish bounded runtime failure metadata with private diagnostics retained locally."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import summarize_k03_timer_failure as timer
from tools.run_scheduled_arrivals import canonical, write_new
from tools.verify_runtime_benchmarks import stage_plan


def summarize(root):
    root = Path(root)
    stages = {row["id"] for row in stage_plan()}
    known = stages | {"preregistration", "combined-verification"}
    result = timer.object_at(root / "result.json")
    stage = result.get("failure_stage")
    if type(stage) is not str or stage not in known:
        stage = "unavailable"

    receipt = {}
    if stage in stages:
        retained = timer.object_at(root / "stages.json")
        rows = retained.get("stages")
        if retained.get("format") == "tessryn-runtime-benchmark-stages/v1" and type(rows) is list:
            matches = [row for row in rows if type(row) is dict and row.get("id") == stage]
            if len(matches) == 1:
                receipt = matches[0]
    elif stage == "combined-verification":
        retained = timer.object_at(root / "verification-receipt.json")
        if retained.get("id") == stage:
            receipt = retained

    try:
        registration = timer.regular_bytes(root / "registration.json", 2 << 20)
        registration_hash = timer.digest(registration)
    except (OSError, ValueError, RecursionError):
        registration_hash = None

    return {
        "format": "tessryn-runtime-ci-failure/v2",
        "status": "failed",
        "raw_host_diagnostics": "private_not_uploaded",
        "hardware_qualified": False,
        "inference_qualified": False,
        "registration_sha256": registration_hash,
        "failure_stage": stage,
        "stage_receipt": timer.child(receipt, root / ".private" / (stage + "-stdout.log"),
                                     root / ".private" / (stage + "-stderr.log")),
        "preemption_repeats": {str(repeat): timer.summarize(root / "preemption" / f"repeat-{repeat}")
                               for repeat in (1, 2)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT / "build/runtime-benchmarks/run-1")
    args = parser.parse_args()
    try:
        data = canonical(summarize(args.root))
        args.root.mkdir(parents=True, exist_ok=True)
        write_new(args.root / "ci-failure.json", data)
    except (OSError, ValueError, RecursionError):
        parser.exit(1, "Runtime failure metadata unavailable\n")
    print("Runtime failure metadata retained")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
