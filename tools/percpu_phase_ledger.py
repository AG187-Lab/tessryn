#!/usr/bin/env python3
"""Partition fully replayed native-workload leases into inclusive instrumented phases."""

from __future__ import annotations

import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import k03_native_arrivals as native
from tools.k02_region_protocol import require
from tools.k03_native_arrivals_protocol import SCHEDULE, TICK_NS
from tools.run_scheduled_arrivals import canonical, regular_bytes, sha, write_new

FORMAT = "tessryn-percpu-phase-ledger/v1"
MAX_REGISTRATION_BYTES = 4 << 20
MAX_REPORT_BYTES = 64 << 20
MAX_U64 = (1 << 64) - 1
PHASE_ENDPOINTS = (
    ("select_start", "select_done"),
    ("select_done", "arm_before"),
    ("arm_before", "arm_after"),
    ("arm_after", "entry"),
    ("entry", "trap"),
    ("trap", "retired"),
)
OBSERVER_ENDPOINTS = (
    ("retired", "seen"),
    ("seen", "reconcile_start"),
    ("reconcile_start", "reconciled"),
)
POPULATIONS = ("timer", "completion", "completion_with_drain")
IDENTITY_FIELDS = ("id", "domain", "slot", "task_gen", "cpu", "lease")
SHARED_FIELDS = (*IDENTITY_FIELDS, "start", "grant_ns", "hard")


def _integer(value, name):
    require(type(value) is int and 0 <= value <= MAX_U64, "invalid phase-ledger integer: " + name)
    return value


def _hex(value, length):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{" + str(length) + r"}", value) is not None


def _interval(start, end):
    require(start <= end, "phase-ledger timestamp regression")
    return (end - start) * TICK_NS


def _sample(job, row):
    require(type(row) is dict and type(row.get("dispatch")) is dict
            and type(row.get("retirement")) is dict, "phase ledger requires replayed slice records")
    dispatch, stop = row["dispatch"], row["retirement"]
    require(all(key in dispatch and key in stop for key in SHARED_FIELDS), "phase ledger lease identity missing")
    for key in SHARED_FIELDS:
        _integer(dispatch[key], key)
        _integer(stop[key], key)
        require(dispatch[key] == stop[key], "phase ledger lease identity differs")
    require(dispatch["id"] == job["id"] and dispatch["domain"] == job["domain"]
            and dispatch["start"] == dispatch.get("select_start"), "phase ledger job or start differs")
    endpoints = {}
    for name in ("select_start", "select_done"):
        endpoints[name] = _integer(dispatch.get(name), name)
    for name in ("arm_before", "arm_after", "entry", "trap", "retired", "seen", "reconcile_start", "reconciled"):
        endpoints[name] = _integer(stop.get(name), name)
    phases = {start + "_to_" + end: _interval(endpoints[start], endpoints[end])
              for start, end in PHASE_ENDPOINTS}
    observer = {start + "_to_" + end: _interval(endpoints[start], endpoints[end])
                for start, end in OBSERVER_ENDPOINTS}
    charged = _integer(stop.get("charged_ns"), "charged_ns")
    require(sum(phases.values()) == charged == _interval(dispatch["start"], stop["retired"]),
            "phase sum differs from elapsed lease charge")
    ready = _integer(row.get("ready"), "ready")
    derived = {
        "queue_wait_ns": _interval(ready, dispatch["start"]),
        "selection_ns": phases["select_start_to_select_done"],
        "reservation_to_entry_ns": _interval(dispatch["select_done"], stop["entry"]),
        "trap_to_retirement_ns": phases["trap_to_retired"],
        "retirement_to_seen_ns": observer["retired_to_seen"],
        "reconciliation_ns": observer["reconcile_start_to_reconciled"],
    }
    require(all(_integer(row.get(key), key) == value for key, value in derived.items()),
            "phase ledger differs from replayed derived intervals")
    vector, drained = _integer(stop.get("vector"), "vector"), _integer(stop.get("drained"), "drained")
    latency = row.get("timer_expiry_to_trap_ns")
    if vector == 67:
        require(drained == 0 and type(latency) is list and len(latency) == 2,
                "timer phase ledger requires the replayed uncertainty interval")
        low, high = (_integer(value, "timer_expiry_to_trap_ns") for value in latency)
        require(low <= high, "timer uncertainty interval is reversed")
        population = "timer"
    else:
        require(vector == 128 and drained in (0, 1) and latency is None,
                "completion phase ledger stop source differs")
        population = "completion_with_drain" if drained else "completion"
    require(stop.get("outcome") in ("yield", "completed", "canceled")
            and (stop["outcome"] != "yield" or vector == 67)
            and (stop["outcome"] != "completed" or vector == 128), "phase ledger stop outcome differs")
    return {
        "identity": {key: dispatch[key] for key in IDENTITY_FIELDS},
        "population": population, "vector": vector, "drained": drained, "outcome": stop["outcome"],
        "dispatch": deepcopy(dispatch), "retirement": deepcopy(stop),
        "ready": ready, "queue_wait_ns": derived["queue_wait_ns"],
        "phases_ns": phases, "phase_sum_ns": sum(phases.values()), "charged_ns": charged,
        "observer_intervals_ns": observer, "timer_expiry_to_trap_ns": deepcopy(latency),
    }


def _attempt(attempt, number, scenario, quantum):
    require(type(attempt) is dict and attempt.get("status") == "pass"
            and type(attempt.get("number")) is int and attempt["number"] == number
            and attempt.get("scenario") == scenario and type(attempt.get("quantum")) is int
            and attempt["quantum"] == quantum, "phase ledger needs the complete ordered native sweep")
    observations = attempt.get("observations")
    require(type(observations) is dict and observations.get("scenario") == scenario
            and type(observations.get("quantum")) is int and observations["quantum"] == quantum,
            "phase ledger observation arm differs")
    jobs = observations.get("jobs")
    require(type(jobs) is list and 1 <= len(jobs) <= 30, "phase ledger jobs missing or unbounded")
    samples, domain_charges, ids = [], [0, 0, 0, 0], set()
    for job in jobs:
        require(type(job) is dict and type(job.get("slices")) is list, "phase ledger job slices missing")
        id_ = _integer(job.get("id"), "job id")
        domain = _integer(job.get("domain"), "job domain")
        require(id_ not in ids and 1 <= id_ <= 30 and 1 <= domain <= 4, "phase ledger job identity differs")
        ids.add(id_)
        group = [_sample(job, row) for row in job["slices"]]
        charge = sum(sample["charged_ns"] for sample in group)
        require(_integer(job.get("consumed_ns"), "job consumed_ns") == charge,
                "phase ledger job charge differs")
        domain_charges[domain - 1] += charge
        samples.extend(group)
    samples.sort(key=lambda sample: sample["identity"]["lease"])
    require(len(samples) == _integer(observations.get("dispatches"), "dispatches"),
            "phase ledger sample count differs")
    previous = _integer(observations.get("epoch"), "epoch")
    for lease, sample in enumerate(samples, 1):
        require(sample["identity"]["lease"] == lease and sample["dispatch"]["start"] >= previous,
                "phase ledger lease order or overlap differs")
        previous = sample["retirement"]["reconciled"]
    end = _integer(observations.get("end"), "end")
    require(previous <= end, "phase ledger reconciliation exceeds boot end")
    counts = {population: sum(sample["population"] == population for sample in samples)
              for population in POPULATIONS}
    charged = sum(sample["charged_ns"] for sample in samples)
    require(_integer(observations.get("timer_stops"), "timer_stops") == counts["timer"]
            and _integer(observations.get("charged_ns"), "charged_ns") == charged
            and type(observations.get("domain_charges_ns")) is list
            and all(type(value) is int for value in observations["domain_charges_ns"])
            and observations["domain_charges_ns"] == domain_charges,
            "phase ledger boot or domain accounting differs")
    return {"number": number, "scenario": scenario, "quantum": quantum,
            "sample_count": len(samples), "population_counts": counts, "charged_ns": charged,
            "samples": samples}


def build_ledger(summary):
    """Pure arithmetic over a full verified summary; this does not authenticate a packet.

    Public callers must use audit_packet, which executes the original full verifier.
    The helper deliberately adds no timing thresholds or kernel acceptance gates.
    """
    require(type(summary) is dict and summary.get("format") == native.FORMAT + "-summary/v1"
            and summary.get("status") == "pass" and summary.get("capture_authentication") == "unverified_offline"
            and summary.get("scope") == native.SCOPE and _hex(summary.get("registration_sha256"), 64),
            "phase ledger requires a passing original native summary")
    source = summary.get("source")
    require(type(source) is dict and set(source) == {"revision", "dirty", "tree_sha256", "snapshot_algorithm"}
            and _hex(source["revision"], 40) and source["dirty"] is False
            and _hex(source["tree_sha256"], 64) and source["snapshot_algorithm"] == "git-worktree-v2",
            "phase ledger source identity differs")
    attempts = summary.get("attempts")
    require(type(attempts) is list and len(attempts) == len(SCHEDULE), "phase ledger sweep is incomplete")
    rows = [_attempt(attempt, number, scenario, quantum)
            for number, (attempt, (scenario, quantum)) in enumerate(zip(attempts, SCHEDULE, strict=True), 1)]
    return {
        "format": FORMAT, "status": "pass", "scope": "offline inclusive instrumented native-workload phase partition",
        "registration_sha256": summary["registration_sha256"], "source": deepcopy(source),
        "capture_authentication": "unverified_offline", "physical_qualified": False,
        "measurement_authorized": False, "policy_application_cost_measured": False,
        "observer_cpu_cost_measured": False,
        "clock": {"kind": "qemu_virtual_hpet", "raw_unit": "ticks", "tick_ns": TICK_NS},
        "phase_labels": {
            "select_start_to_select_done": "instrumented BSP policy selection and reservation bracket",
            "select_done_to_arm_before": "command publication, handoff and AP preparation",
            "arm_before_to_arm_after": "instrumented timer-arm bracket",
            "arm_after_to_entry": "preparation up to supervisor pre-entry sample",
            "entry_to_trap": "remaining supervisor entry, user work and trusted trap capture preparation",
            "trap_to_retired": "stop validation, interrupt acknowledgement or drain and protected retirement",
        },
        "semantics": {
            "phases": "adjacent inclusive instrumented intervals partition each elapsed worker lease charge exactly",
            "observer_intervals": "post-retirement elapsed intervals, separate from worker charge; not observer CPU cost",
            "timer_expiry_to_trap": "replayed uncertainty interval, overlaps charged phases and is never added to them",
            "entry_to_trap": "includes supervisor entry, user execution and trusted trap capture preparation",
            "policy_application": "admission and cancellation application have no independent begin/end brackets",
            "ready": "admission observer or prior-retirement timestamp, not a separately measured policy-application endpoint",
            "queue_wait": "can include admission and prior post-retirement observation/reconciliation; not additive with observer intervals",
            "overhead": "no probe overhead subtracted; no isolated event cost or whole-system CPU time inferred",
        },
        "attempt_count": len(rows), "sample_count": sum(row["sample_count"] for row in rows),
        "population_counts": {population: sum(row["population_counts"][population] for row in rows)
                              for population in POPULATIONS},
        "attempts": rows,
    }


def audit_packet(packet, registration_sha256):
    """Replay the original packet and anchor registration bytes on both sides."""
    require(_hex(registration_sha256, 64), "phase ledger registration pin must be lower-case SHA-256")
    packet = Path(packet).absolute()
    require(packet.is_relative_to(ROOT / "build") and ".." not in packet.parts,
            "phase ledger packet must be under checkout build/")
    registration = packet / "registration.json"
    before = regular_bytes(registration, MAX_REGISTRATION_BYTES)
    require(sha(before) == registration_sha256, "phase ledger registration pin differs before replay")
    summary = native.verify(packet)
    after = regular_bytes(registration, MAX_REGISTRATION_BYTES)
    require(before == after and sha(after) == registration_sha256,
            "phase ledger registration changed during replay")
    require(type(summary) is dict and summary.get("registration_sha256") == registration_sha256,
            "phase ledger replay registration differs")
    return build_ledger(summary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True, help="original complete native-arrivals packet under checkout build/")
    parser.add_argument("--registration-sha256", required=True, help="independently reviewed registration digest")
    parser.add_argument("--out", type=Path, required=True, help="new report file outside the input packet; parent must exist")
    args = parser.parse_args(argv)
    try:
        packet, output = args.packet.absolute(), args.out.absolute()
        require(".." not in output.parts and not output.is_relative_to(packet),
                "phase ledger output must be normalized and outside the input packet")
        report = canonical(audit_packet(packet, args.registration_sha256))
        require(len(report) <= MAX_REPORT_BYTES, "phase ledger report exceeds bound")
        write_new(output, report, outside=[packet])
    except native.ERRORS as error:
        print("per-CPU phase ledger rejected: " + type(error).__name__, file=sys.stderr)
        return 2
    print("per-CPU phase ledger written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
