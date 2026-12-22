"""Check offline phase accounting using replayed event fixtures.

The native.verify adapter in packet tests runs the real event replay. Toolchain
and boot-prelude qualification remain the native verifier's own responsibility.
"""

from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests import test_k03_native_arrival_lifecycle as lifecycle
from tools import percpu_phase_ledger as ledger
from tools.k03_native_arrivals_protocol import SCHEDULE, SCOPE, load_profile
from tools.k03_native_arrivals_trace import replay_events
from tools.k03_smp_user_trace import _Trace


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def raw_events(rows):
    return ("\n".join(
        " ".join([lifecycle.PREFIX + kind, *(f"{key}={value}" for key, value in fields.items())])
        for kind, fields in rows
    ) + "\n").encode("ascii")


def replay(raw):
    return replay_events(
        _Trace(raw), scenario="directed", quantum=4, profile=load_profile(),
        program={"offsets": lifecycle.OFFSETS}, roots=lifecycle.ROOTS,
    )


def summary(observations, registration_sha256="a" * 64):
    attempts = []
    for number, (scenario, quantum) in enumerate(SCHEDULE, 1):
        observed = copy.deepcopy(observations)
        observed.update(scenario=scenario, quantum=quantum)
        attempts.append({"number": number, "scenario": scenario, "quantum": quantum,
                         "status": "pass", "observations": observed})
    return {
        "format": "tessryn-native-scheduled-arrivals-summary/v1",
        "status": "pass",
        "scope": SCOPE,
        "registration_sha256": registration_sha256,
        "capture_authentication": "unverified_offline",
        "source": {"revision": "b" * 40, "dirty": False,
                   "snapshot_algorithm": "git-worktree-v2", "tree_sha256": "c" * 64},
        "in_slice_offers_by_quantum": {"4": 1, "16": 1},
        "attempts": attempts,
    }


def retimed_events(index, trap, *, drained=False):
    """Retain valid cumulative ledgers while changing a fixture's stop window."""
    rows = lifecycle.fixture()
    row = rows[index][1]
    row.update(trap=trap, eoi=trap + 10 if row["vector"] == 67 or drained else 0,
               retired=trap + 40, seen=trap + 50, reconcile_start=trap + 60,
               reconciled=trap + 70, drained=int(drained))
    charges = {}
    domains = {}
    for kind, fields in rows:
        if kind == "STOP":
            fields["charged_ns"] = (fields["retired"] - fields["start"]) * 10
            charges[fields["id"]] = charges.get(fields["id"], 0) + fields["charged_ns"]
            fields["consumed_ns"] = charges[fields["id"]]
            domains[fields["domain"]] = domains.get(fields["domain"], 0) + fields["charged_ns"]
        elif kind == "TASK":
            fields["consumed_ns"] = charges.get(fields["id"], 0)
        elif kind == "DOMAIN":
            fields["consumed_ns"] = domains.get(fields["id"], 0)
    final_stop = next(fields for kind, fields in reversed(rows) if kind == "STOP")
    rows[-1][1]["end"] = final_stop["reconciled"] + 2 * lifecycle.TICK + 10
    return rows


class PhaseArithmeticTests(unittest.TestCase):
    def test_adjacent_phases_equal_full_charge_and_exclude_observer_work(self):
        observed = replay(raw_events(lifecycle.fixture()))
        result = ledger.build_ledger(summary(observed))
        sample = result["attempts"][0]["samples"][0]
        self.assertEqual(sample["phases_ns"], {
            "select_start_to_select_done": 20,
            "select_done_to_arm_before": 980,
            "arm_before_to_arm_after": 50,
            "arm_after_to_entry": 50,
            "entry_to_trap": 40_009_900,
            "trap_to_retired": 400,
        })
        self.assertEqual(sample["charged_ns"], 40_011_400)
        self.assertEqual(sum(sample["phases_ns"].values()), sample["charged_ns"])
        self.assertEqual(sample["phase_sum_ns"], sample["charged_ns"])
        self.assertEqual(sample["observer_intervals_ns"], {
            "retired_to_seen": 100, "seen_to_reconcile_start": 100,
            "reconcile_start_to_reconciled": 100,
        })
        self.assertEqual(result["attempts"][0]["charged_ns"], observed["charged_ns"])
        self.assertEqual(result["capture_authentication"], "unverified_offline")
        for field in ("physical_qualified", "measurement_authorized",
                      "policy_application_cost_measured", "observer_cpu_cost_measured"):
            self.assertIs(result[field], False)

    def test_completion_and_completion_with_drain_are_separate_from_timer_samples(self):
        baseline = ledger.build_ledger(summary(replay(raw_events(lifecycle.fixture()))))
        plain = baseline["attempts"][0]["samples"][-1]
        self.assertEqual(plain["population"], "completion")
        self.assertIsNone(plain["timer_expiry_to_trap_ns"])
        rows = lifecycle.fixture()
        completed = rows[11][1]
        extended = retimed_events(11, completed["arm_before"] + 2_001_000, drained=True)
        result = ledger.build_ledger(summary(replay(raw_events(extended))))
        samples = result["attempts"][0]["samples"]
        self.assertEqual([sample["population"] for sample in samples],
                         ["timer", "timer", "completion_with_drain"])
        completion = samples[-1]
        self.assertEqual((completion["vector"], completion["drained"]), (128, 1))
        self.assertIsNone(completion["timer_expiry_to_trap_ns"])
        self.assertEqual(sum(completion["phases_ns"].values()), completion["charged_ns"])

    def test_overlapping_timer_expiry_window_is_an_annotation_not_an_added_phase(self):
        second_stop = lifecycle.fixture()[9][1]
        rows = retimed_events(9, second_stop["arm_before"] + 2_000_001)
        observed = replay(raw_events(rows))
        result = ledger.build_ledger(summary(observed))
        timer = result["attempts"][0]["samples"][1]
        self.assertEqual(timer["population"], "timer")
        self.assertEqual(timer["timer_expiry_to_trap_ns"], [0, 20])
        self.assertEqual(sum(timer["phases_ns"].values()), timer["charged_ns"])
        self.assertEqual(result["attempts"][0]["charged_ns"],
                         sum(sample["charged_ns"] for sample in result["attempts"][0]["samples"]))

    def test_rejects_inconsistent_charge_and_regressing_phase_endpoints(self):
        for mutate in ("charge", "endpoint"):
            value = summary(replay(raw_events(lifecycle.fixture())))
            observed = value["attempts"][0]["observations"]
            if mutate == "charge":
                observed["charged_ns"] += 1
            else:
                sample = observed["jobs"][0]["slices"][0]
                sample["retirement"]["arm_before"] = sample["dispatch"]["select_done"] - 1
            with self.subTest(mutation=mutate), self.assertRaises(ValueError):
                ledger.build_ledger(value)


class PhasePacketBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="phase-ledger-fixture-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.packet = self.root / "build/packet"
        self.packet.mkdir(parents=True)
        checkout = patch.object(ledger, "ROOT", self.root)
        checkout.start()
        self.addCleanup(checkout.stop)
        self.registration = self.packet / "registration.json"
        self.registration.write_bytes(encoded({"fixture": "registration"}))
        self.pin = digest(self.registration.read_bytes())
        self.raw = self.packet / "fixture-events.log"
        self.raw.write_bytes(raw_events(lifecycle.fixture()))
        self.out = self.root / "ledger.json"

    def parser_verified_summary(self, packet):
        self.assertEqual(Path(packet), self.packet)
        return summary(replay(self.raw.read_bytes()), self.pin)

    def test_packet_wrapper_invokes_native_verification_with_the_external_pin(self):
        with patch.object(ledger.native, "verify", side_effect=self.parser_verified_summary) as verify:
            result = ledger.audit_packet(self.packet, self.pin)
        verify.assert_called_once_with(self.packet)
        self.assertEqual(result["registration_sha256"], self.pin)
        self.assertEqual(len(result["attempts"]), 13)

    def test_pin_mismatch_or_missing_registration_rejects_before_native_verification(self):
        for pin in ("0" * 64, "invalid", None):
            with self.subTest(pin=pin), patch.object(ledger.native, "verify") as verify:
                with self.assertRaises(ValueError):
                    ledger.audit_packet(self.packet, pin)
                verify.assert_not_called()
        self.registration.unlink()
        with patch.object(ledger.native, "verify") as verify:
            with self.assertRaises((ValueError, OSError)):
                ledger.audit_packet(self.packet, self.pin)
            verify.assert_not_called()

    def test_registration_change_during_native_verification_prevents_publication(self):
        def changed(packet):
            checked = self.parser_verified_summary(packet)
            self.registration.write_bytes(encoded({"fixture": "different registration"}))
            return checked

        with patch.object(ledger.native, "verify", side_effect=changed):
            with self.assertRaises(ValueError):
                ledger.audit_packet(self.packet, self.pin)
        self.assertFalse(self.out.exists())

    def test_tampered_raw_charge_is_rejected_by_actual_event_replay(self):
        raw = self.raw.read_bytes()
        charge = lifecycle.fixture()[7][1]["charged_ns"]
        marker = f"charged_ns={charge}".encode("ascii")
        self.assertIn(marker, raw)
        self.raw.write_bytes(raw.replace(marker, f"charged_ns={charge - 10}".encode("ascii"), 1))
        with patch.object(ledger.native, "verify", side_effect=self.parser_verified_summary) as verify:
            with self.assertRaises(ValueError):
                ledger.audit_packet(self.packet, self.pin)
        verify.assert_called_once()
        self.assertFalse(self.out.exists())

    def test_failed_partial_and_rebound_verified_summaries_reject(self):
        for mutate in ("failed", "partial", "wrong-pin", "claimed-authentication"):
            checked = self.parser_verified_summary(self.packet)
            if mutate == "failed":
                checked["status"] = "fail"
            elif mutate == "partial":
                checked["attempts"].pop()
            elif mutate == "wrong-pin":
                checked["registration_sha256"] = "0" * 64
            else:
                checked["capture_authentication"] = "authenticated"
            with self.subTest(mutation=mutate), patch.object(ledger.native, "verify", return_value=checked):
                with self.assertRaises(ValueError):
                    ledger.audit_packet(self.packet, self.pin)

    def test_cli_rejects_output_inside_packet_including_directory_aliases(self):
        nested = self.packet / "nested"
        nested.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(self.packet, target_is_directory=True)
        folded = self.packet.with_name("PACKET")
        destinations = [self.packet, nested, nested / "..", alias, alias / "nested"]
        if folded.exists() and folded.samefile(self.packet):
            destinations.extend([folded, folded / "nested"])
        args = ["--packet", str(self.packet), "--registration-sha256", self.pin]
        with patch.object(ledger.native, "verify", side_effect=self.parser_verified_summary), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            for directory in destinations:
                with self.subTest(directory=directory):
                    out = directory / "report.json"
                    self.assertEqual(ledger.main([*args, "--out", str(out)]), 2)
                    self.assertFalse(out.exists())
            sibling = self.packet.with_name("packet-report.json")
            self.assertEqual(ledger.main([*args, "--out", str(sibling)]), 0)
            self.assertEqual(json.loads(sibling.read_bytes())["registration_sha256"], self.pin)

    def test_cli_requires_new_output_and_preserves_existing_report(self):
        args = ["--packet", str(self.packet), "--registration-sha256", self.pin, "--out", str(self.out)]
        with patch.object(ledger.native, "verify", side_effect=self.parser_verified_summary), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(ledger.main(args), 0)
            original = self.out.read_bytes()
            self.assertNotEqual(ledger.main(args), 0)
        self.assertEqual(self.out.read_bytes(), original)
        self.assertEqual(json.loads(original)["registration_sha256"], self.pin)


if __name__ == "__main__":
    unittest.main()
