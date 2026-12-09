"""Exercise offline transport intake with synthetic EFI and transcript fixtures.

The transcripts are marker fixtures, not native execution or timing evidence.
"""

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools import percpu_workload_capture as capture
from tools import percpu_workload_media as media


ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


def transcript(scenario=0, quantum=4):
    return (
        "\x1b[2J\x1b[01;01HUEFI firmware fixture\r\n"
        "TESSRYN_K01_ENTRY\r\n"
        "TESSRYN_K01_EXIT_BOOT_SERVICES_OK\r\n"
        f"TESSRYN_K03_WORKLOAD_BEGIN scenario={scenario} quantum={quantum} epoch=100 "
        "tick_ns=10000000 quantum_unit_ns=20000000 unit_iterations=64000 "
        "worker_cpu=1 worker_slot=0 jobs=8 limit_ns=30000000000 run_limit_ns=24000000000\r\n"
        "TESSRYN_K03_WORKLOAD_OFFER fixture-body-not-runtime-evidence\r\n"
        "TESSRYN_K03_WORKLOAD_PASS offers=8 cancels=0 completions=8 canceled=0 stops=22 end=1000\r\n"
    ).encode("ascii")


@contextmanager
def changed_file(path, data):
    original = path.read_bytes()
    path.write_bytes(data)
    try:
        yield
    finally:
        path.write_bytes(original)


class WorkloadCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="percpu-capture-fixture-")
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name).resolve()
        cls.probe = cls.root / "probe"
        image = cls.probe / "image/BOOTX64.EFI"
        image.parent.mkdir(parents=True)
        image.write_bytes(b"synthetic EFI capture fixture\n")
        registration = encoded({
            "format": "tessryn-k03-workload-media-probe/v1",
            "source": {"revision": "a" * 40, "dirty": False},
            "workload_sha256": media.PROFILE_SHA256,
            "artifacts": [{"path": "image/BOOTX64.EFI", "sha256": digest(image.read_bytes()),
                           "size_bytes": image.stat().st_size}],
            "measurement_authorized": False, "physical_qualified": False,
        })
        (cls.probe / "registration.json").write_bytes(registration)
        cls.registration_sha256 = digest(registration)
        cls.bundle = cls.root / "media"
        cls.manifest = media.build_media(cls.probe, cls.registration_sha256, cls.bundle)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="attempt-", dir=self.root)
        self.addCleanup(temporary.cleanup)
        self.attempt = Path(temporary.name)
        self.raw = self.attempt / "raw.log"
        self.raw.write_bytes(transcript())
        self.packet = self.attempt / "packet"

    def selected_iso(self, slot=2):
        run = self.manifest["runs"][slot - 1]
        return self.manifest["media"][run["media"]]["iso"]["sha256"]

    def intake(self, slot=2, outcome="completed", origin="fixture", iso=None, out=None):
        return capture.intake(self.bundle, self.registration_sha256, slot,
                              self.selected_iso(slot) if iso is None else iso,
                              self.raw, outcome, origin, self.packet if out is None else out)

    def verify(self):
        return capture.verify(self.packet, self.bundle, self.registration_sha256)

    def test_frozen_slots_bind_raw_capture_and_media_without_qualification(self):
        for slot, run in enumerate(self.manifest["runs"], 1):
            selected = self.manifest["media"][run["media"]]
            scenario, quantum = bytes.fromhex(selected["selector_hex"])
            data = transcript(scenario, quantum)
            self.raw.write_bytes(data)
            packet = self.attempt / f"slot-{slot}"
            receipt = self.intake(slot, out=packet)
            self.assertEqual(capture.verify(packet, self.bundle, self.registration_sha256), receipt)
            self.assertEqual((packet / "capture.log").read_bytes(), data)
            self.assertEqual(receipt["run"]["number"], slot)
            self.assertEqual(receipt["run"]["iso"], selected["iso"])
            self.assertEqual(receipt["selected_iso_sha256"], selected["iso"]["sha256"])
            self.assertEqual(receipt["media_binding"], {"status": "matched", "reason": None})
            self.assertEqual(receipt["run"]["selector_sha256"], selected["selector_sha256"])
            self.assertEqual(receipt["campaign"]["probe_registration_sha256"], self.registration_sha256)
            self.assertEqual(receipt["campaign"]["canonical_manifest_sha256"], digest(encoded(self.manifest)))
            self.assertEqual(receipt["campaign"]["source_revision"], "a" * 40)
            self.assertEqual(receipt["campaign"]["profile_sha256"], media.PROFILE_SHA256)
            self.assertEqual(receipt["campaign"]["image"], self.manifest["image"])
            self.assertEqual(receipt["capture"], {"path": "capture.log", "sha256": digest(data),
                                                   "size_bytes": len(data)})
            self.assertEqual(receipt["transcript"]["status"], "complete")
            self.assertEqual(receipt["capture_authentication"], "unverified_offline")
            self.assertIs(receipt["physical_qualified"], False)
            self.assertIs(receipt["measurement_authorized"], False)

    def test_repeated_abba_media_retains_distinct_declared_slot_numbers(self):
        first = self.intake(2, out=self.attempt / "first")
        repeated = self.intake(5, out=self.attempt / "repeated")
        self.assertEqual(first["run"]["iso"], repeated["run"]["iso"])
        self.assertEqual(first["capture"], repeated["capture"])
        self.assertNotEqual(first["run"]["number"], repeated["run"]["number"])
        # Offline intake binds declarations; it cannot authenticate fresh boots.

    def test_invalid_iso_digest_or_slot_rejects_before_output(self):
        for slot, iso in ((2, "not-a-digest"), (0, "0" * 64), (14, "0" * 64),
                          (True, "0" * 64), (2, "A" * 64)):
            with self.subTest(slot=slot, iso=iso):
                with self.assertRaises(ValueError):
                    self.intake(slot, iso=iso)
                self.assertFalse(self.packet.exists())

    def test_wrong_selected_iso_is_retained_as_rejected_for_every_outcome(self):
        for outcome in capture.OUTCOMES:
            receipt = self.intake(outcome=outcome, iso=self.selected_iso(3), out=self.attempt / outcome)
            self.assertEqual(receipt["selected_iso_sha256"], self.selected_iso(3))
            self.assertEqual(receipt["run"]["iso"]["sha256"], self.selected_iso(2))
            self.assertEqual(receipt["media_binding"], {"status": "rejected", "reason": "selected-iso-differs-from-slot"})
            self.assertTrue(capture.attempt_rejected(receipt))
            self.assertEqual((self.attempt / outcome / "capture.log").read_bytes(), self.raw.read_bytes())
            self.assertEqual(capture.verify(self.attempt / outcome, self.bundle, self.registration_sha256), receipt)

    def test_completed_wrong_selector_is_retained_and_rejected(self):
        for data in (transcript(0, 16), transcript(1, 4)):
            self.raw.write_bytes(data)
            packet = self.attempt / digest(data)
            receipt = self.intake(out=packet)
            self.assertEqual(receipt["declared_outcome"], "completed")
            self.assertEqual(receipt["transcript"], {"status": "rejected", "reason": "selector-differs-from-slot"})
            self.assertTrue(capture.completed_capture_rejected(receipt))
            self.assertEqual((packet / "capture.log").read_bytes(), data)
            self.assertEqual(capture.verify(packet, self.bundle, self.registration_sha256), receipt)

    def test_malformed_completed_transcripts_are_retained_without_completion(self):
        good = transcript()
        variants = {
            "duplicate-boot": good + good,
            "duplicate-begin": good.replace(b"TESSRYN_K03_WORKLOAD_PASS", good.splitlines()[3] + b"\nTESSRYN_K03_WORKLOAD_PASS"),
            "duplicate-terminal": good + good.splitlines()[-1] + b"\n",
            "missing-entry": good.replace(b"TESSRYN_K01_ENTRY\r\n", b""),
            "missing-begin": b"\n".join(line for line in good.splitlines() if b"WORKLOAD_BEGIN" not in line) + b"\n",
            "truncated": good[:-1],
            "partial-pass": good[:good.index(b"TESSRYN_K03_WORKLOAD_PASS")] + b"TESSRYN_K03_WORKLOAD_PASS offers=8\n",
            "trailing-output": good + b"unexpected output\n",
            "corrupted-marker": good.replace(b"WORKLOAD_BEGIN", b"WORKLOAD_BE\x1b[0mGIN"),
            "kernel-failure": good.replace(b"TESSRYN_K03_WORKLOAD_OFFER", b"TESSRYN_K01_FAIL reason=fixture\nTESSRYN_K03_WORKLOAD_OFFER"),
            "pass-before-begin": good.splitlines()[-1] + b"\n" + good,
        }
        for name, data in variants.items():
            with self.subTest(name=name):
                self.raw.write_bytes(data)
                packet = self.attempt / name
                receipt = self.intake(out=packet)
                self.assertEqual(receipt["transcript"]["status"], "rejected")
                self.assertTrue(capture.completed_capture_rejected(receipt))
                self.assertEqual((packet / "capture.log").read_bytes(), data)

    def test_unsuccessful_outcomes_preserve_empty_binary_and_partial_raw_bytes(self):
        for outcome in ("failed", "timeout", "aborted"):
            for data in (b"", b"\x00\xffpartial damaged record", transcript()[:-29]):
                with self.subTest(outcome=outcome, data=data[:8]):
                    self.raw.write_bytes(data)
                    packet = self.attempt / f"{outcome}-{digest(data)}"
                    receipt = self.intake(outcome=outcome, out=packet)
                    self.assertEqual(receipt["declared_outcome"], outcome)
                    self.assertFalse(capture.completed_capture_rejected(receipt))
                    self.assertEqual((packet / "capture.log").read_bytes(), data)
                    self.assertEqual(capture.verify(packet, self.bundle, self.registration_sha256), receipt)

    def test_explicit_origins_remain_unverified_and_outcome_is_separate(self):
        for origin in capture.ORIGINS:
            receipt = self.intake(origin=origin, outcome="failed", out=self.attempt / origin)
            self.assertEqual(receipt["origin"], origin)
            self.assertEqual(receipt["declared_outcome"], "failed")
            self.assertEqual(receipt["transcript"]["status"], "complete")
            self.assertIs(receipt["physical_qualified"], False)
            self.assertIs(receipt["measurement_authorized"], False)
        for outcome, origin in ((None, "fixture"), ("pass", "fixture"), ("completed", None),
                                ("completed", "physical_hardware")):
            with self.assertRaises(ValueError):
                self.intake(outcome=outcome, origin=origin)
            self.assertFalse(self.packet.exists())

    def test_external_anchor_and_corrupted_media_reject_before_output(self):
        with self.assertRaises(ValueError):
            capture.intake(self.bundle, "0" * 64, 2, self.selected_iso(), self.raw,
                           "completed", "fixture", self.packet)
        iso = self.bundle / self.manifest["media"]["steady-4"]["iso"]["path"]
        original = iso.read_bytes()
        with changed_file(iso, original[:-1] + bytes((original[-1] ^ 1,))):
            with self.assertRaises(ValueError):
                self.intake()
        self.assertFalse(self.packet.exists())

    def test_offline_verification_detects_raw_receipt_scope_and_inventory_tampering(self):
        receipt = self.intake()
        with changed_file(self.packet / "capture.log", transcript(1, 4)):
            with self.assertRaises(ValueError):
                self.verify()
        for field, value in (("physical_qualified", True), ("measurement_authorized", True),
                             ("capture_authentication", "authenticated"), ("extra", 1)):
            altered = {**receipt, field: value}
            with changed_file(self.packet / "receipt.json", encoded(altered)):
                with self.assertRaises(ValueError):
                    self.verify()
        altered = json.loads(encoded(receipt))
        altered["run"]["number"] = 3
        with changed_file(self.packet / "receipt.json", encoded(altered)):
            with self.assertRaises(ValueError):
                self.verify()
        (self.packet / "extra.log").write_bytes(b"unexpected\n")
        with self.assertRaises(ValueError):
            self.verify()

    def test_existing_output_is_preserved(self):
        self.packet.mkdir()
        marker = self.packet / "operator-note.txt"
        marker.write_bytes(b"do not overwrite\n")
        with self.assertRaises(FileExistsError):
            self.intake()
        self.assertEqual(list(self.packet.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"do not overwrite\n")

    def test_rejects_aliases_and_oversized_capture_before_output(self):
        alias = self.attempt / "raw-alias"
        alias.hardlink_to(self.raw)
        with self.assertRaisesRegex(ValueError, "unaliased"):
            self.intake()
        alias.unlink()
        original = self.raw.read_bytes()
        self.raw.unlink()
        alias.write_bytes(original)
        self.raw.symlink_to(alias)
        with self.assertRaises(OSError):
            self.intake()
        self.raw.unlink()
        self.raw.write_bytes(b"x" * (capture.MAX_LOG_BYTES + 1))
        with self.assertRaises(ValueError):
            self.intake()
        self.assertFalse(self.packet.exists())

    def test_offline_verification_rejects_aliased_retained_files(self):
        self.intake()
        for name in ("capture.log", "receipt.json"):
            path = self.packet / name
            alias = self.attempt / name
            alias.hardlink_to(path)
            with self.assertRaisesRegex(ValueError, "unaliased"):
                self.verify()
            alias.unlink()
            original = path.read_bytes()
            path.unlink()
            alias.write_bytes(original)
            path.symlink_to(alias)
            with self.assertRaises(OSError):
                self.verify()
            path.unlink()
            path.write_bytes(original)
            alias.unlink()

    def command(self, *args):
        return subprocess.run([sys.executable, "-B", str(ROOT / "tools/percpu_workload_capture.py"),
                               "--media", str(self.bundle), "--registration-sha256", self.registration_sha256,
                               *map(str, args)], cwd=ROOT, capture_output=True, timeout=30)

    def test_cli_retains_and_verifies_capture_and_requires_explicit_inputs(self):
        missing = self.command("--capture", self.raw)
        self.assertNotEqual(missing.returncode, 0)
        self.assertFalse(self.packet.exists())
        result = self.command("--capture", self.raw, "--slot", 2, "--selected-iso-sha256", self.selected_iso(),
                              "--outcome", "completed", "--origin", "qemu_rehearsal", "--out", self.packet)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout)["status"], "retained")
        self.assertEqual(json.loads(result.stdout)["receipt_sha256"], digest((self.packet / "receipt.json").read_bytes()))
        verified = self.command("--verify", self.packet)
        self.assertEqual(verified.returncode, 0, verified.stderr.decode())
        self.assertEqual(json.loads(verified.stdout)["origin"], "qemu_rehearsal")
        self.assertEqual(json.loads(verified.stdout)["receipt_sha256"], json.loads(result.stdout)["receipt_sha256"])

    def test_cli_completed_rejection_exits_nonzero_with_retained_raw_and_receipt(self):
        self.raw.write_bytes(transcript()[:-1])
        result = self.command("--capture", self.raw, "--slot", 2, "--selected-iso-sha256", self.selected_iso(),
                              "--outcome", "completed", "--origin", "fixture", "--out", self.packet)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout)["status"], "retained-attempt-rejected")
        self.assertEqual((self.packet / "capture.log").read_bytes(), self.raw.read_bytes())
        verified = self.command("--verify", self.packet)
        self.assertEqual(verified.returncode, 1, verified.stderr.decode())
        self.assertEqual(self.verify()["declared_outcome"], "completed")

    def test_cli_failed_attempt_with_wrong_iso_is_retained_but_exits_nonzero(self):
        result = self.command("--capture", self.raw, "--slot", 2, "--selected-iso-sha256", self.selected_iso(3),
                              "--outcome", "failed", "--origin", "physical_operator", "--out", self.packet)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        summary = json.loads(result.stdout)
        self.assertEqual(summary["status"], "retained-attempt-rejected")
        self.assertEqual(summary["media_binding"]["status"], "rejected")
        self.assertEqual(self.verify()["selected_iso_sha256"], self.selected_iso(3))


if __name__ == "__main__":
    unittest.main()
