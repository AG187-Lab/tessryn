"""Audit declared campaign collections using synthetic marker captures.

These fixtures establish offline consistency only and never represent boots.
"""

import copy
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.test_percpu_workload_capture import changed_file, digest, encoded, transcript
from tools import percpu_campaign_audit as campaign
from tools import percpu_workload_capture as capture
from tools import percpu_workload_media as media


ROOT = Path(__file__).resolve().parents[1]


class CampaignAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="campaign-audit-fixture-")
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name).resolve()
        probe = cls.root / "probe"
        image = probe / "image/BOOTX64.EFI"
        image.parent.mkdir(parents=True)
        image.write_bytes(b"synthetic campaign-audit EFI fixture\n")
        registration = encoded({
            "format": "tessryn-k03-workload-media-probe/v1",
            "source": {"revision": "a" * 40, "dirty": False},
            "workload_sha256": media.PROFILE_SHA256,
            "artifacts": [{"path": "image/BOOTX64.EFI", "sha256": digest(image.read_bytes()),
                           "size_bytes": image.stat().st_size}],
            "measurement_authorized": False, "physical_qualified": False,
        })
        (probe / "registration.json").write_bytes(registration)
        cls.registration_sha256 = digest(registration)
        cls.bundle = cls.root / "media"
        cls.manifest = media.build_media(probe, cls.registration_sha256, cls.bundle)
        cls.entries = []
        cls.raw_captures = {}
        cls.receipts = {}
        for slot in range(1, 14):
            run = cls.manifest["runs"][slot - 1]
            selected = cls.manifest["media"][run["media"]]
            scenario, quantum = bytes.fromhex(selected["selector_hex"])
            raw = transcript(scenario, quantum).replace(
                b"fixture-body-not-runtime-evidence",
                f"fixture-body-not-runtime-evidence boot={slot}".encode("ascii"),
            )
            packet = cls.root / "baseline" / f"slot-{slot:02d}"
            packet.mkdir(parents=True)
            receipt = capture.receipt(cls.manifest, cls.registration_sha256, slot,
                                      selected["iso"]["sha256"], raw, "completed", "fixture")
            (packet / "capture.log").write_bytes(raw)
            (packet / "receipt.json").write_bytes(encoded(receipt))
            cls.raw_captures[slot] = raw
            cls.receipts[slot] = receipt
            cls.entries.append({"packet": packet.relative_to(cls.root).as_posix(),
                                "receipt_sha256": digest(encoded(receipt))})

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="variant-", dir=self.root)
        self.addCleanup(temporary.cleanup)
        self.variants = Path(temporary.name)
        self.index_path = self.root / f"{self._testMethodName}.json"
        self.addCleanup(self.index_path.unlink, missing_ok=True)

    def index(self, entries=None):
        return {"format": "tessryn-percpu-campaign-index/v1",
                "canonical_manifest_sha256": digest(encoded(self.manifest)),
                "attempts": copy.deepcopy(self.entries if entries is None else entries)}

    def audit(self, index=None):
        self.index_path.write_bytes(encoded(self.index() if index is None else index))
        return campaign.audit_campaign(self.bundle, self.registration_sha256, self.index_path)

    def attempt(self, name, slot, *, outcome="completed", origin="fixture", raw=None, iso=None):
        raw = self.raw_captures[slot] if raw is None else raw
        run = self.manifest["runs"][slot - 1]
        selected = self.manifest["media"][run["media"]]
        receipt = capture.receipt(self.manifest, self.registration_sha256, slot,
                                  selected["iso"]["sha256"] if iso is None else iso,
                                  raw, outcome, origin)
        packet = self.variants / name
        packet.mkdir()
        (packet / "capture.log").write_bytes(raw)
        (packet / "receipt.json").write_bytes(encoded(receipt))
        return {"packet": packet.relative_to(self.root).as_posix(),
                "receipt_sha256": digest(encoded(receipt))}

    def test_thirteen_distinct_ordered_completed_attempts_remain_unqualified(self):
        result = self.audit()
        self.assertEqual(result["status"], "complete")
        self.assertTrue(result["order_matches"])
        self.assertEqual(len(result["attempts"]), 13)
        self.assertEqual([row["slot"] for row in result["attempts"]], list(range(1, 14)))
        self.assertEqual({row["capture_sha256"] for row in result["attempts"]},
                         {digest(raw) for raw in self.raw_captures.values()})
        self.assertEqual(result["capture_authentication"], "unverified_offline")
        self.assertIs(result["physical_qualified"], False)
        self.assertIs(result["measurement_authorized"], False)

    def test_media_reconstruction_work_does_not_grow_with_packet_count(self):
        work = []
        for entries, status in ((self.entries[:1], "review-required"),
                                (self.entries, "complete")):
            with self.subTest(packets=len(entries)), \
                    patch.object(media, "verify", wraps=media.verify) as verified, \
                    patch.object(media, "media_row", wraps=media.media_row) as rebuilt:
                result = self.audit(self.index(entries))
                self.assertEqual(result["status"], status)
                self.assertEqual(len(result["attempts"]), len(entries))
                work.append((verified.call_count, rebuilt.call_count))
        # Both passes really reconstruct every canonical ISO; packet checks must
        # not repeat that work or replace either pass with a cached manifest.
        self.assertEqual(work, [(2, 2 * len(self.manifest["media"]))] * 2)

    def test_media_changed_after_packet_verification_is_rejected_by_final_pass(self):
        # Slot 2 uses steady-4. Changing an unrelated ISO must still invalidate
        # the entire bundle after a successfully verified receipt.
        iso = self.bundle / self.manifest["media"]["overload-16"]["iso"]["path"]
        original = iso.read_bytes()
        corrupted = original[:-1] + bytes((original[-1] ^ 1,))
        original_verify = capture._verify_packet

        def corrupt_after_verification(out, bundle, registration_sha256):
            result = original_verify(out, bundle, registration_sha256)
            iso.write_bytes(corrupted)
            return result

        with changed_file(iso, original), \
                patch.object(media, "verify", wraps=media.verify) as verified, \
                patch.object(capture, "_verify_packet", side_effect=corrupt_after_verification) as packet:
            with self.assertRaises(ValueError):
                self.audit(self.index([self.entries[1]]))
            self.assertEqual(packet.call_count, 1)
            self.assertEqual(verified.call_count, 2)
        self.assertEqual(iso.read_bytes(), original)

    def test_public_capture_verifier_still_rejects_corruption_in_unrelated_media(self):
        iso = self.bundle / self.manifest["media"]["overload-16"]["iso"]["path"]
        original = iso.read_bytes()
        with changed_file(iso, original[:-1] + bytes((original[-1] ^ 1,))), \
                patch.object(capture, "_verify_packet", wraps=capture._verify_packet) as packet:
            with self.assertRaises(ValueError):
                capture.verify(self.root / self.entries[1]["packet"],
                               self.bundle, self.registration_sha256)
            packet.assert_not_called()
        self.assertEqual(iso.read_bytes(), original)

    def test_empty_and_incomplete_collections_report_missing_slots(self):
        for omitted in (list(range(1, 14)), [7]):
            entries = [row for slot, row in enumerate(self.entries, 1) if slot not in omitted]
            with self.subTest(omitted=omitted):
                result = self.audit(self.index(entries))
                self.assertEqual(result["status"], "review-required")
                self.assertEqual(result["missing_slots"], omitted)
                self.assertFalse(result["order_matches"])
                self.assertEqual(result["retry_slots"], [])

    def test_a_failed_attempt_stays_visible_when_its_retry_completes(self):
        partial = b"TESSRYN_K01_ENTRY\nTESSRYN_K01_FAIL reason=fixture\n"
        failed = self.attempt("failed-slot-7", 7, outcome="failed", raw=partial)
        entries = [*self.entries[:6], failed, *self.entries[6:]]
        result = self.audit(self.index(entries))
        self.assertEqual(result["status"], "review-required")
        self.assertEqual(result["missing_slots"], [])
        self.assertEqual(result["retry_slots"], [7])
        self.assertEqual(result["failed_attempts"], [7])
        self.assertEqual(result["invalid_capture_attempts"], [7])
        self.assertEqual([row["declared_outcome"] for row in result["attempts"][6:8]],
                         ["failed", "completed"])
        self.assertEqual((self.root / failed["packet"] / "capture.log").read_bytes(), partial)

    def test_mixed_operator_origins_require_review_without_qualifying_any(self):
        entries = copy.deepcopy(self.entries)
        entries[2] = self.attempt("physical-declaration", 3, origin="physical_operator")
        result = self.audit(self.index(entries))
        self.assertEqual(result["status"], "review-required")
        self.assertIs(result["mixed_origins"], True)
        self.assertTrue(result["order_matches"])
        self.assertEqual(result["failed_attempts"], [])
        self.assertEqual(result["attempts"][2]["origin"], "physical_operator")
        self.assertIs(result["physical_qualified"], False)

    def test_complete_slot_inventory_does_not_hide_declared_order_changes(self):
        entries = copy.deepcopy(self.entries)
        entries[1], entries[2] = entries[2], entries[1]
        result = self.audit(self.index(entries))
        self.assertEqual(result["status"], "review-required")
        self.assertFalse(result["order_matches"])
        self.assertEqual(result["missing_slots"], [])
        self.assertEqual(result["retry_slots"], [])

    def test_same_capture_in_distinct_abba_slots_is_detected_even_with_distinct_receipts(self):
        entries = copy.deepcopy(self.entries)
        entries[4] = self.attempt("reused-steady-4", 5, raw=self.raw_captures[2])
        result = self.audit(self.index(entries))
        self.assertEqual(result["status"], "review-required")
        self.assertEqual(result["reused_captures"], [[2, 5]])
        self.assertEqual(result["reused_receipts"], [])
        self.assertEqual(result["invalid_capture_attempts"], [])

    def test_repeated_receipt_is_preserved_as_a_retry_and_duplicate(self):
        result = self.audit(self.index([*self.entries, self.entries[1]]))
        self.assertEqual(result["status"], "review-required")
        self.assertEqual(result["reused_receipts"], [[2, 14]])
        self.assertEqual(result["reused_captures"], [[2, 14]])
        self.assertEqual(result["retry_slots"], [2])
        self.assertEqual(len(result["attempts"]), 14)

    def test_empty_unsuccessful_attempts_are_not_misreported_as_reused_captures(self):
        entries = [self.attempt("empty-timeout", 2, outcome="timeout", raw=b""),
                   self.attempt("empty-abort", 3, outcome="aborted", raw=b"")]
        result = self.audit(self.index(entries))
        self.assertEqual(result["status"], "review-required")
        self.assertEqual(result["failed_attempts"], [1, 2])
        self.assertEqual(result["reused_captures"], [])
        self.assertEqual([row["capture_size_bytes"] for row in result["attempts"]], [0, 0])

    def test_wrong_selected_media_and_invalid_completed_trace_stay_rejected(self):
        wrong_iso = self.manifest["media"]["steady-16"]["iso"]["sha256"]
        variants = [self.attempt("wrong-iso", 2, iso=wrong_iso),
                    self.attempt("truncated-completion", 2, raw=self.raw_captures[2][:-1])]
        for entry in variants:
            with self.subTest(packet=entry["packet"]):
                entries = [self.entries[0], entry, *self.entries[2:]]
                result = self.audit(self.index(entries))
                self.assertEqual(result["status"], "review-required")
                self.assertEqual(result["invalid_capture_attempts"], [2])
                self.assertEqual(result["failed_attempts"], [])

    def test_malformed_index_and_packet_path_escape_are_rejected(self):
        for packet in ("../baseline/slot-01", str(self.root / "baseline/slot-01"),
                       "baseline/../baseline/slot-01"):
            index = self.index()
            index["attempts"][0]["packet"] = packet
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                self.audit(index)
        for mutate in ("receipt-digest", "campaign-digest", "unknown-field", "too-many-attempts"):
            index = self.index()
            if mutate == "receipt-digest":
                index["attempts"][0]["receipt_sha256"] = "0" * 64
            elif mutate == "campaign-digest":
                index["canonical_manifest_sha256"] = "0" * 64
            elif mutate == "unknown-field":
                index["skip_validation"] = True
            else:
                index["attempts"] = [self.entries[0]] * 129
            with self.subTest(mutation=mutate), self.assertRaises(ValueError):
                self.audit(index)

    def test_raw_and_rehashed_receipt_tampering_cannot_form_a_campaign(self):
        packet = self.root / self.entries[0]["packet"]
        with changed_file(packet / "capture.log", self.raw_captures[1] + b"changed\n"):
            with self.assertRaises(ValueError):
                self.audit()
        altered = copy.deepcopy(self.receipts[1])
        altered["campaign"]["canonical_manifest_sha256"] = "0" * 64
        raw_receipt = encoded(altered)
        entries = copy.deepcopy(self.entries)
        entries[0]["receipt_sha256"] = digest(raw_receipt)
        with changed_file(packet / "receipt.json", raw_receipt):
            with self.assertRaises(ValueError):
                self.audit(self.index(entries))

    def test_receipt_swaps_during_verification_cannot_evade_the_index_hash(self):
        packet = self.root / self.entries[0]["packet"]
        receipt_path = packet / "receipt.json"
        original_receipt = receipt_path.read_bytes()
        other_receipt = encoded(self.receipts[2])
        original_verify = capture._verify_packet

        def swapped_then_restored(out, bundle, registration_sha256):
            with changed_file(receipt_path, other_receipt), \
                    changed_file(packet / "capture.log", self.raw_captures[2]):
                return original_verify(out, bundle, registration_sha256)

        def changed_after_verification(out, bundle, registration_sha256):
            verified = original_verify(out, bundle, registration_sha256)
            receipt_path.write_bytes(other_receipt)
            return verified

        for verify in (swapped_then_restored, changed_after_verification):
            with self.subTest(mutation=verify.__name__), \
                    changed_file(receipt_path, original_receipt), \
                    patch.object(capture, "_verify_packet", side_effect=verify):
                with self.assertRaises(ValueError):
                    self.audit()
        self.assertEqual(receipt_path.read_bytes(), original_receipt)
        self.assertEqual((packet / "capture.log").read_bytes(), self.raw_captures[1])

    def test_cli_distinguishes_complete_review_required_and_malformed_indexes(self):
        command = [sys.executable, "-B", str(ROOT / "tools/percpu_campaign_audit.py"),
                   "--bundle", str(self.bundle), "--registration-sha256", self.registration_sha256,
                   "--index", str(self.index_path)]
        for entries, expected_code in ((self.entries, 0), ([], 1)):
            with self.subTest(expected_code=expected_code):
                self.index_path.write_bytes(encoded(self.index(entries)))
                result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, expected_code, result.stderr.decode())
                self.assertEqual(json.loads(result.stdout)["status"],
                                 "complete" if expected_code == 0 else "review-required")
        index = self.index()
        index["attempts"][0]["receipt_sha256"] = "0" * 64
        self.index_path.write_bytes(encoded(index))
        rejected = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)
        self.assertEqual(rejected.returncode, 2, rejected.stderr.decode())

    def test_cli_report_preserves_all_verified_inventories(self):
        self.index_path.write_bytes(encoded(self.index()))
        command = ["--bundle", str(self.bundle), "--registration-sha256", self.registration_sha256,
                   "--index", str(self.index_path)]
        packet = self.root / self.entries[-1]["packet"]
        for directory in (packet, self.bundle, self.bundle / "media"):
            out = directory / "report.json"
            with self.subTest(directory=directory), redirect_stderr(io.StringIO()):
                self.assertEqual(campaign.main([*command, "--out", str(out)]), 2)
                self.assertFalse(out.exists())
        sibling = packet.parent / "report.json"
        self.addCleanup(sibling.unlink, missing_ok=True)
        self.assertEqual(campaign.main([*command, "--out", str(sibling)]), 0)
        expected = campaign.audit_campaign(self.bundle, self.registration_sha256, self.index_path)
        self.assertEqual(sibling.read_bytes(), encoded(expected))
        with redirect_stderr(io.StringIO()):
            self.assertEqual(campaign.main([*command, "--out", str(sibling)]), 2)
        self.assertEqual(sibling.read_bytes(), encoded(expected))

    def test_report_writer_rejects_directory_aliases_and_protects_existing_files(self):
        packet = self.variants / "packet"
        nested = packet / "nested"
        nested.mkdir(parents=True)
        alias = self.variants / "alias"
        alias.symlink_to(packet, target_is_directory=True)
        destinations = [packet, nested, alias, alias / "nested", nested / ".."]
        folded = self.variants / "PACKET"
        if folded.exists() and folded.samefile(packet):
            destinations.extend([folded, folded / "nested"])
        for directory in destinations:
            with self.subTest(directory=directory), self.assertRaises((ValueError, OSError)):
                campaign.write_new(directory / "report.json", b"report", outside=[packet])
        self.assertEqual(list(nested.iterdir()), [])
        self.assertFalse((packet / "report.json").exists())
        sibling = self.variants / "packet-report.json"
        campaign.write_new(sibling, b"original", outside=[packet])
        with self.assertRaises(FileExistsError):
            campaign.write_new(sibling, b"replacement", outside=[packet])
        self.assertEqual(sibling.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
