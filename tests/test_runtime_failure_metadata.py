"""Publish failure identity and byte hashes while keeping original diagnostics private."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools import summarize_runtime_failure as failure
from tools.check_k03_timer_host import normalized_commands


ROOT = Path(__file__).resolve().parents[1]
SECRET = "private-host-token /Users/operator/private-workspace"
STAGE = "preemption-2-deadline"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class RuntimeFailureMetadataTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="runtime-failure-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "capture"
        self.root.mkdir()

    def write_bytes(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def write_json(self, name, value):
        return self.write_bytes(name, json.dumps(value).encode("utf-8"))

    def stage_receipts(self, rows):
        self.write_json("stages.json", {"format": "tessryn-runtime-benchmark-stages/v1", "stages": rows})

    def seed_failure(self, *, status="completed", returncode=1):
        self.write_json("result.json", {
            "status": "failed", "failure_stage": STAGE, "reason": SECRET,
            "registration_sha256": "0" * 64,
        })
        registration = self.write_json("registration.json", {"private_machine": SECRET})
        self.stage_receipts([{
            "id": STAGE, "status": status, "returncode": returncode,
            "reason": SECRET, "stdout": {"path": "../../outside.log"},
            "stderr": {"path": SECRET},
        }])
        stage_stdout = self.write_bytes(f".private/{STAGE}-stdout.log", (SECRET + " outer stdout\n").encode())
        stage_stderr = self.write_bytes(f".private/{STAGE}-stderr.log", (SECRET + " outer stderr\n").encode())
        return registration, stage_stdout, stage_stderr

    def assert_no_private_text(self, value):
        serialized = json.dumps(value)
        self.assertNotIn(SECRET, serialized)
        self.assertNotIn("/Users/", serialized)
        self.assertNotIn(str(self.root), serialized)
        self.assertNotIn("outside.log", serialized)

    def assert_unavailable_log(self, row):
        self.assertEqual(row, {"status": "unavailable", "sha256": None, "size_bytes": None})

    def assert_log_matches(self, row, path):
        raw = path.read_bytes()
        self.assertEqual(row, {"status": "retained_locally", "sha256": digest(raw), "size_bytes": len(raw)})

    def test_failed_inner_guest_exit_and_raw_hashes_survive_without_private_text(self):
        registration, stage_stdout, stage_stderr = self.seed_failure()
        self.write_json("preemption/repeat-2/deadline/result.json", {
            "status": "fail", "reason": SECRET,
            "execution": {"status": "completed", "returncode": 35, "reason": SECRET},
        })
        guest_stdout = self.write_bytes("preemption/repeat-2/deadline/stdout.log", (SECRET + " guest stdout\n").encode())
        guest_stderr = self.write_bytes("preemption/repeat-2/deadline/stderr.log", b"")

        value = failure.summarize(self.root)

        self.assertEqual(value["format"], "tessryn-runtime-ci-failure/v2")
        self.assertEqual(value["status"], "failed")
        self.assertEqual(value["raw_host_diagnostics"], "private_not_uploaded")
        self.assertIs(value["hardware_qualified"], False)
        self.assertIs(value["inference_qualified"], False)
        self.assertEqual(value["registration_sha256"], digest(registration.read_bytes()))
        self.assertEqual(value["failure_stage"], STAGE)
        outer = value["stage_receipt"]
        self.assertEqual((outer["status"], outer["returncode"]), ("completed", 1))
        self.assert_log_matches(outer["stdout"], stage_stdout)
        self.assert_log_matches(outer["stderr"], stage_stderr)
        inner = value["preemption_repeats"]["2"]["cases"]["deadline"]
        self.assertEqual((inner["capture_status"], inner["status"], inner["returncode"]),
                         ("fail", "completed", 35))
        self.assert_log_matches(inner["stdout"], guest_stdout)
        self.assert_log_matches(inner["stderr"], guest_stderr)
        self.assertEqual(value["preemption_repeats"]["1"]["cases"]["deadline"]["status"], "unavailable")
        self.assert_no_private_text(value)
        self.assertIn(SECRET.encode(), guest_stdout.read_bytes())

    def test_stage_timeout_remains_distinct_from_missing_inner_evidence(self):
        self.seed_failure(status="timeout", returncode=None)
        value = failure.summarize(self.root)
        self.assertEqual(value["stage_receipt"]["status"], "timeout")
        self.assertIsNone(value["stage_receipt"]["returncode"])
        self.assertEqual(value["preemption_repeats"]["2"]["cases"]["deadline"]["status"], "unavailable")
        self.assert_no_private_text(value)

    def test_both_repeats_keep_independent_case_build_and_host_metadata(self):
        self.seed_failure()
        expected = {}
        for repeat in (1, 2):
            prefix = f"preemption/repeat-{repeat}"
            for case in ("preemption", "budget", "deadline", "forged_irq"):
                failed = repeat == 2 and case == "deadline"
                self.write_json(f"{prefix}/{case}/result.json", {
                    "status": "fail" if failed else "pass", "reason": SECRET,
                    "execution": {"status": "completed", "returncode": 35 if failed else 33},
                })
                for stream in ("stdout", "stderr"):
                    path = self.write_bytes(f"{prefix}/{case}/{stream}.log",
                                            f"{SECRET} repeat {repeat} {case} {stream}\n".encode())
                    expected[repeat, "cases", case, stream] = path
            for build in ("a", "b"):
                receipts = []
                for role in ("core", "scheduler", "preemption", "budget", "deadline", "forged_irq"):
                    receipts.append({"role": role, "status": "completed", "returncode": 0,
                                     "reason": SECRET, "stdout": {"path": SECRET}})
                    logs = f"{prefix}/{build}" + ("" if role in ("core", "scheduler") else f"/{role}")
                    for stream in ("stdout", "stderr"):
                        path = self.write_bytes(f"{logs}/{role}-{stream}.log",
                                                f"{SECRET} repeat {repeat} {build} {role} {stream}\n".encode())
                        expected[repeat, build, role, stream] = path
                self.write_json(f"{prefix}/{build}/manifest.json", {"compile": receipts})
            receipts = []
            for role in normalized_commands():
                receipts.append({"role": role, "status": "completed", "returncode": 0, "reason": SECRET})
                for stream in ("stdout", "stderr"):
                    path = self.write_bytes(f"{prefix}/host/{role}-{stream}.log",
                                            f"{SECRET} repeat {repeat} host {role} {stream}\n".encode())
                    expected[repeat, "host", role, stream] = path
            self.write_json(f"{prefix}/host/result.json", {"receipts": receipts})

        value = failure.summarize(self.root)

        self.assertEqual(value["status"], "failed")
        self.assertEqual(value["failure_stage"], STAGE)
        self.assertEqual(set(value["preemption_repeats"]), {"1", "2"})
        for (repeat, group, role, stream), path in expected.items():
            packet = value["preemption_repeats"][str(repeat)]
            row = packet[group][role] if group in ("cases", "host") else packet["builds"][group][role]
            failed = repeat == 2 and group == "cases" and role == "deadline"
            with self.subTest(repeat=repeat, group=group, role=role, stream=stream):
                self.assertEqual(row["status"], "completed")
                self.assertEqual(row["returncode"], (35 if failed else 33) if group == "cases" else 0)
                if group == "cases":
                    self.assertEqual(row["capture_status"], "fail" if failed else "pass")
                self.assert_log_matches(row[stream], path)
        self.assert_no_private_text(value)

    def test_unknown_or_malformed_stage_cannot_select_paths_or_publish_text(self):
        self.seed_failure()
        self.write_bytes("stages/preemption-2-deadline-stdout.log", b"sanitized placeholder\n")
        for stage in (SECRET, "../../outside.log", "preemption-2-deadline/../../outside.log", [SECRET], None):
            with self.subTest(stage=stage):
                self.write_json("result.json", {"failure_stage": stage, "reason": SECRET})
                value = failure.summarize(self.root)
                self.assertEqual(value["failure_stage"], "unavailable")
                self.assertEqual(value["stage_receipt"]["status"], "unavailable")
                self.assertIsNone(value["stage_receipt"]["returncode"])
                self.assert_unavailable_log(value["stage_receipt"]["stdout"])
                self.assert_unavailable_log(value["stage_receipt"]["stderr"])
                self.assert_no_private_text(value)

    def test_arbitrary_child_status_returncode_and_log_references_are_not_published(self):
        self.seed_failure()
        self.stage_receipts([{"id": STAGE, "status": SECRET, "returncode": True,
                              "stdout": {"path": "../../outside.log"}, "reason": SECRET}])
        self.write_json("preemption/repeat-2/deadline/result.json", {
            "status": SECRET, "reason": SECRET,
            "execution": {"status": [SECRET], "returncode": SECRET, "reason": SECRET},
        })
        value = failure.summarize(self.root)
        self.assertEqual(value["failure_stage"], STAGE)
        self.assertEqual(value["stage_receipt"]["status"], "unavailable")
        self.assertIsNone(value["stage_receipt"]["returncode"])
        self.assert_log_matches(value["stage_receipt"]["stdout"], self.root / f".private/{STAGE}-stdout.log")
        inner = value["preemption_repeats"]["2"]["cases"]["deadline"]
        self.assertEqual(inner["capture_status"], "unavailable")
        self.assertEqual(inner["status"], "unavailable")
        self.assertIsNone(inner["returncode"])
        self.assert_no_private_text(value)

    def test_duplicate_receipts_or_wrong_receipt_format_do_not_select_a_child(self):
        self.seed_failure()
        row = {"id": STAGE, "status": "completed", "returncode": 1}
        variants = [
            {"format": "tessryn-runtime-benchmark-stages/v1", "stages": [row, row.copy()]},
            {"format": SECRET, "stages": [row]},
        ]
        for receipts in variants:
            with self.subTest(receipts=receipts):
                self.write_json("stages.json", receipts)
                value = failure.summarize(self.root)
                self.assertEqual(value["stage_receipt"]["status"], "unavailable")
                self.assertIsNone(value["stage_receipt"]["returncode"])
                self.assert_no_private_text(value)

    def test_combined_verification_uses_its_dedicated_receipt(self):
        self.write_json("result.json", {"failure_stage": "combined-verification"})
        self.write_json("verification-receipt.json", {
            "id": "combined-verification", "status": "log_limit", "returncode": -15,
            "reason": SECRET,
        })
        stdout = self.write_bytes(".private/combined-verification-stdout.log", SECRET.encode())
        value = failure.summarize(self.root)
        self.assertEqual(value["failure_stage"], "combined-verification")
        self.assertEqual((value["stage_receipt"]["status"], value["stage_receipt"]["returncode"]),
                         ("log_limit", -15))
        self.assert_log_matches(value["stage_receipt"]["stdout"], stdout)
        self.assert_no_private_text(value)

    def test_missing_malformed_and_deeply_nested_metadata_is_explicitly_unavailable(self):
        for raw in (None, b"{" + SECRET.encode(), b"[" * 2000 + b"0" + b"]" * 2000):
            with self.subTest(raw=None if raw is None else len(raw)):
                for name in ("result.json", "stages.json"):
                    if raw is not None:
                        self.write_bytes(name, raw)
                value = failure.summarize(self.root)
                self.assertEqual(value["failure_stage"], "unavailable")
                self.assertIsNone(value["registration_sha256"])
                self.assertEqual(value["stage_receipt"]["status"], "unavailable")
                self.assert_unavailable_log(value["stage_receipt"]["stdout"])
                self.assertEqual(value["preemption_repeats"]["1"]["cases"]["deadline"]["capture_status"], "unavailable")
                self.assert_no_private_text(value)

    def test_symlinked_registration_and_logs_are_unavailable(self):
        registration, stage_stdout, _ = self.seed_failure()
        original_registration = registration.read_bytes()
        external = self.root.parent / "private-file"
        external.write_bytes(original_registration)
        registration.unlink()
        registration.symlink_to(external)
        stage_stdout.unlink()
        stage_stdout.symlink_to(external)
        value = failure.summarize(self.root)
        self.assertIsNone(value["registration_sha256"])
        self.assert_unavailable_log(value["stage_receipt"]["stdout"])
        self.assert_no_private_text(value)
        self.assertEqual(external.read_bytes(), original_registration)

    def test_oversized_registration_and_raw_log_are_unavailable(self):
        _, stdout, _ = self.seed_failure()
        self.write_bytes("registration.json", b"x" * ((2 << 20) + 1))
        stdout.write_bytes(b"x" * ((1 << 20) + 1))
        value = failure.summarize(self.root)
        self.assertIsNone(value["registration_sha256"])
        self.assert_unavailable_log(value["stage_receipt"]["stdout"])

    def test_cli_writes_metadata_without_printing_raw_diagnostics(self):
        self.seed_failure()
        command = [sys.executable, "-B", str(ROOT / "tools/summarize_runtime_failure.py"),
                   "--root", str(self.root)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        value = json.loads((self.root / "ci-failure.json").read_bytes())
        self.assertEqual(value, failure.summarize(self.root))
        self.assert_no_private_text(value)
        self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
        self.assertNotIn(str(self.root).encode(), result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
