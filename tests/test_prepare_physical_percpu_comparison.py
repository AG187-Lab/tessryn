"""Check the physical comparison gate with synthetic inputs and no device access."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "planning/physical-percpu-comparison.json"
TOOL = ROOT / "tools/prepare_physical_percpu_comparison.py"
SOURCE_PROFILE = ROOT / "planning/scheduled-arrival-profile.json"


class PreparePhysicalComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.template = json.loads(TEMPLATE.read_bytes())

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(TOOL), *map(str, args)],
            cwd=ROOT, capture_output=True, timeout=10,
        )

    def write_registration(self, registration):
        path = self.root / TEMPLATE.name
        path.write_text(json.dumps(registration), encoding="utf-8")
        return path

    def synthetic_ref(self, name):
        data = f"synthetic test fixture for {name}\n".encode("ascii")
        (self.root / name).write_bytes(data)
        return {"path": name, "sha256": hashlib.sha256(data).hexdigest()}

    def fill_registration(self):
        self.template["target"] = {
            "kind": "owned_lab", "architecture": "x86_64", "profile": "lab-example",
        }
        self.template["runtime"] = {
            "source_revision": "a" * 40,
            "selector": "uefi_boot_input",
            "image": self.synthetic_ref("boot.img"),
        }
        self.template["prerequisites"] = {
            field: self.synthetic_ref(f"{field}.txt")
            for field in ("owner_approval", "platform_admission", "recovery_rehearsal",
                          "native_preflight", "clock_calibration")
        }
        return self.template

    def test_default_plan_is_blocked_and_keeps_the_balanced_boot_order(self):
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        plan = json.loads(result.stdout)
        self.assertEqual(plan["status"], "blocked")
        self.assertIs(plan["measurement_authorized"], False)
        source = SOURCE_PROFILE.read_bytes()
        self.assertEqual(plan["source_profile"]["sha256"],
                         hashlib.sha256(source).hexdigest())
        for case, offers in json.loads(source)["scenarios"].items():
            with self.subTest(case=case):
                self.assertEqual(plan["offers"][case], offers)
                canonical = (json.dumps(offers, sort_keys=True, indent=2) + "\n").encode("ascii")
                self.assertEqual(plan["offer_sha256"][case], hashlib.sha256(canonical).hexdigest())
        self.assertEqual([(row["case"], row["quantum"]) for row in plan["runs"]], [
            ("directed", 4),
            ("steady", 4), ("steady", 16), ("steady", 16), ("steady", 4),
            ("burst", 4), ("burst", 16), ("burst", 16), ("burst", 4),
            ("overload", 4), ("overload", 16), ("overload", 16), ("overload", 4),
        ])

    def test_require_complete_distinguishes_a_blocked_plan_from_success(self):
        result = self.run_tool("--require-complete")
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout)["status"], "blocked")

    def test_partial_registration_cannot_publish_a_plan(self):
        registration = self.write_registration({"format": self.template["format"]})
        output = self.root / "plan.json"
        result = self.run_tool("--registration", registration, "--out", output)
        self.assertEqual(result.returncode, 2, result.stderr.decode())
        self.assertFalse(output.exists())

    def test_qemu_and_aws_cannot_replace_the_physical_target(self):
        registration = self.fill_registration()
        for kind in ("qemu", "aws"):
            with self.subTest(kind=kind):
                registration["target"]["kind"] = kind
                result = self.run_tool("--registration", self.write_registration(registration))
                self.assertEqual(result.returncode, 2, result.stderr.decode())

    def test_mismatched_source_profile_digest_is_malformed(self):
        self.template["source_profile_sha256"] = "0" * 64
        result = self.run_tool("--registration", self.write_registration(self.template))
        self.assertEqual(result.returncode, 2, result.stderr.decode())

    def test_verified_files_complete_registration_without_authorizing_measurement(self):
        registration = self.fill_registration()
        calibration = registration["prerequisites"]["clock_calibration"]
        registration["prerequisites"]["clock_calibration"] = None
        result = self.run_tool("--registration", self.write_registration(registration), "--require-complete")
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        plan = json.loads(result.stdout)
        self.assertEqual(plan["status"], "blocked")
        self.assertEqual(plan["missing"], ["prerequisites.clock_calibration"])
        self.assertIs(plan["measurement_authorized"], False)

        registration["prerequisites"]["clock_calibration"] = calibration
        result = self.run_tool("--registration", self.write_registration(registration), "--require-complete")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        plan = json.loads(result.stdout)
        self.assertEqual(plan["status"], "registration-complete")
        self.assertEqual(plan["missing"], [])
        self.assertIs(plan["measurement_authorized"], False)
        self.assertNotIn(str(self.root).encode(), result.stdout)

    def test_changed_or_missing_private_evidence_is_malformed(self):
        registration = self.fill_registration()
        path = self.write_registration(registration)
        calibration = self.root / registration["prerequisites"]["clock_calibration"]["path"]
        calibration.write_bytes(b"different local bytes\n")
        changed = self.run_tool("--registration", path, "--require-complete")
        self.assertEqual(changed.returncode, 2, changed.stderr.decode())
        calibration.unlink()
        missing = self.run_tool("--registration", path, "--require-complete")
        self.assertEqual(missing.returncode, 2, missing.stderr.decode())

    def test_case_only_evidence_paths_cannot_count_as_separate_files(self):
        registration = self.fill_registration()
        prerequisites = registration["prerequisites"]
        first = prerequisites["owner_approval"]
        alias = first["path"].upper()
        (self.root / alias).write_bytes((self.root / first["path"]).read_bytes())
        prerequisites["platform_admission"] = {"path": alias, "sha256": first["sha256"]}
        result = self.run_tool("--registration", self.write_registration(registration))
        self.assertEqual(result.returncode, 2, result.stderr.decode())
        self.assertIn(b"distinct file", result.stderr)


if __name__ == "__main__":
    unittest.main()
