"""Verify media bindings with synthetic EFI bytes and real FAT16/El Torito ISOs."""

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools import percpu_workload_media as media


ROOT = Path(__file__).resolve().parents[1]
PROFILE_SHA256 = "940916c8f90de732bfff6848dcf43e806c6b1efda53f67704a752fd32f4e1cbe"
REVISION = "a" * 40
SELECTORS = {
    "directed-4": b"\x03\x04",
    "steady-4": b"\x00\x04",
    "steady-16": b"\x00\x10",
    "burst-4": b"\x01\x04",
    "burst-16": b"\x01\x10",
    "overload-4": b"\x02\x04",
    "overload-16": b"\x02\x10",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


@contextmanager
def changed_file(path, data):
    original = path.read_bytes()
    path.write_bytes(data)
    try:
        yield
    finally:
        path.write_bytes(original)


class WorkloadMediaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="percpu-media-test-")
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name).resolve()
        cls.probe = cls.root / "probe"
        image = cls.probe / "image/BOOTX64.EFI"
        image.parent.mkdir(parents=True)
        cls.efi_bytes = b"synthetic EFI fixture\n" + bytes(range(256)) * 5
        image.write_bytes(cls.efi_bytes)
        registration = {
            "format": "tessryn-k03-workload-media-probe/v1",
            "source": {"revision": REVISION, "dirty": False},
            "workload_sha256": PROFILE_SHA256,
            "artifacts": [{"path": "image/BOOTX64.EFI", "sha256": digest(cls.efi_bytes),
                           "size_bytes": len(cls.efi_bytes)}],
            "measurement_authorized": False,
            "physical_qualified": False,
        }
        cls.registration_bytes = encoded(registration)
        (cls.probe / "registration.json").write_bytes(cls.registration_bytes)
        cls.registration_sha256 = digest(cls.registration_bytes)
        cls.bundle = cls.root / "campaign"
        media.build_media(cls.probe, cls.registration_sha256, cls.bundle)
        cls.manifest_path = cls.bundle / "manifest.json"

    def manifest(self):
        return json.loads(self.manifest_path.read_bytes())

    def verify(self):
        return media.verify(self.bundle, self.registration_sha256)

    def test_seven_real_media_bind_one_image_to_the_thirteen_ordered_runs(self):
        manifest = self.verify()
        self.assertEqual(manifest["format"], "tessryn-percpu-workload-media/v1")
        self.assertEqual(manifest["source_revision"], REVISION)
        self.assertEqual(manifest["probe_registration_sha256"], self.registration_sha256)
        self.assertEqual(manifest["profile_sha256"], PROFILE_SHA256)
        self.assertIs(manifest["measurement_authorized"], False)
        self.assertIs(manifest["physical_qualified"], False)
        self.assertEqual((self.bundle / "probe-registration.json").read_bytes(), self.registration_bytes)
        self.assertEqual((self.bundle / manifest["image"]["path"]).read_bytes(), self.efi_bytes)
        self.assertEqual(set(manifest["media"]), set(SELECTORS))
        iso_hashes = set()
        for name, selector in SELECTORS.items():
            with self.subTest(name=name):
                row = manifest["media"][name]
                self.assertEqual(row["selector_hex"], selector.hex())
                self.assertEqual(row["selector_sha256"], digest(selector))
                self.assertEqual(row["iso"]["path"], f"media/{name}.iso")
                iso = (self.bundle / row["iso"]["path"]).read_bytes()
                self.assertIn(b"EL TORITO SPECIFICATION", iso[17 * 2048:18 * 2048])
                self.assertEqual(row["iso"]["sha256"], digest(iso))
                self.assertEqual(row["iso"]["size_bytes"], len(iso))
                iso_hashes.add(digest(iso))
        self.assertEqual(len(iso_hashes), 7)
        expected = [("directed", 4)]
        expected.extend((case, quantum) for case in ("steady", "burst", "overload")
                        for quantum in (4, 16, 16, 4))
        self.assertEqual(manifest["runs"], [
            {"number": number, "scenario": case, "quantum": quantum, "media": f"{case}-{quantum}"}
            for number, (case, quantum) in enumerate(expected, 1)
        ])

    def test_rejects_an_unmatched_external_probe_registration_digest(self):
        out = self.root / "unmatched-anchor"
        with self.assertRaises(ValueError):
            media.build_media(self.probe, "0" * 64, out)
        self.assertFalse((out / "manifest.json").exists())
        with self.assertRaises(ValueError):
            media.verify(self.bundle, "0" * 64)

    def test_rejects_a_hardlinked_input_efi_before_publishing_output(self):
        image = self.probe / "image/BOOTX64.EFI"
        alias = self.root / "probe-efi-alias"
        alias.hardlink_to(image)
        out = self.root / "hardlinked-input"
        try:
            self.assertEqual(image.stat().st_nlink, 2)
            with self.assertRaisesRegex(ValueError, "unaliased"):
                media.build_media(self.probe, self.registration_sha256, out)
            self.assertFalse(out.exists())
            self.assertEqual(image.read_bytes(), self.efi_bytes)
        finally:
            alias.unlink()

    def test_rejects_a_hardlinked_retained_efi_outside_the_campaign_inventory(self):
        image = self.bundle / "image/BOOTX64.EFI"
        alias = self.root / "retained-efi-alias"
        alias.hardlink_to(image)
        try:
            self.assertEqual(image.stat().st_nlink, 2)
            with self.assertRaisesRegex(ValueError, "unaliased"):
                self.verify()
            self.assertEqual(image.read_bytes(), self.efi_bytes)
        finally:
            alias.unlink()

    def test_existing_output_is_preserved(self):
        out = self.root / "existing-output"
        out.mkdir()
        marker = out / "operator-note.txt"
        marker.write_bytes(b"existing output must remain intact\n")
        original = marker.read_bytes()
        with self.assertRaises(FileExistsError):
            media.build_media(self.probe, self.registration_sha256, out)
        self.assertEqual(set(out.iterdir()), {marker})
        self.assertEqual(marker.read_bytes(), original)

    def test_relabelled_probe_cannot_replace_the_external_trust_anchor(self):
        registration = json.loads(self.registration_bytes)
        registration["source"]["revision"] = "b" * 40
        replacement = encoded(registration)
        manifest = self.manifest()
        manifest["source_revision"] = "b" * 40
        manifest["probe_registration_sha256"] = digest(replacement)
        with changed_file(self.bundle / "probe-registration.json", replacement), \
                changed_file(self.manifest_path, encoded(manifest)):
            with self.assertRaises(ValueError):
                self.verify()

    def test_rejects_another_valid_selector_even_when_its_iso_hash_is_rebound(self):
        manifest = self.manifest()
        wrong_iso = (self.bundle / manifest["media"]["steady-16"]["iso"]["path"]).read_bytes()
        target = manifest["media"]["steady-4"]["iso"]
        target.update(sha256=digest(wrong_iso), size_bytes=len(wrong_iso))
        with changed_file(self.bundle / target["path"], wrong_iso), \
                changed_file(self.manifest_path, encoded(manifest)):
            with self.assertRaises(ValueError):
                self.verify()

    def test_rejects_a_rehashed_image_that_differs_from_the_reviewed_probe(self):
        manifest = self.manifest()
        image = manifest["image"]
        replacement = b"different EFI bytes\n"
        image.update(sha256=digest(replacement), size_bytes=len(replacement))
        with changed_file(self.bundle / image["path"], replacement), \
                changed_file(self.manifest_path, encoded(manifest)):
            with self.assertRaises(ValueError):
                self.verify()

    def test_rejects_a_missing_selection(self):
        manifest = self.manifest()
        del manifest["media"]["burst-16"]
        with changed_file(self.manifest_path, encoded(manifest)):
            with self.assertRaises(ValueError):
                self.verify()

    def test_rejects_tampered_iso_bytes(self):
        path = self.bundle / self.manifest()["media"]["steady-4"]["iso"]["path"]
        altered = bytearray(path.read_bytes())
        altered[-1] ^= 1
        with changed_file(path, altered):
            with self.assertRaises(ValueError):
                self.verify()

    def test_rejects_wrong_or_duplicate_runs(self):
        for variant in ("reordered", "duplicated"):
            manifest = self.manifest()
            if variant == "reordered":
                manifest["runs"][1], manifest["runs"][2] = manifest["runs"][2], manifest["runs"][1]
            else:
                manifest["runs"][2] = manifest["runs"][1].copy()
            with self.subTest(variant=variant), changed_file(self.manifest_path, encoded(manifest)):
                with self.assertRaises(ValueError):
                    self.verify()

    def test_cli_verifies_the_bundle_only_with_an_external_registration_digest(self):
        command = [sys.executable, "-B", str(ROOT / "tools/percpu_workload_media.py"),
                   "--verify", str(self.bundle)]
        missing = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=20)
        self.assertNotEqual(missing.returncode, 0)
        result = subprocess.run([*command, "--registration-sha256", self.registration_sha256],
                                cwd=ROOT, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode())


if __name__ == "__main__":
    unittest.main()
