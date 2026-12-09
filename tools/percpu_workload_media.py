#!/usr/bin/env python3
"""Freeze seven UEFI workload media selections against the 13-boot comparison."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.k01_media import make_iso
from tools.k02_region_protocol import strict_json
from tools.k03_native_arrivals_protocol import SCHEDULE, config_bytes
from tools.prepare_physical_percpu_comparison import PROFILE_SHA256
from tools.run_scheduled_arrivals import canonical, directory_fd, regular_bytes, require, sha, write_new

FORMAT = "tessryn-percpu-workload-media/v1"
PROBE_FORMAT = "tessryn-k03-workload-media-probe/v1"
SCOPE = "Offline campaign media from a reviewed QEMU UEFI selector probe."
IMAGE = "image/BOOTX64.EFI"
PROBE_REGISTRATION = "probe-registration.json"
MAX_REGISTRATION = 4 << 20


def reference(path, data):
    return {"path": path, "sha256": sha(data), "size_bytes": len(data)}


def probe_image(registration_bytes):
    registration = strict_json(registration_bytes)
    require(type(registration) is dict and registration.get("format") == PROBE_FORMAT,
            "unknown selector probe registration")
    require(registration.get("physical_qualified") is False
            and registration.get("measurement_authorized") is False
            and registration.get("workload_sha256") == PROFILE_SHA256,
            "selector probe scope or workload differs")
    source = registration.get("source")
    require(type(source) is dict and source.get("dirty") is False
            and type(source.get("revision")) is str
            and re.fullmatch(r"[a-f0-9]{40}", source["revision"]),
            "selector probe needs a clean source revision")
    artifacts = registration.get("artifacts")
    require(type(artifacts) is list and 1 <= len(artifacts) <= 32
            and all(type(row) is dict and type(row.get("path")) is str for row in artifacts),
            "invalid selector probe artifacts")
    names = [row["path"] for row in artifacts]
    require(len(set(names)) == len(names) and IMAGE in names, "probe image missing or duplicated")
    image = artifacts[names.index(IMAGE)]
    require(set(image) == {"path", "sha256", "size_bytes"}, "invalid selector probe image reference")
    require(type(image["size_bytes"]) is int and 0 < image["size_bytes"] <= 64 << 20
            and type(image["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", image["sha256"]),
            "invalid selector probe image binding")
    return source["revision"], image


def checked_registration(path, expected):
    require(type(expected) is str and re.fullmatch(r"[a-f0-9]{64}", expected),
            "reviewed probe registration SHA-256 required")
    data = regular_bytes(path, MAX_REGISTRATION)
    require(sha(data) == expected, "probe registration differs from reviewed digest")
    return data


def selections():
    return dict.fromkeys(f"{case}-{quantum}" for case, quantum in SCHEDULE)


def media_row(name, image):
    case, quantum = name.rsplit("-", 1)
    selector = config_bytes(case, int(quantum))
    iso = make_iso(image, workload_selector=selector)
    row = {"selector_hex": selector.hex(), "selector_sha256": sha(selector),
           "iso": reference(f"media/{name}.iso", iso)}
    return row, iso


def manifest(registration_bytes, image):
    source, image_reference = probe_image(registration_bytes)
    require(reference(IMAGE, image) == image_reference, "EFI differs from reviewed probe image")
    return {
        "format": FORMAT,
        "scope": SCOPE,
        "physical_qualified": False,
        "measurement_authorized": False,
        "source_revision": source,
        "probe_registration_sha256": sha(registration_bytes),
        "profile_sha256": PROFILE_SHA256,
        "image": image_reference,
        "media": {},
        "runs": [{"number": number, "scenario": case, "quantum": quantum,
                  "media": f"{case}-{quantum}"}
                 for number, (case, quantum) in enumerate(SCHEDULE, 1)],
    }


def build_media(probe, registration_sha256, out):
    probe, out = Path(probe).absolute(), Path(out).absolute()
    data = checked_registration(probe / "registration.json", registration_sha256)
    image = regular_bytes(probe / IMAGE, 64 << 20)
    require(image, "empty EFI image")
    result = manifest(data, image)
    # Validate the parent before reserving a new directory. A partial output
    # retains its files and has no completed manifest until every ISO is written.
    parent = directory_fd(out.parent)
    try:
        os.mkdir(out.name, mode=0o700, dir_fd=parent)
    finally:
        os.close(parent)
    (out / "image").mkdir()
    (out / "media").mkdir()
    write_new(out / PROBE_REGISTRATION, data)
    write_new(out / IMAGE, image)
    for name in selections():
        row, iso = media_row(name, image)
        write_new(out / row["iso"]["path"], iso)
        result["media"][name] = row
    write_new(out / "manifest.json", canonical(result))
    return result


def verify(out, registration_sha256):
    out = Path(out).absolute()
    data = checked_registration(out / PROBE_REGISTRATION, registration_sha256)
    image = regular_bytes(out / IMAGE, 64 << 20)
    require(image, "empty EFI image")
    result = manifest(data, image)
    for name in selections():
        row, expected = media_row(name, image)
        actual = regular_bytes(out / row["iso"]["path"], 40 << 20)
        require(actual == expected, "ISO differs from its registered EFI or selector")
        result["media"][name] = row
    retained = strict_json(regular_bytes(out / "manifest.json", MAX_REGISTRATION))
    require(canonical(retained) == canonical(result), "campaign manifest or boot order differs")
    inventories = {out: {PROBE_REGISTRATION, "manifest.json", "image", "media"},
                   out / "image": {"BOOTX64.EFI"},
                   out / "media": {f"{name}.iso" for name in selections()}}
    for directory, expected in inventories.items():
        descriptor = directory_fd(directory)
        try:
            require(set(os.listdir(descriptor)) == expected, "campaign file inventory differs")
        finally:
            os.close(descriptor)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--probe", type=Path)
    source.add_argument("--verify", type=Path)
    parser.add_argument("--registration-sha256", required=True,
                        help="independently reviewed selector probe registration digest")
    parser.add_argument("--out", type=Path, help="new campaign directory when building")
    args = parser.parse_args()
    if (args.probe is None) != (args.out is None):
        parser.error("--out is required only with --probe")
    try:
        result = (verify(args.verify, args.registration_sha256) if args.verify is not None
                  else build_media(args.probe, args.registration_sha256, args.out))
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        print(f"Workload media rejected: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    print(canonical({"status": "pass", "media": len(result["media"]), "boots": len(result["runs"]),
                     "physical_qualified": False, "measurement_authorized": False}).decode(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
