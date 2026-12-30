#!/usr/bin/env python3
"""Build and validate the opt-in PCI discovery or NVMe emulator images."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_fixture import source_identity
from tools.build_kernel import compile_command, compiler_profile, copy_notices, inspect_pe
from tools.g03.evidence import parse_json
from tools.k01_media import make_disk
from tools.k02_region_protocol import fresh_output, regular_bytes


PROFILE = {"machine": "pc-q35-11.1", "accelerator": "tcg", "cpu": "qemu64", "vcpus": 1,
           "memory_mib": 256, "segment": 0, "first_bus": 0, "last_bus": 7, "mechanism": "cf8-cfc"}
CASES = ("present", "absent")
DMA_CASES = ("present", "blocked")
DMA_TEST_CASES = ("allowed", "denied")
DMA_REVOKE_CASES = ("retained", "revoked")
DMA_TIMEOUT_CASES = ("checkpoint-timeout",)
CASE_FLAGS = ["--cfg", 'k01_case="normal"', "--cfg", "k01_emulator", "--cfg", "io01_pci"]
ARTIFACT_TYPE = "tessryn-io01-pci"
NVME_ARTIFACT_TYPE = "tessryn-io02-nvme-registers"
ADMIN_ARTIFACT_TYPE = "tessryn-io02-nvme-admin-queues"
DMA_ARTIFACT_TYPE = "tessryn-io02-nvme-dma-isolation"
DMA_TEST_ARTIFACT_TYPE = "tessryn-io02-nvme-dma-test"
DMA_REVOKE_ARTIFACT_TYPE = "tessryn-io02-nvme-dma-revoke"
DMA_TIMEOUT_ARTIFACT_TYPE = "tessryn-io02-nvme-dma-timeout"
BLOCK_READ_ARTIFACT_TYPE = "tessryn-io02-nvme-block-read"
NAMESPACE_ARTIFACT_TYPE = "tessryn-io02-nvme-namespace"
NAMESPACE_PROFILE = {"nsid": 1, "size_bytes": 8 << 20, "logical_block_bytes": 512,
                     "eui64": "54535352594e0001", "uuid": "54535352-594e-0001-0000-000000000001",
                     "backing": "fresh-zero-read-only-raw"}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ReadCommand(NamedTuple):
    lba: int
    blocks: int

    @property
    def crosses_end(self) -> bool:
        return self.lba + self.blocks > NAMESPACE_PROFILE["size_bytes"] // NAMESPACE_PROFILE["logical_block_bytes"]


READ_COMMANDS = {
    "read": ReadCommand(7, 1),
    "out-of-range": ReadCommand(16384, 1),
    "last-four": ReadCommand(16380, 4),
    "cross-end": ReadCommand(16381, 4),
}
BLOCK_READ_CASES = tuple(READ_COMMANDS)


def block_read_pattern(lba: int = 7) -> bytes:
    """Differentiate adjacent sectors even when the payload fits on one page."""
    return bytes((lba * 17 + index * 29 + 0x53) & 255 for index in range(512))


def block_read_backing(case: str = "read") -> bytes:
    # Each negative control uses its positive partner's exact immutable media.
    seed = READ_COMMANDS["last-four" if READ_COMMANDS[case].blocks == 4 else "read"]
    data = bytearray(NAMESPACE_PROFILE["size_bytes"])
    for lba in range(seed.lba, seed.lba + seed.blocks):
        data[lba * 512:(lba + 1) * 512] = block_read_pattern(lba)
    return bytes(data)


BLOCK_READ_PROFILE = {
    **NAMESPACE_PROFILE, "backing": "fresh-pattern-read-only-raw", "pattern_lba": 7,
    "pattern": "(lba * 17 + index * 29 + 0x53) & 255",
    "backing_sha256": digest(block_read_backing()),
}
FOUR_BLOCK_PROFILE = {
    **BLOCK_READ_PROFILE,
    "pattern_lba": READ_COMMANDS["last-four"].lba, "pattern_blocks": READ_COMMANDS["last-four"].blocks,
    "backing_sha256": digest(block_read_backing("last-four")),
}


def block_read_profile(case: str) -> dict:
    return FOUR_BLOCK_PROFILE if READ_COMMANDS[case].blocks == 4 else BLOCK_READ_PROFILE


def artifact(name: str, data: bytes) -> dict:
    return {"path": name, "sha256": digest(data), "size_bytes": len(data)}


def canonical(value: dict | list) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def notice_records(directory: Path) -> list[dict]:
    sources = [("tessryn", name, ROOT / name) for name in ("LICENSE", "NOTICE")]
    sources.extend(("rust", name, ROOT / "build/uefi/notices/rust" / name)
                   for name in ("LICENSE-APACHE", "LICENSE-MIT", "COPYRIGHT"))
    result = []
    for component, name, original in sources:
        relative = f"notices/{component}-{name}"
        raw = regular_bytes(directory / relative, 128 << 10)
        if raw != regular_bytes(original, 128 << 10):
            raise ValueError("IO01 notice differs from the pinned source")
        result.append({"component": component, **artifact(relative, raw)})
    return result


def case_flags(nvme_registers: bool, *, nvme_admin_queues: bool = False,
               nvme_dma_isolation: bool = False, nvme_dma_test: bool = False, nvme_dma_revoke: bool = False,
               nvme_namespace: bool = False, nvme_dma_timeout: bool = False, nvme_block_read: bool = False,
               case: str | None = None) -> list[str]:
    validate_case(nvme_dma_test, case, nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                  nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read)
    command = nvme_dma_test or nvme_dma_revoke or nvme_namespace or nvme_dma_timeout or nvme_block_read
    if nvme_admin_queues or nvme_dma_isolation or command:
        flags = CASE_FLAGS + ["--cfg", "io02_nvme_registers", "--cfg", "io02_nvme_admin_queues"]
        if nvme_dma_isolation or command:
            flags += ["--cfg", "io02_nvme_dma_isolation"]
        if command:
            flags += ["--cfg", "io02_nvme_dma_test"]
            if nvme_namespace or nvme_block_read:
                flags += ["--cfg", "io02_nvme_namespace"]
                if case == "absent":
                    flags += ["--cfg", "io02_namespace_absent"]
            elif case == "denied":
                flags += ["--cfg", "io02_dma_denied"]
        if nvme_dma_revoke or nvme_dma_timeout:
            flags += ["--cfg", "io02_nvme_dma_revoke"]
            if case == "revoked":
                flags += ["--cfg", "io02_dma_revoked"]
        if nvme_dma_timeout:
            flags += ["--cfg", "io02_nvme_dma_timeout"]
        if nvme_block_read:
            flags += ["--cfg", "io02_nvme_block_read"]
            if READ_COMMANDS[case].blocks == 4:
                flags += ["--cfg", "io02_read_four_blocks"]
            if READ_COMMANDS[case].crosses_end:
                flags += ["--cfg", "io02_read_out_of_range"]
        return flags
    return CASE_FLAGS + ["--cfg", "io02_nvme_registers"] if nvme_registers else CASE_FLAGS


def validate_case(nvme_dma_test: bool, case: str | None, *, nvme_dma_revoke: bool = False,
                  nvme_namespace: bool = False, nvme_dma_timeout: bool = False, nvme_block_read: bool = False) -> None:
    cases = (BLOCK_READ_CASES if nvme_block_read else DMA_TIMEOUT_CASES if nvme_dma_timeout
             else CASES if nvme_namespace else DMA_REVOKE_CASES if nvme_dma_revoke
             else DMA_TEST_CASES if nvme_dma_test else (None,))
    if sum((nvme_dma_test, nvme_dma_revoke, nvme_namespace, nvme_dma_timeout, nvme_block_read)) > 1 or case not in cases:
        raise ValueError("build case differs from the selected PCI/NVMe profile")


def artifact_type(nvme_registers: bool, nvme_admin_queues: bool, nvme_dma_isolation: bool = False,
                  nvme_dma_test: bool = False, nvme_dma_revoke: bool = False, nvme_namespace: bool = False,
                  nvme_dma_timeout: bool = False, nvme_block_read: bool = False) -> str:
    if nvme_dma_timeout:
        return DMA_TIMEOUT_ARTIFACT_TYPE
    if nvme_block_read:
        return BLOCK_READ_ARTIFACT_TYPE
    if nvme_namespace:
        return NAMESPACE_ARTIFACT_TYPE
    if nvme_dma_revoke:
        return DMA_REVOKE_ARTIFACT_TYPE
    if nvme_dma_test:
        return DMA_TEST_ARTIFACT_TYPE
    if nvme_dma_isolation:
        return DMA_ARTIFACT_TYPE
    if nvme_admin_queues:
        return ADMIN_ARTIFACT_TYPE
    return NVME_ARTIFACT_TYPE if nvme_registers else ARTIFACT_TYPE


def description(source: dict, toolchain: dict, efi: bytes, disk: bytes, notices: list[dict],
                *, nvme_registers: bool = False, nvme_admin_queues: bool = False,
                nvme_dma_isolation: bool = False, nvme_dma_test: bool = False, nvme_dma_revoke: bool = False,
                nvme_namespace: bool = False, nvme_dma_timeout: bool = False, nvme_block_read: bool = False,
                case: str | None = None) -> dict:
    validate_case(nvme_dma_test, case, nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                  nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read)
    return {"schema_version": 1,
            "artifact_type": artifact_type(nvme_registers, nvme_admin_queues, nvme_dma_isolation, nvme_dma_test,
                                           nvme_dma_revoke, nvme_namespace, nvme_dma_timeout, nvme_block_read),
            **({"case": case} if case is not None else {}),
            **({"namespace_profile": NAMESPACE_PROFILE} if nvme_namespace else {}),
            **({"block_read_profile": block_read_profile(case)} if nvme_block_read else {}),
            "profile": PROFILE, "source": source, "toolchain": toolchain,
            "rust_case_flags": case_flags(nvme_registers, nvme_admin_queues=nvme_admin_queues,
                                          nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test,
                                          nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                                          nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read,
                                          case=case),
            "artifacts": [{**artifact("BOOTX64.EFI", efi), "pe_validation": inspect_pe(efi)},
                          artifact("boot.img", disk)], "notices": notices}


def build(out: Path, *, nvme_registers: bool = False, nvme_admin_queues: bool = False,
          nvme_dma_isolation: bool = False, nvme_dma_test: bool = False, nvme_dma_revoke: bool = False,
          nvme_namespace: bool = False, nvme_dma_timeout: bool = False, nvme_block_read: bool = False,
          case: str | None = None) -> dict:
    validate_case(nvme_dma_test, case, nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                  nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read)
    out = fresh_output(out)
    source, compiler = source_identity(), compiler_profile()
    efi_path = out / "BOOTX64.EFI"
    flags = case_flags(nvme_registers, nvme_admin_queues=nvme_admin_queues, nvme_dma_isolation=nvme_dma_isolation,
                       nvme_dma_test=nvme_dma_test, nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                       nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read, case=case)
    cmd = compile_command(compiler, Path("kernel/main.rs"), efi_path, flags)
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    (out / "build.log").write_text((proc.stdout + proc.stderr).replace(str(ROOT), "tessryn"))
    if proc.returncode:
        raise ValueError("IO01 compilation failed; see build.log")
    efi = regular_bytes(efi_path, 1 << 20)
    disk = make_disk(efi)
    (out / "boot.img").write_bytes(disk)
    notices = copy_notices(out)
    if source_identity() != source or compiler_profile()["toolchain"] != compiler["toolchain"]:
        raise ValueError("IO01 source or toolchain changed during the build")
    manifest = description(source, compiler["toolchain"], efi, disk, notices,
                           nvme_registers=nvme_registers, nvme_admin_queues=nvme_admin_queues,
                           nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test,
                           nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                           nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read, case=case)
    (out / "manifest.json").write_bytes(canonical(manifest))
    return manifest


def validate_build(manifest_path: Path, *, nvme_registers: bool = False,
                   nvme_admin_queues: bool = False, nvme_dma_isolation: bool = False,
                   nvme_dma_test: bool = False, nvme_dma_revoke: bool = False, nvme_namespace: bool = False,
                   nvme_dma_timeout: bool = False, nvme_block_read: bool = False,
                   case: str | None = None) -> tuple[dict, bytes]:
    """Recheck fixed artifact bytes, provenance, setup and current source."""
    validate_case(nvme_dma_test, case, nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                  nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read)
    manifest_path = manifest_path.absolute()
    raw = regular_bytes(manifest_path, 1 << 20)
    manifest = parse_json(raw)
    expected_type = artifact_type(nvme_registers, nvme_admin_queues, nvme_dma_isolation, nvme_dma_test,
                                  nvme_dma_revoke, nvme_namespace, nvme_dma_timeout, nvme_block_read)
    if manifest_path.name != "manifest.json" or manifest.get("artifact_type") != expected_type:
        raise ValueError("build manifest differs from the selected PCI/NVMe profile")
    efi = regular_bytes(manifest_path.parent / "BOOTX64.EFI", 1 << 20)
    disk = regular_bytes(manifest_path.parent / "boot.img", 128 << 20)
    expected = description(source_identity(), compiler_profile()["toolchain"], efi, disk,
                           notice_records(manifest_path.parent), nvme_registers=nvme_registers,
                           nvme_admin_queues=nvme_admin_queues, nvme_dma_isolation=nvme_dma_isolation,
                           nvme_dma_test=nvme_dma_test, nvme_dma_revoke=nvme_dma_revoke,
                           nvme_namespace=nvme_namespace, nvme_dma_timeout=nvme_dma_timeout,
                           nvme_block_read=nvme_block_read, case=case)
    if raw != canonical(expected) or disk != make_disk(efi):
        raise ValueError("IO01 manifest, media or exact checkout binding differs")
    return manifest, disk


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--out", type=Path)
    action.add_argument("--compare", type=Path, nargs=2, metavar=("FIRST", "SECOND"))
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--nvme-registers", action="store_true", help="build or compare the separate IO02 register profile")
    profile.add_argument("--nvme-admin-queues", action="store_true", help="build or compare the IO02 admin-queue profile")
    profile.add_argument("--nvme-dma-isolation", action="store_true", help="build or compare the IO02 VT-d setup profile")
    profile.add_argument("--nvme-dma-test", action="store_true", help="build or compare an allowed/denied DMA transfer image")
    profile.add_argument("--nvme-dma-revoke", action="store_true", help="build or compare a staged DMA revocation image")
    profile.add_argument("--nvme-namespace", action="store_true", help="build or compare fixed namespace discovery images")
    profile.add_argument("--nvme-dma-timeout", action="store_true", help="build or compare the bounded checkpoint-timeout image")
    profile.add_argument("--nvme-block-read", action="store_true", help="build or compare a bounded one- or four-block read image")
    parser.add_argument("--case",
                        choices=(*DMA_TEST_CASES, *DMA_REVOKE_CASES, *CASES, *DMA_TIMEOUT_CASES, *BLOCK_READ_CASES),
                        help="required for DMA transfer, revocation, namespace discovery, control timeout or block read")
    args = parser.parse_args()
    options = {"nvme_registers": args.nvme_registers, "nvme_admin_queues": args.nvme_admin_queues,
               "nvme_dma_isolation": args.nvme_dma_isolation, "nvme_dma_test": args.nvme_dma_test,
               "nvme_dma_revoke": args.nvme_dma_revoke, "nvme_namespace": args.nvme_namespace,
               "nvme_dma_timeout": args.nvme_dma_timeout, "nvme_block_read": args.nvme_block_read, "case": args.case}
    try:
        if args.out is not None:
            result = build(args.out, **options)
            print(json.dumps({"status": "built", "source": result["source"], "artifacts": result["artifacts"]}))
        else:
            first, second = args.compare
            if first.resolve() == second.resolve():
                raise ValueError("IO01 twin builds must have separate manifests")
            a, a_disk = validate_build(first, **options)
            b, b_disk = validate_build(second, **options)
            if a != b or a_disk != b_disk:
                raise ValueError("IO01 independently built artifacts differ")
            print(json.dumps({"status": "identical", "source": a["source"], "manifest_sha256": digest(canonical(a))}))
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"IO01 build/verification rejected ({type(error).__name__})\n")


if __name__ == "__main__":
    raise SystemExit(main())
