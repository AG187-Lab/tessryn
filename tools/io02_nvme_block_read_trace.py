"""Recheck one fixed namespace read and its independent containment evidence."""

import re
import struct

from tools.build_io01_pci import BLOCK_READ_CASES, READ_COMMANDS, PROFILE, block_read_pattern, block_read_profile
from tools.io01_pci_trace import require_evidence
from tools.io02_nvme_admin_trace import verify_admin_queues
from tools.io02_nvme_dma_test_trace import (SQ_FILE, CQ_FILE, DATA_FILE, FSTS_FILE, FRCD_FILE,
                                           FSTS_ARGUMENTS, FRCD_ARGUMENTS, PAGE_BYTES)
from tools.io02_nvme_dma_trace import (VTD_STATE_ARGUMENTS, VTD_TABLES_SIZE,
                                     _witness as vtd_witness)
from tools.io02_nvme_namespace_trace import geometry, witness as namespace_witness

IO_SQ_FILE = "io-sq.bin"
IO_CQ_FILE = "io-cq.bin"
READ_DATA_FILE = "read-data.bin"
SNAPSHOT_LOGS = (FSTS_FILE, FRCD_FILE, SQ_FILE, CQ_FILE, DATA_FILE, IO_SQ_FILE, IO_CQ_FILE, READ_DATA_FILE)
MARKER = b"TESSRYN_IO02_NVME_READ"
CONTAINMENT_MARKER = b"TESSRYN_IO02_CONTAINMENT"
RECORD = re.compile(
    rb"TESSRYN_IO02_NVME_READ case=(read|out-of-range|last-four|cross-end) ns_data=0x([0-9a-f]{16}) "
    rb"iosq=0x([0-9a-f]{16}) iocq=0x([0-9a-f]{16}) data=0x([0-9a-f]{16}) "
    rb"lba=([0-9]{1,20}) cq_status=0x([0-9a-f]{4}) fsts=0x([0-9a-f]{8}) "
    rb"fault_lo=0x([0-9a-f]{16}) fault_hi=0x([0-9a-f]{16}) bme=0"
)
IMAGE = re.compile(rb"(?m)^TESSRYN_K01_LIVE_RANGES image_start=0x([0-9a-f]{1,16}) "
                   rb"image_end=0x([0-9a-f]{1,16}) ")
QUEUES = re.compile(rb"TESSRYN_IO02_NVME_ADMIN bdf=01:00\.0 asq=0x([0-9a-f]{16}) "
                    rb"acq=0x([0-9a-f]{16}) ")


def containment(case: str) -> dict:
    rejected = READ_COMMANDS[case].crosses_end
    return {"operation": "rejected" if rejected else "completed",
            "operation_reason": "read-lba-range" if rejected else "none",
            "cleanup": "controller_disabled_admin_registers_cleared", "cleanup_reason": "none",
            "dma_disposition": "reserved_until_vm_exit", "bme": "0"}


def witness(serial: bytes, case: str) -> tuple[bytes, dict, dict]:
    """Validate every dynamic monitor address before a snapshot is requested."""
    require_evidence(case in BLOCK_READ_CASES and serial.count(MARKER) == 1
                     and serial.count(CONTAINMENT_MARKER) == 1, "expected one read and containment witness")
    lines = serial.splitlines(keepends=True)
    require_evidence(len(lines) >= 6, "missing terminal block read witnesses")
    match = RECORD.fullmatch(lines[-3].removesuffix(b"\n").removesuffix(b"\r"))
    require_evidence(match is not None and match[1].decode("ascii") == case,
                     "read witness differs from the selected image case")
    expected = CONTAINMENT_MARKER + b" " + b" ".join(
        key.encode() + b"=" + value.encode() for key, value in containment(case).items())
    require_evidence(lines[-2].removesuffix(b"\n").removesuffix(b"\r") == expected,
                     "operation or cleanup did not establish the expected containment")
    names = ("ns_data", "iosq", "iocq", "data", "lba", "cq_status", "fsts", "fault_lo", "fault_hi")
    fields = {name: int(value, 10 if name == "lba" else 16)
              for name, value in zip(names, match.groups()[1:])}
    ns_serial = b"".join(lines[:-3]) + lines[-1]
    vtd_serial, namespace = namespace_witness(ns_serial, "present")
    admin_serial, root, gsts, _ = vtd_witness(vtd_serial, "present")
    images = list(IMAGE.finditer(serial))
    queues = [QUEUES.match(line) for line in lines if QUEUES.match(line) is not None]
    require_evidence(len(images) == len(queues) == 1, "missing read image or queue bounds")
    start, end = (int(value, 16) for value in images[0].groups())
    asq, acq = (int(value, 16) for value in queues[0].groups())
    pages = (asq, acq, fields["ns_data"], fields["iosq"], fields["iocq"], fields["data"])
    require_evidence(0 < start < end <= PROFILE["memory_mib"] << 20 and len(set(pages)) == 6
                     and all(start <= page <= end - PAGE_BYTES and page % PAGE_BYTES == 0
                             and not root <= page < root + VTD_TABLES_SIZE for page in pages),
                     "read DMA pages are not distinct aligned image-owned pages outside the tables")
    command = READ_COMMANDS[case]
    expected_status = 0x8101 if command.crosses_end else 1
    require_evidence((fields["lba"], fields["cq_status"], fields["fsts"], fields["fault_lo"], fields["fault_hi"])
                     == (command.lba, expected_status, 0, 0, 0),
                     "read completion or fault witness differs from the selected case")
    return admin_serial, {**fields, "asq": asq, "acq": acq, "root": root, "gsts": gsts}, namespace


def snapshot_requests(serial: bytes, case: str) -> tuple[dict, ...]:
    _, fields, _ = witness(serial, case)
    return (VTD_STATE_ARGUMENTS,
            {"val": fields["root"], "size": VTD_TABLES_SIZE, "filename": "vtd-tables.bin"},
            FSTS_ARGUMENTS, FRCD_ARGUMENTS,
            *({"val": fields[key], "size": PAGE_BYTES, "filename": filename}
              for key, filename in (("asq", SQ_FILE), ("acq", CQ_FILE), ("ns_data", DATA_FILE),
                                    ("iosq", IO_SQ_FILE), ("iocq", IO_CQ_FILE), ("data", READ_DATA_FILE))))


def command_page(case: str) -> bytes:
    """Three immutable admin commands; the fourth slot remains empty."""
    sq = bytearray(PAGE_BYTES)
    for slot, cid, opcode, pointer, cdw10, cdw11 in (
        (0, 0x37, 6, 0x01002000, 0, 0),
        (1, 0x38, 5, 0x01004000, 0x00010001, 1),
        (2, 0x39, 1, 0x01003000, 0x00010001, 0x00010001),
    ):
        offset = slot * 64
        struct.pack_into("<I", sq, offset, cid << 16 | opcode)
        struct.pack_into("<I", sq, offset + 4, 1 if slot == 0 else 0)
        struct.pack_into("<Q", sq, offset + 24, pointer)
        struct.pack_into("<II", sq, offset + 40, cdw10, cdw11)
    return bytes(sq)


def verify_block_read(serial: bytes, stderr: bytes, pci, case: str, snapshots: dict) -> dict:
    admin_serial, fields, namespace = witness(serial, case)
    require_evidence(stderr == b"", "unexpected emulator diagnostics for the block read")
    base = verify_admin_queues(admin_serial, pci, "present", snapshots.get("nvme-registers.bin"),
                               snapshots.get("nvme-admin-final.bin"))
    require_evidence(snapshots.get("vtd-state.bin") == struct.pack(
        "<QQIIQ", 0x80D2008C22260206, 0xF42, 0, fields["gsts"], fields["root"]),
        "paused VT-d state differs from the block read witness")
    root = fields["root"]
    tables = bytearray(VTD_TABLES_SIZE)
    for offset, value in ((16, root + 4096 | 1), (4096, root + 8192 | 1), (4104, 0x101),
                          (8192, root + 12288 | 3), (12352, root + 16384 | 3),
                          *((16384 + i * 8, fields[key] | permission) for i, (key, permission) in enumerate(
                              (("asq", 1), ("acq", 2), ("ns_data", 2), ("iosq", 1), ("iocq", 2), ("data", 2))))):
        struct.pack_into("<Q", tables, offset, value)
    require_evidence(snapshots.get("vtd-tables.bin") == tables,
                     "paused tables differ from the six exact directional read mappings")
    require_evidence(snapshots.get(FSTS_FILE) == bytes(4) and snapshots.get(FRCD_FILE) == bytes(16),
                     "block read has an unexpected DMA fault")
    require_evidence(snapshots.get(SQ_FILE) == command_page(case), "admin command bytes differ from the read sequence")
    cq = bytearray(PAGE_BYTES)
    for slot in range(3):
        struct.pack_into("<IIII", cq, slot * 16, 0, 0, slot + 1, 0x00010037 + slot)
    require_evidence(snapshots.get(CQ_FILE) == cq, "admin completions differ from the three successful commands")
    observed_namespace = geometry(snapshots.get(DATA_FILE), "present")
    require_evidence(namespace == observed_namespace, "namespace serial geometry differs from its retained raw response")
    iosq = bytearray(PAGE_BYTES)
    struct.pack_into("<II", iosq, 0, 0x003a0002, 1)
    struct.pack_into("<Q", iosq, 24, 0x01005000)
    command = READ_COMMANDS[case]
    struct.pack_into("<QI", iosq, 40, command.lba, command.blocks - 1)
    iocq = struct.pack("<IIII", 0, 0, 0x00010001, fields["cq_status"] << 16 | 0x3a) + bytes(PAGE_BYTES - 16)
    require_evidence(snapshots.get(IO_SQ_FILE) == iosq and snapshots.get(IO_CQ_FILE) == iocq,
                     "I/O command or completion differs from the selected fixed read")
    payload = b"" if command.crosses_end else b"".join(
        block_read_pattern(lba) for lba in range(command.lba, command.lba + command.blocks))
    expected_data = payload.ljust(PAGE_BYTES, b"\xa5")
    require_evidence(snapshots.get(READ_DATA_FILE) == expected_data,
                     "read payload or remaining response canary differs from the selected case")
    return {**base, "nvme_namespace": {"nsid": 1, "state": "present", **observed_namespace},
            "nvme_block_read": {"case": case, **fields, "nsid": 1, "blocks": command.blocks,
                                "backing_sha256": block_read_profile(case)["backing_sha256"], "bme": 0},
            "containment": containment(case)}
