"""Recheck a single device-originated NVMe DMA transfer and its VT-d control."""

import re
import struct

from tools.build_io01_pci import DMA_TEST_CASES, PROFILE
from tools.io01_pci_trace import DONE_PREFIX, require_evidence
from tools.io02_nvme_admin_trace import verify_admin_queues
from tools.io02_nvme_dma_trace import (VTD_BASE, VTD_STATE_ARGUMENTS, VTD_TABLES_SIZE,
                                     _witness as vtd_witness)


SQ_FILE = "dma-sq.bin"
CQ_FILE = "dma-cq.bin"
DATA_FILE = "dma-data.bin"
FSTS_FILE = "vtd-fsts.bin"
FRCD_FILE = "vtd-frcd.bin"
FSTS_ARGUMENTS = {"val": VTD_BASE + 0x34, "size": 4, "filename": FSTS_FILE}
FRCD_ARGUMENTS = {"val": VTD_BASE + 0x220, "size": 16, "filename": FRCD_FILE}
PAGE_BYTES = 4096
DATA_IOVA = 0x0100_2000
FAULT_HIGH = 0x8000_0005_0000_0100
_MARKER = b"TESSRYN_IO02_DMA_TEST"
_DONE = re.compile(re.escape(DONE_PREFIX) + rb"[0-9]{1,4}\r?\n")
_RECORD = re.compile(
    rb"TESSRYN_IO02_DMA_TEST mode=(allowed|denied) data=0x([0-9a-f]{16}) "
    rb"cq_status=0x([0-9a-f]{4}) fsts=0x([0-9a-f]{8}) "
    rb"fault_lo=0x([0-9a-f]{16}) fault_hi=0x([0-9a-f]{16}) bme=0"
)
_IMAGE = re.compile(rb"(?m)^TESSRYN_K01_LIVE_RANGES image_start=0x([0-9a-f]{1,16}) "
                    rb"image_end=0x([0-9a-f]{1,16}) ")
_QUEUES = re.compile(rb"TESSRYN_IO02_NVME_ADMIN bdf=01:00\.0 asq=0x([0-9a-f]{16}) "
                     rb"acq=0x([0-9a-f]{16}) ")


def witness(serial: bytes, case: str) -> tuple[bytes, dict]:
    require_evidence(case in DMA_TEST_CASES and serial.count(_MARKER) == 1,
                     "expected one DMA transfer witness")
    lines = serial.splitlines(keepends=True)
    require_evidence(len(lines) >= 4 and _DONE.fullmatch(lines[-1]) is not None,
                     "missing terminal DMA transfer witness")
    match = _RECORD.fullmatch(lines[-2].removesuffix(b"\n").removesuffix(b"\r"))
    require_evidence(match is not None and match[1].decode("ascii") == case,
                     "DMA transfer witness differs from the selected build case")
    data, status, fsts, fault_lo, fault_hi = (int(value, 16) for value in match.groups()[1:])
    vtd_serial = b"".join(lines[:-2]) + lines[-1]
    admin_serial, root, gsts, _ = vtd_witness(vtd_serial, "present")
    images = list(_IMAGE.finditer(serial))
    queues = _QUEUES.match(lines[-4])
    require_evidence(len(images) == 1 and queues is not None, "missing DMA image or queue bounds")
    start, end = (int(value, 16) for value in images[0].groups())
    asq, acq = (int(value, 16) for value in queues.groups())
    require_evidence(0 < start < end <= PROFILE["memory_mib"] << 20
                     and start <= data <= end - PAGE_BYTES and data % PAGE_BYTES == 0
                     and data not in (asq, acq) and not root <= data < root + VTD_TABLES_SIZE,
                     "DMA response page is outside its distinct image-owned range")
    expected_fault = (0, 0, 0) if case == "allowed" else (2, DATA_IOVA, FAULT_HIGH)
    require_evidence((fsts, fault_lo, fault_hi) == expected_fault,
                     "DMA fault witness differs from the requested permission control")
    require_evidence(status == 1, "unexpected pinned NVMe completion status")
    return admin_serial, {"data": data, "asq": asq, "acq": acq, "root": root,
                          "gsts": gsts, "cq_status": status, "fsts": fsts,
                          "fault_lo": fault_lo, "fault_hi": fault_hi}


def snapshot_requests(serial: bytes, case: str) -> tuple[dict, ...]:
    """Admit every guest-derived address before any physical monitor read."""
    _, fields = witness(serial, case)
    return (VTD_STATE_ARGUMENTS,
            {"val": fields["root"], "size": VTD_TABLES_SIZE, "filename": "vtd-tables.bin"},
            FSTS_ARGUMENTS, FRCD_ARGUMENTS,
            {"val": fields["asq"], "size": PAGE_BYTES, "filename": SQ_FILE},
            {"val": fields["acq"], "size": PAGE_BYTES, "filename": CQ_FILE},
            {"val": fields["data"], "size": PAGE_BYTES, "filename": DATA_FILE})


def expected_stderr(data: int) -> bytes:
    return (
        "qemu-system-x86_64: vtd_iova_to_sspte: detected sspte permission error "
        f"(iova=0x1002000, level=0x1, sspte=0x{data | 1:x}, write=1, pasid=0x0)\n"
        "qemu-system-x86_64: Interrupt Mask set, irq is not generated\n"
        "qemu-system-x86_64: vtd_iommu_translate: detected translation failure "
        "(dev=01:00:00, iova=0x1002000)\n"
        "qemu-system-x86_64: New fault is not recorded due to compression of faults\n"
    ).encode("ascii")


def verify_dma_transport(serial: bytes, stderr: bytes, pci, case: str, snapshots: dict, *,
                         identify_namespace: bool = False) -> dict:
    admin_serial, fields = witness(serial, case)
    expected = expected_stderr(fields["data"]) if case == "denied" else b""
    require_evidence(stderr == expected, "unexpected emulator diagnostics for the DMA transfer")
    base = verify_admin_queues(admin_serial, pci, "present", snapshots.get("nvme-registers.bin"),
                               snapshots.get("nvme-admin-final.bin"))
    state = snapshots.get("vtd-state.bin")
    require_evidence(type(state) is bytes and len(state) == 32
                     and struct.unpack("<QQIIQ", state) ==
                     (0x80D2_008C_2226_0206, 0xF42, 0, fields["gsts"], fields["root"]),
                     "paused VT-d state differs from the DMA transfer witness")
    expected_tables = bytearray(VTD_TABLES_SIZE)
    root = fields["root"]
    for offset, value in ((16, root + 4096 | 1), (4096, root + 8192 | 1), (4104, 0x101),
                          (8192, root + 12288 | 3), (12352, root + 16384 | 3),
                          (16384, fields["asq"] | 1), (16392, fields["acq"] | 2),
                          (16400, fields["data"] | (2 if case == "allowed" else 1))):
        struct.pack_into("<Q", expected_tables, offset, value)
    require_evidence(snapshots.get("vtd-tables.bin") == expected_tables,
                     "paused DMA table permissions differ from the exact transfer profile")
    require_evidence(snapshots.get(FSTS_FILE) == struct.pack("<I", fields["fsts"])
                     and snapshots.get(FRCD_FILE) == struct.pack("<QQ", fields["fault_lo"], fields["fault_hi"]),
                     "paused VT-d fault record differs from the observed transfer")
    sq = bytearray(PAGE_BYTES)
    struct.pack_into("<I", sq, 0, 0x0037_0006)
    struct.pack_into("<Q", sq, 24, DATA_IOVA)
    struct.pack_into("<I", sq, 4, 1 if identify_namespace else 0)
    struct.pack_into("<I", sq, 40, 0 if identify_namespace else 1)
    cq = struct.pack("<IIHHHH", 0, 0, 1, 0, 0x37, fields["cq_status"]) + bytes(PAGE_BYTES - 16)
    require_evidence(snapshots.get(SQ_FILE) == sq and snapshots.get(CQ_FILE) == cq,
                     "paused command or completion bytes differ from the single Identify transfer")
    data = snapshots.get(DATA_FILE)
    require_evidence(type(data) is bytes and len(data) == PAGE_BYTES, "missing complete DMA response page")
    if identify_namespace:
        require_evidence(case == "allowed", "namespace discovery must use the writable DMA mapping")
    elif case == "denied":
        require_evidence(data == b"\xa5" * PAGE_BYTES, "denied DMA changed the response canary")
    else:
        require_evidence(data[:4] == struct.pack("<HH", 0x1B36, 0x1AF4)
                         and data[4:24] == b"TESSRYN-PCI".ljust(20, b" ")
                         and data[24:64] == b"QEMU NVMe Ctrl".ljust(40, b" ")
                         and data[64:72] == b"11.1.2".ljust(8, b" "),
                         "allowed DMA response differs from the pinned Identify Controller fields")
    return {**base, "nvme_dma_test": {"mode": case, **fields, "bme": 0, "dma_attempted": True}}


def verify_dma_test(serial: bytes, stderr: bytes, pci, case: str, snapshots: dict) -> dict:
    return verify_dma_transport(serial, stderr, pci, case, snapshots)
