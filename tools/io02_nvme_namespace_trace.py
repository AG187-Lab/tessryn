"""Recheck fixed read-only namespace discovery using the reviewed DMA proof."""

import re
import struct

from tools.build_io01_pci import CASES, NAMESPACE_PROFILE
from tools.io01_pci_trace import require_evidence
from tools.io02_nvme_dma_test_trace import (DATA_FILE, PAGE_BYTES, snapshot_requests as dma_requests,
                                           verify_dma_transport)

MARKER = b"TESSRYN_IO02_NAMESPACE"
RECORD = re.compile(
    rb"TESSRYN_IO02_NAMESPACE nsid=1 state=(present|absent) nsze=([0-9]{1,20}) "
    rb"ncap=([0-9]{1,20}) nuse=([0-9]{1,20}) lba_bytes=([0-9]{1,10}) "
    rb"capacity_bytes=([0-9]{1,20}) eui64=0x([0-9a-f]{16})"
)


def geometry(data: bytes, case: str) -> dict:
    require_evidence(case in CASES and type(data) is bytes and len(data) == PAGE_BYTES,
                     "missing complete namespace Identify response")
    if case == "absent":
        require_evidence(data == bytes(PAGE_BYTES), "inactive namespace Identify response is not entirely zero")
        return dict(nsze=0, ncap=0, nuse=0, lba_bytes=0, capacity_bytes=0, eui64=0)
    nsze, ncap, nuse = struct.unpack_from("<QQQ", data)
    nlbaf, flbas, dps = data[25], data[26], data[29]
    require_evidence(nlbaf < 16 and flbas < 16 and flbas <= nlbaf and dps == 0,
                     "namespace has unsupported format selection or protection information")
    metadata, lbads, _ = struct.unpack_from("<HBB", data, 128 + 4 * flbas)
    require_evidence(metadata == 0 and lbads == 9,
                     "namespace requires unsupported metadata or logical block size")
    eui64 = int.from_bytes(data[120:128], "big")
    size = NAMESPACE_PROFILE["size_bytes"]
    require_evidence(0 < nuse <= ncap <= nsze and nsze == ncap == nuse == size // 512
                     and eui64 == int(NAMESPACE_PROFILE["eui64"], 16),
                     "namespace identity or capacity differs from the fixed emulated profile")
    return dict(nsze=nsze, ncap=ncap, nuse=nuse, lba_bytes=512, capacity_bytes=nsze * 512, eui64=eui64)


def witness(serial: bytes, case: str) -> tuple[bytes, dict]:
    require_evidence(case in CASES and serial.count(MARKER) == 1,
                     "expected one namespace discovery witness")
    lines = serial.splitlines(keepends=True)
    require_evidence(len(lines) >= 2, "missing terminal namespace discovery witness")
    match = RECORD.fullmatch(lines[-2].removesuffix(b"\n").removesuffix(b"\r"))
    require_evidence(match is not None and match[1].decode("ascii") == case,
                     "namespace witness differs from the selected image case")
    fields = {key: int(value, 16 if key == "eui64" else 10)
              for key, value in zip(("nsze", "ncap", "nuse", "lba_bytes", "capacity_bytes", "eui64"), match.groups()[1:])}
    return b"".join(lines[:-2]) + lines[-1], fields


def snapshot_requests(serial: bytes, case: str) -> tuple[dict, ...]:
    dma_serial, _ = witness(serial, case)
    return dma_requests(dma_serial, "allowed")


def verify_namespace(serial: bytes, stderr: bytes, pci, case: str, snapshots: dict) -> dict:
    dma_serial, fields = witness(serial, case)
    base = verify_dma_transport(dma_serial, stderr, pci, "allowed", snapshots, identify_namespace=True)
    observed = geometry(snapshots.get(DATA_FILE), case)
    require_evidence(fields == observed, "namespace serial geometry differs from the captured Identify bytes")
    return {**base, "nvme_namespace": {"nsid": 1, "state": case, **observed, "read_only_discovery": True}}
