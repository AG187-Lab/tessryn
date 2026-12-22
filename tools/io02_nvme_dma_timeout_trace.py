"""Verify a completed Identify command followed by bounded control timeout."""

import struct

from tools.io01_pci_trace import DONE_PREFIX, require_evidence
from tools.io02_nvme_admin_trace import verify_admin_queues
from tools import io02_nvme_dma_revoke_trace as revoke
from tools.io02_nvme_trace import CAP, VS, admit_bar0


CASE = "checkpoint-timeout"
CONTROL_FILE = revoke.CONTROL_FILE
CHECKPOINT_PREFIX = revoke.CHECKPOINT_PREFIX
SNAPSHOT_FILES = revoke.SNAPSHOT_FILES
CONTAINMENT_PREFIX = b"TESSRYN_IO02_CONTAINMENT "
CONTAINMENT_RECORD = (
    CONTAINMENT_PREFIX + b"operation=control_timeout operation_reason=revoke-uart-resume-timeout "
    b"cleanup=controller_disabled_admin_registers_cleared cleanup_reason=none "
    b"dma_disposition=reserved_until_vm_exit bme=0"
)
_FAILURE_MARKERS = (
    b"TESSRYN_IO01_PCI_FAIL", b"TESSRYN_IO02_NVME_FAIL", b"TESSRYN_IO02_NVME_ADMIN_FAIL",
    b"TESSRYN_IO02_NAMESPACE_FAIL", b"TESSRYN_IO02_VTD_FAIL", b"TESSRYN_IO02_DMA_TEST_FAIL", b"TESSRYN_IO02_DMA_REVOKE_FAIL",
    b"TESSRYN_K01_FAIL", b"TESSRYN_K01_UNEXPECTED", b"TESSRYN_K01_EXCEPTION", b"TESSRYN_K01_PANIC",
)


def witness(serial: bytes, case: str, *, complete: bool = True) -> tuple[bytes | None, dict]:
    """Admit the actual first-command checkpoint and exact containment outcome."""
    require_evidence(case == CASE and type(serial) is bytes and len(serial) <= 1 << 20,
                     "unknown DMA timeout case or serial bytes")
    require_evidence(not any(marker in serial for marker in _FAILURE_MARKERS),
                     "guest reported an unexpected timeout-profile failure")
    lines = serial.splitlines(keepends=True)
    if not complete:
        require_evidence(CONTAINMENT_PREFIX not in serial, "containment precedes the paused checkpoint")
        return revoke.witness(serial, "retained", complete=False)
    require_evidence(len(lines) >= 5 and all(line.endswith(b"\n") for line in lines)
                     and serial.count(CONTAINMENT_PREFIX) == 1 and serial.count(DONE_PREFIX) == 1
                     and revoke._DONE.fullmatch(lines[-1]) is not None
                     and lines[-2].removesuffix(b"\n").removesuffix(b"\r") == CONTAINMENT_RECORD,
                     "missing or unexpected control-timeout containment outcome")
    checkpoint = b"".join(lines[:-2])
    _, fields = revoke.witness(checkpoint, "retained", complete=False)
    # Strip only VT-d/checkpoint/containment. Keep the actual original admin
    # record, preceding inventory and terminal DONE for the underlying verifier.
    admin_serial = b"".join(lines[:-4]) + lines[-1]
    return admin_serial, fields


def snapshot_requests(serial: bytes, case: str, stage: str, *, complete: bool = True) -> tuple[dict, ...]:
    require_evidence(stage in ("before", "after") and (complete or stage == "before"),
                     "invalid DMA timeout snapshot stage")
    _, fields = witness(serial, case, complete=complete)
    reads = tuple({"val": fields[address] if isinstance(address, str) else address,
                   "size": size, "filename": f"{stage}-{name}.bin"}
                  for name, address, size in revoke._BASE_READS)
    if stage == "after":
        reads += ({"val": revoke.VTD_BASE + 0xF8, "size": 8, "filename": "after-vtd-iotlb.bin"},)
    return reads


def expected_requests(serial: bytes, case: str) -> list[dict]:
    operations = [("qmp_capabilities", None), ("query-status", None), ("stop", None),
                  ("query-status", None), ("query-pci", None)]
    operations += [("pmemsave", arguments) for arguments in snapshot_requests(serial, case, "before")]
    operations += [("cont", None), ("query-status", None), ("stop", None),
                   ("query-status", None), ("query-pci", None)]
    operations += [("pmemsave", arguments) for arguments in snapshot_requests(serial, case, "after")]
    operations += [("quit", None)]
    return [{"id": index, "execute": operation,
             **({"arguments": arguments} if arguments is not None else {})}
            for index, (operation, arguments) in enumerate(operations, 1)]


def _verify_stage(fields: dict, snapshots: dict, stage: str) -> None:
    admin = (struct.pack("<I4xI4xIQQ", 0x00460001, 1, 0x10001, 0x01000000, 0x01001000)
             if stage == "before" else bytes(36))
    sq, cq = revoke._queues(1)
    expected = {
        "nvme-registers": struct.pack("<QI", CAP, VS), "nvme-admin": admin,
        "vtd-state": struct.pack("<QQIIQ", 0x80D2008C22260206, 0xF42, 0, fields["gsts"], fields["root"]),
        "vtd-tables": revoke._tables(fields, fields["data"] | 2),
        "vtd-fsts": bytes(4), "vtd-frcd": bytes(16), "dma-sq": sq, "dma-cq": cq,
    }
    require_evidence(all(snapshots.get(f"{stage}-{name}.bin") == raw for name, raw in expected.items()),
                     f"paused {stage} timeout state differs from the first completed transfer")


def verify_checkpoint(serial: bytes, case: str, pci, snapshots: dict) -> None:
    """Admit the successful first transfer before resuming without UART input."""
    _, fields = witness(serial, case, complete=False)
    admit_bar0(pci)
    _verify_stage(fields, snapshots, "before")
    revoke._identify(snapshots.get("before-dma-data.bin"))


def verify_timeout(serial: bytes, stderr: bytes, qmp_recv: bytes, qmp_send: bytes,
                   control: bytes, case: str, snapshots: dict) -> dict:
    admin_serial, fields = witness(serial, case)
    require_evidence(type(stderr) is bytes and not stderr and type(control) is bytes and control == b"",
                     "unexpected timeout-profile emulator diagnostics or UART input")
    require_evidence(set(snapshots) == set(SNAPSHOT_FILES)
                     and all(type(raw) is bytes for raw in snapshots.values()), "incomplete timeout snapshots")
    requests = expected_requests(serial, case)
    _, pci = revoke.monitor_inventories(serial, case, qmp_recv, qmp_send, requests=requests)
    base = verify_admin_queues(admin_serial, pci, "present", snapshots["after-nvme-registers.bin"],
                               snapshots["after-nvme-admin.bin"])
    for stage in ("before", "after"):
        _verify_stage(fields, snapshots, stage)
    data = snapshots["before-dma-data.bin"]
    revoke._identify(data)
    require_evidence(snapshots["after-dma-data.bin"] == data,
                     "timeout changed the completed first response")
    require_evidence(snapshots["after-vtd-iotlb.bin"] == struct.pack("<Q", revoke.IOTLB_ACK),
                     "timeout-profile initial IOTLB state differs")
    return {**base, "nvme_dma_timeout": {
        "case": case, **fields, "first_cid": 0x37, "dma_attempts": 1,
        "operation": "control_timeout", "operation_reason": "revoke-uart-resume-timeout",
        "cleanup": "controller_disabled_admin_registers_cleared", "cleanup_reason": "none",
        "dma_disposition": "reserved_until_vm_exit", "bme": 0, "control_hex": "",
        "iotlb": revoke.IOTLB_ACK, "fsts": 0, "fault_lo": 0, "fault_hi": 0,
    }}
