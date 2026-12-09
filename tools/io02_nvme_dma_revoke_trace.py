"""Verify two paused stages of one NVMe DMA mapping-revocation experiment."""

import re
import struct

from tools.build_io01_pci import DMA_REVOKE_CASES, PROFILE, canonical
from tools.g03.evidence import parse_json
from tools.io01_pci_trace import DONE_PREFIX, require_evidence
from tools.io02_nvme_admin_trace import (_LIVE_IMAGE as IMAGE_RECORD, _PRESENT as ADMIN_RECORD,
                                         verify_admin_queues)
from tools.io02_nvme_dma_trace import VTD_BASE, VTD_TABLES_SIZE, _WITNESS as VTD_RECORD
from tools.io02_nvme_dma_test_trace import DATA_IOVA, FAULT_HIGH, PAGE_BYTES
from tools.io02_nvme_trace import BAR0_ADDRESS, CAP, VS, admit_bar0


CONTROL_FILE = "control.log"
CONTROL_BYTE = b"R"
IOTLB_ACK = 0x1200_0000_0000_0000
CHECKPOINT_PREFIX = b"TESSRYN_IO02_DMA_REVOKE_CHECKPOINT "
_MARKER = b"TESSRYN_IO02_DMA_REVOKE"
_CHECKPOINT = re.compile(
    rb"TESSRYN_IO02_DMA_REVOKE_CHECKPOINT case=(retained|revoked) data=0x([0-9a-f]{16}) "
    rb"cid=0x0037 cq_status=0x0001 bme=0 await=R"
)
_FINAL = re.compile(
    rb"TESSRYN_IO02_DMA_REVOKE case=(retained|revoked) data=0x([0-9a-f]{16}) "
    rb"cid=0x0038 cq_status=0x0001 iotlb=0x([0-9a-f]{16}) fsts=0x([0-9a-f]{8}) "
    rb"fault_lo=0x([0-9a-f]{16}) fault_hi=0x([0-9a-f]{16}) bme=0"
)
_DONE = re.compile(re.escape(DONE_PREFIX) + rb"[0-9]{1,4}\r?\n")
_BASE_READS = (("nvme-registers", BAR0_ADDRESS, 12), ("nvme-admin", BAR0_ADDRESS + 0x14, 36),
               ("vtd-state", VTD_BASE + 8, 32), ("vtd-tables", "root", VTD_TABLES_SIZE),
               ("vtd-fsts", VTD_BASE + 0x34, 4), ("vtd-frcd", VTD_BASE + 0x220, 16),
               ("dma-sq", "asq", PAGE_BYTES), ("dma-cq", "acq", PAGE_BYTES),
               ("dma-data", "data", PAGE_BYTES))
SNAPSHOT_FILES = tuple(f"{stage}-{name}.bin" for stage in ("before", "after")
                       for name, _, _ in _BASE_READS) + ("after-vtd-iotlb.bin",)


def witness(serial: bytes, case: str, *, complete: bool = True) -> tuple[bytes | None, dict]:
    """Admit the image-owned spans even before the guest receives its release byte."""
    require_evidence(case in DMA_REVOKE_CASES and type(serial) is bytes,
                     "unknown DMA revocation case or serial bytes")
    lines = serial.splitlines(keepends=True)
    count = 2 if complete else 1
    require_evidence(serial.count(_MARKER) == count and len(lines) >= count + 3
                     and all(line.endswith(b"\n") for line in lines),
                     "missing or duplicate DMA revocation stage")
    if complete:
        require_evidence(_DONE.fullmatch(lines[-1]) is not None,
                         "missing terminal DMA revocation record")
        final = _FINAL.fullmatch(lines[-2].rstrip(b"\r\n"))
        checkpoint_line, prefix = lines[-3], lines[:-3]
        require_evidence(final is not None and final[1].decode("ascii") == case,
                         "malformed terminal DMA revocation record")
    else:
        require_evidence(DONE_PREFIX not in serial, "guest terminated before host release")
        checkpoint_line, prefix, final = lines[-1], lines[:-1], None
    checkpoint = _CHECKPOINT.fullmatch(checkpoint_line.rstrip(b"\r\n"))
    require_evidence(checkpoint is not None and checkpoint[1].decode("ascii") == case,
                     "malformed or out-of-order DMA checkpoint")
    admin = ADMIN_RECORD.fullmatch(prefix[-2].rstrip(b"\r\n"))
    vtd = VTD_RECORD.fullmatch(prefix[-1].rstrip(b"\r\n"))
    images = list(IMAGE_RECORD.finditer(serial))
    firmware_exit = serial.find(b"\nTESSRYN_K01_EXIT_BOOT_SERVICES_OK")
    require_evidence(admin is not None and vtd is not None and vtd[1] == b"ready"
                     and serial.count(b"TESSRYN_IO02_NVME_ADMIN") == 1
                     and serial.count(b"TESSRYN_IO02_VTD") == 1
                     and len(images) == 1 and images[0].start() < firmware_exit,
                     "missing admitted DMA queue, VT-d or image witness")
    asq, acq = (int(value, 16) for value in admin.groups()[:2])
    root, gsts = (int(value, 16) for value in vtd.groups()[1:])
    data = int(checkpoint[2], 16)
    start, end = (int(value, 16) for value in images[0].groups())
    spans = ((root, VTD_TABLES_SIZE), (asq, PAGE_BYTES), (acq, PAGE_BYTES), (data, PAGE_BYTES))
    require_evidence(0 < start < end <= PROFILE["memory_mib"] << 20
                     and start % PAGE_BYTES == end % PAGE_BYTES == 0 and gsts == 0xC000_0000
                     and all(address % PAGE_BYTES == 0 and start <= address <= end - size
                             for address, size in spans)
                     and all(left + left_size <= right or right + right_size <= left
                             for index, (left, left_size) in enumerate(spans)
                             for right, right_size in spans[index + 1:]),
                     "DMA revocation pages alias or leave the admitted image")
    fields = {"asq": asq, "acq": acq, "data": data, "root": root, "gsts": gsts}
    if complete:
        observed_data, iotlb, fsts, fault_lo, fault_hi = (int(value, 16) for value in final.groups()[1:])
        expected_fault = (2, DATA_IOVA, FAULT_HIGH) if case == "revoked" else (0, 0, 0)
        require_evidence(observed_data == data and iotlb == IOTLB_ACK
                         and (fsts, fault_lo, fault_hi) == expected_fault,
                         "terminal revocation, invalidation or fault witness differs")
        fields.update(iotlb=iotlb, fsts=fsts, fault_lo=fault_lo, fault_hi=fault_hi)
        # Remove only the later VT-d/revocation records; the original admin
        # verifier still consumes the actual terminal DONE and final MMIO bytes.
        return b"".join(prefix[:-1]) + lines[-1], fields
    return None, fields


def snapshot_requests(serial: bytes, case: str, stage: str, *, complete: bool = True) -> tuple[dict, ...]:
    require_evidence(stage in ("before", "after") and (complete or stage == "before"),
                     "invalid DMA snapshot stage")
    _, fields = witness(serial, case, complete=complete)
    reads = tuple({"val": fields[address] if isinstance(address, str) else address,
                   "size": size, "filename": f"{stage}-{name}.bin"} for name, address, size in _BASE_READS)
    if stage == "after":
        reads += ({"val": VTD_BASE + 0xF8, "size": 8, "filename": "after-vtd-iotlb.bin"},)
    return reads


def expected_requests(serial: bytes, case: str) -> list[dict]:
    operations = [("qmp_capabilities", None), ("query-status", None), ("stop", None),
                  ("query-status", None), ("query-pci", None)]
    operations += [("pmemsave", arguments) for arguments in snapshot_requests(serial, case, "before")]
    operations += [("cont", None), ("query-status", None), ("stop", None),
                   ("query-status", None), ("query-pci", None)]
    operations += [("pmemsave", arguments) for arguments in snapshot_requests(serial, case, "after")]
    operations += [("quit", None)]
    return [{"id": index, "execute": operation, **({"arguments": arguments} if arguments is not None else {})}
            for index, (operation, arguments) in enumerate(operations, 1)]


def _records(raw: bytes) -> list[dict]:
    require_evidence(type(raw) is bytes and raw.endswith(b"\n"), "incomplete QMP stream")
    rows = [parse_json(line) for line in raw.splitlines() if line.strip()]
    require_evidence(rows and all(type(row) is dict for row in rows), "invalid QMP records")
    return rows


def monitor_inventories(serial: bytes, case: str, received: bytes, sent: bytes, *, requests=None):
    require_evidence(len(received) + len(sent) <= 1 << 20, "QMP log budget exceeded")
    requests = expected_requests(serial, case) if requests is None else requests
    require_evidence(canonical(_records(sent)) == canonical(requests), "unexpected staged QMP commands")
    rows = _records(received)
    require_evidence(set(rows[0]) == {"QMP"} and type(rows[0]["QMP"]) is dict, "missing QMP greeting")
    returned, events = [], []
    rtc_path, rtc_count = None, 0
    for row in rows[1:]:
        if "event" not in row:
            require_evidence(set(row) == {"return", "id"} and type(row["id"]) is int
                             and row["id"] == len(returned) + 1, "invalid staged QMP reply")
            returned.append(row["return"])
            continue
        event = row["event"]
        require_evidence("id" not in row and "error" not in row and "return" not in row,
                         "invalid staged QMP event")
        if event == "RTC_CHANGE":
            data = row.get("data")
            require_evidence("SHUTDOWN" not in events and len(returned) < 30 and type(data) is dict
                             and set(data) == {"offset", "qom-path"} and type(data["offset"]) is int
                             and -(1 << 63) <= data["offset"] < 1 << 63
                             and type(data["qom-path"]) is str
                             and re.fullmatch(r"/machine/unattached/device\[[0-9]{1,3}\]/rtc", data["qom-path"])
                             and rtc_count < 32 and (rtc_path is None or data["qom-path"] == rtc_path),
                             "invalid staged RTC change")
            rtc_path, rtc_count = data["qom-path"], rtc_count + 1
            continue
        boundaries = (("STOP", (2, 3)), ("RESUME", (14, 15)), ("STOP", (16, 17)), ("SHUTDOWN", (29, 30)))
        require_evidence(len(events) < len(boundaries) and event == boundaries[len(events)][0]
                         and len(returned) in boundaries[len(events)][1], "out-of-order staged QMP event")
        if event == "SHUTDOWN":
            data = row.get("data")
            require_evidence(type(data) is dict and set(data) == {"guest", "reason"}
                             and data["guest"] is False and data["reason"] == "host-qmp-quit",
                             "shutdown was not the owned QMP quit")
        else:
            require_evidence("data" not in row, "unexpected staged run-state event data")
        events.append(event)
    require_evidence(len(returned) == 30 and events == ["STOP", "RESUME", "STOP", "SHUTDOWN"],
                     "incomplete staged QMP acknowledgments or events")
    for request, reply in zip(requests, returned):
        number, operation = request["id"], request["execute"]
        if operation == "query-status":
            running = number in (2, 16)
            require_evidence(type(reply) is dict and reply.get("status") == ("running" if running else "paused")
                             and reply.get("running") is running, "staged QMP run state differs")
        elif operation == "query-pci":
            require_evidence(type(reply) is list, "missing paused inventory")
        else:
            require_evidence(reply == {}, "staged QMP operation was not acknowledged")
    require_evidence(canonical(returned[4]) == canonical(returned[18]), "paused PCI inventories changed")
    return returned[4], returned[18]


def expected_stderr() -> bytes:
    return (b"qemu-system-x86_64: vtd_iova_to_sspte: detected sspte permission error "
            b"(iova=0x1002000, level=0x1, sspte=0x0, write=1, pasid=0x0)\n"
            b"qemu-system-x86_64: Interrupt Mask set, irq is not generated\n"
            b"qemu-system-x86_64: vtd_iommu_translate: detected translation failure (dev=01:00:00, iova=0x1002000)\n"
            b"qemu-system-x86_64: New fault is not recorded due to compression of faults\n")


def _tables(fields: dict, leaf: int) -> bytes:
    root = fields["root"]
    raw = bytearray(VTD_TABLES_SIZE)
    for offset, value in ((16, root + 4096 | 1), (4096, root + 8192 | 1), (4104, 0x101),
                          (8192, root + 12288 | 3), (12352, root + 16384 | 3),
                          (16384, fields["asq"] | 1), (16392, fields["acq"] | 2), (16400, leaf)):
        struct.pack_into("<Q", raw, offset, value)
    return bytes(raw)


def _queues(count: int) -> tuple[bytes, bytes]:
    sq, cq = bytearray(PAGE_BYTES), bytearray(PAGE_BYTES)
    for index in range(count):
        struct.pack_into("<I", sq, index * 64, (0x37 + index) << 16 | 6)
        struct.pack_into("<Q", sq, index * 64 + 24, DATA_IOVA)
        struct.pack_into("<I", sq, index * 64 + 40, 1)
        struct.pack_into("<IIHHHH", cq, index * 16, 0, 0, (index + 1) % 2, 0, 0x37 + index, 1)
    return bytes(sq), bytes(cq)


def _identify(data: bytes) -> None:
    require_evidence(type(data) is bytes and len(data) == PAGE_BYTES
                     and data[:4] == struct.pack("<HH", 0x1B36, 0x1AF4)
                     and data[4:24] == b"TESSRYN-PCI".ljust(20, b" ")
                     and data[24:64] == b"QEMU NVMe Ctrl".ljust(40, b" ")
                     and data[64:72] == b"11.1.2".ljust(8, b" "), "first DMA did not produce Identify data")


def _verify_stage(fields: dict, case: str, snapshots: dict, stage: str) -> None:
    before = stage == "before"
    expected_admin = struct.pack("<I4xI4xIQQ", 0x00460001, 1, 0x10001, 0x01000000, 0x01001000) if before else bytes(36)
    fault = (0, 0, 0) if before else (fields["fsts"], fields["fault_lo"], fields["fault_hi"])
    leaf = fields["data"] | 2 if before or case == "retained" else 0
    sq, cq = _queues(1 if before else 2)
    expected = {"nvme-registers": struct.pack("<QI", CAP, VS), "nvme-admin": expected_admin,
                "vtd-state": struct.pack("<QQIIQ", 0x80D2008C22260206, 0xF42, 0, fields["gsts"], fields["root"]),
                "vtd-tables": _tables(fields, leaf), "vtd-fsts": struct.pack("<I", fault[0]),
                "vtd-frcd": struct.pack("<QQ", *fault[1:]), "dma-sq": sq, "dma-cq": cq}
    require_evidence(all(snapshots.get(f"{stage}-{name}.bin") == raw for name, raw in expected.items()),
                     f"paused {stage} revocation state differs from the exact experiment")


def verify_checkpoint(serial: bytes, case: str, pci, snapshots: dict) -> None:
    """Refuse release until the first direct paused capture has passed."""
    _, fields = witness(serial, case, complete=False)
    admit_bar0(pci)
    _verify_stage(fields, case, snapshots, "before")
    _identify(snapshots.get("before-dma-data.bin"))


def verify_revoke(serial: bytes, stderr: bytes, qmp_recv: bytes, qmp_send: bytes,
                  control: bytes, case: str, snapshots: dict) -> dict:
    admin_serial, fields = witness(serial, case)
    require_evidence(len(serial) + len(stderr) <= 1 << 20 and control == CONTROL_BYTE,
                     "invalid revocation serial budget or host release receipt")
    require_evidence(stderr == (expected_stderr() if case == "revoked" else b""),
                     "unexpected revocation emulator diagnostics")
    require_evidence(set(snapshots) == set(SNAPSHOT_FILES)
                     and all(type(raw) is bytes for raw in snapshots.values()), "incomplete staged snapshots")
    _, pci = monitor_inventories(serial, case, qmp_recv, qmp_send)
    base = verify_admin_queues(admin_serial, pci, "present", snapshots["after-nvme-registers.bin"],
                               snapshots["after-nvme-admin.bin"])
    require_evidence(snapshots["before-nvme-registers.bin"] == snapshots["after-nvme-registers.bin"],
                     "controller capabilities changed between stages")
    for stage in ("before", "after"):
        _verify_stage(fields, case, snapshots, stage)
    data = snapshots["before-dma-data.bin"]
    _identify(data)
    require_evidence(snapshots["after-dma-data.bin"] == (b"\xa5" * PAGE_BYTES if case == "revoked" else data),
                     "second DMA did not match the retained or revoked mapping")
    require_evidence(snapshots["after-vtd-iotlb.bin"] == struct.pack("<Q", IOTLB_ACK),
                     "global IOTLB invalidation was not acknowledged")
    return {**base, "nvme_dma_revoke": {"case": case, **fields, "first_cid": 0x37, "second_cid": 0x38,
                                       "bme": 0, "control_hex": CONTROL_BYTE.hex(), "dma_attempts": 2}}
