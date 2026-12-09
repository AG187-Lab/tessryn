"""Synthetic controls for an original, namespace-less NVMe DMA capture."""

import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from test_io02_nvme_dma_trace import _READY, _READY_STATE, _TABLES, dma_serial
from test_io02_nvme_admin_trace import _FINAL_SNAPSHOT
from test_io02_nvme_trace import SNAPSHOT, exchange, wire
from tools import build_io01_pci as builder
from tools import io02_nvme_dma_test_trace as trace
from tools import run_io01_pci as runner


DATA = 0x12B000
ASQ = 0x121000
ACQ = 0x122000
ROOT = 0x125000


def serial(case="allowed", *, data=DATA):
    fsts, lo, hi = (0, 0, 0) if case == "allowed" else (2, trace.DATA_IOVA, trace.FAULT_HIGH)
    record = (f"TESSRYN_IO02_DMA_TEST mode={case} data=0x{data:016x} cq_status=0x0001 "
              f"fsts=0x{fsts:08x} fault_lo=0x{lo:016x} fault_hi=0x{hi:016x} bme=0\n").encode()
    return dma_serial(_READY).replace(b"TESSRYN_IO01_PCI_DONE", record + b"TESSRYN_IO01_PCI_DONE")


def snapshots(case="allowed"):
    tables = bytearray(_TABLES)
    struct.pack_into("<Q", tables, 16400, DATA | (2 if case == "allowed" else 1))
    sq = bytearray(4096)
    struct.pack_into("<I", sq, 0, 0x0037_0006)
    struct.pack_into("<Q", sq, 24, trace.DATA_IOVA)
    struct.pack_into("<I", sq, 40, 1)
    cq = struct.pack("<IIHHHH", 0, 0, 1, 0, 0x37, 1) + bytes(4080)
    data = bytearray(4096) if case == "allowed" else bytearray(b"\xa5" * 4096)
    if case == "allowed":
        data[:4] = struct.pack("<HH", 0x1B36, 0x1AF4)
        data[4:24] = b"TESSRYN-PCI".ljust(20, b" ")
        data[24:64] = b"QEMU NVMe Ctrl".ljust(40, b" ")
        data[64:72] = b"11.1.2".ljust(8, b" ")
    return {"nvme-registers.bin": SNAPSHOT, "nvme-admin-final.bin": _FINAL_SNAPSHOT,
            "vtd-state.bin": _READY_STATE, "vtd-tables.bin": bytes(tables),
            trace.FSTS_FILE: struct.pack("<I", 0 if case == "allowed" else 2),
            trace.FRCD_FILE: bytes(16) if case == "allowed" else struct.pack("<QQ", trace.DATA_IOVA, trace.FAULT_HIGH),
            trace.SQ_FILE: bytes(sq), trace.CQ_FILE: cq, trace.DATA_FILE: bytes(data)}


def transcript(data, case="allowed"):
    received, sent = exchange(present=True)
    # Keep the existing successful greeting/running/pause/inventory messages.
    received = received[:6]
    sent = sent[:5]
    reads = runner.snapshot_requests(case, nvme_dma_test=True, serial=data)
    for request_id, arguments in enumerate(reads, 6):
        sent.append({"id": request_id, "execute": "pmemsave", "arguments": arguments})
        received.append({"id": request_id, "return": {}})
    request_id = 6 + len(reads)
    sent.append({"id": request_id, "execute": "quit"})
    received += [{"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-qmp-quit"}},
                 {"id": request_id, "return": {}}]
    return received, sent


def observe(case="allowed", *, data=None, files=None, stderr=None, received=None, sent=None):
    data = serial(case) if data is None else data
    files = snapshots(case) if files is None else files
    stderr = trace.expected_stderr(DATA) if stderr is None and case == "denied" else stderr or b""
    if received is None or sent is None:
        received, sent = transcript(data, case)
    return runner.observations(case, data, stderr, wire(received), wire(sent), nvme_dma_test=True,
                               nvme_snapshot=files["nvme-registers.bin"], admin_snapshot=files["nvme-admin-final.bin"],
                               vtd_state=files["vtd-state.bin"], vtd_tables=files["vtd-tables.bin"],
                               dma_snapshots={name: files[name] for name in runner.DMA_TEST_LOGS})


class DmaTransferTests(unittest.TestCase):
    def test_each_image_case_is_bound_and_both_guests_use_translation(self):
        allowed = builder.case_flags(False, nvme_dma_test=True, case="allowed")
        denied = builder.case_flags(False, nvme_dma_test=True, case="denied")
        self.assertEqual(denied, allowed + ["--cfg", "io02_dma_denied"])
        self.assertIn("io02_nvme_dma_test", allowed)
        for enabled, case in ((True, None), (True, "blocked"), (False, "allowed")):
            with self.subTest(enabled=enabled, case=case), self.assertRaises(ValueError):
                builder.case_flags(False, nvme_dma_test=enabled, case=case)
        self.assertEqual(runner.qemu_command("allowed", nvme_dma_test=True),
                         runner.qemu_command("denied", nvme_dma_test=True))
        self.assertTrue(any("dma-translation=on" in item for item in runner.qemu_command("allowed", nvme_dma_test=True)))
        for case in ("present", "blocked"):
            with self.assertRaises(ValueError):
                runner.qemu_command(case, nvme_dma_test=True)

    def test_allowed_and_denied_require_actual_response_and_fault_evidence(self):
        for case, fault in (("allowed", 0), ("denied", trace.FAULT_HIGH)):
            with self.subTest(case=case):
                result = observe(case)
                self.assertEqual(result["nvme_dma_test"]["mode"], case)
                self.assertEqual(result["nvme_dma_test"]["fault_hi"], fault)
                self.assertTrue(result["nvme_dma_test"]["dma_attempted"])
        for case, filename, offset in (("allowed", trace.DATA_FILE, 4), ("denied", trace.DATA_FILE, 4095),
                                        ("denied", trace.FRCD_FILE, 8), ("denied", trace.FSTS_FILE, 0),
                                        ("allowed", trace.SQ_FILE, 24), ("denied", trace.CQ_FILE, 12),
                                        ("allowed", "vtd-tables.bin", 16400)):
            files = snapshots(case)
            raw = bytearray(files[filename])
            raw[offset] ^= 1
            files[filename] = bytes(raw)
            with self.subTest(case=case, filename=filename), self.assertRaises(ValueError):
                observe(case, files=files)

    def test_no_unsafe_or_aliasing_monitor_read_can_be_requested(self):
        for address in (0, ASQ, ACQ, ROOT, ROOT + 4 * 4096, DATA + 1, 0x12C000, 0xFED90000):
            with self.subTest(address=address), self.assertRaises(ValueError):
                runner.snapshot_requests("allowed", nvme_dma_test=True, serial=serial(data=address))
        for data in (serial() + serial(), serial().replace(b"bme=0", b"bme=1"), serial("denied")):
            with self.assertRaises(ValueError):
                runner.snapshot_requests("allowed", nvme_dma_test=True, serial=data)

    def test_stderr_is_exact_for_the_single_denied_write(self):
        expected = trace.expected_stderr(DATA)
        lines = expected.splitlines(keepends=True)
        self.assertEqual(len(lines), 4)
        for case, stderr in (("allowed", expected), ("denied", b""), ("denied", expected + expected),
                              ("denied", expected.replace(b"write=1", b"write=0")),
                              ("denied", expected + b"unexpected\n"),
                              ("denied", b"".join(lines[:1] + lines[2:])),
                              ("denied", b"".join(lines[:-1])),
                              ("denied", b"".join(lines[:1] + [lines[2], lines[1]] + lines[3:]))):
            with self.subTest(case=case, stderr=stderr), self.assertRaises(ValueError):
                observe(case, stderr=stderr)

    def test_all_monitor_reads_and_complete_acknowledgments_are_bound(self):
        data = serial()
        for override in ({"val": DATA + 4096}, {"size": 4096.0}, {"filename": "another.bin"}):
            received, sent = transcript(data)
            sent[-2]["arguments"].update(override)
            with self.subTest(override=override), self.assertRaises(ValueError):
                observe(data=data, received=received, sent=sent)
        received, sent = transcript(data)
        received[-3]["return"] = {"extra": 1}
        with self.assertRaises(ValueError):
            observe(data=data, received=received, sent=sent)

    def test_packet_replay_binds_every_response_and_fault_snapshot(self):
        data = serial("denied")
        received, sent = transcript(data, "denied")
        logs = dict(zip(runner.LOGS, (data, trace.expected_stderr(DATA), wire(received), wire(sent))))
        logs.update(snapshots("denied"))
        inputs = (b"manifest", b"disk", "qemu hash", {})
        result = {**runner.header("denied", nvme_dma_test=True), "status": "pass", "reason": runner.DMA_TEST_PASS_REASON,
                  "bindings": runner.bindings(inputs),
                  "execution": runner.execution("denied", runner.Capture("completed", "serial, QMP and process streams completed", 0, 1),
                                                 nvme_dma_test=True),
                  "observations": observe("denied"), "logs": [runner.reference(name, raw) for name, raw in logs.items()]}
        with tempfile.TemporaryDirectory() as temporary, patch.object(runner, "load_inputs", return_value=inputs):
            out = Path(temporary).resolve()
            for name, raw in logs.items():
                (out / name).write_bytes(raw)
            (out / "result.json").write_text(json.dumps(result))
            self.assertEqual(runner.verify_result(out / "unused.json", out, "denied", nvme_dma_test=True)["status"], "consistent")
            (out / trace.DATA_FILE).write_bytes(bytes(4096))
            with self.assertRaises(ValueError):
                runner.verify_result(out / "unused.json", out, "denied", nvme_dma_test=True)
