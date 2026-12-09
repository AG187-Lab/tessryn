"""Synthetic revocation packets and subprocesses; none are kernel boot evidence."""

import copy
import json
import os
from pathlib import Path
import signal
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_io02_nvme_dma_trace import _READY, dma_serial
from test_io02_nvme_dma_test_trace import DATA, snapshots as transfer_snapshots
from test_io02_nvme_trace import pci_fixture, wire
from tools import build_io01_pci as builder
from tools import io02_nvme_dma_revoke_trace as trace
from tools import run_io01_pci as runner


def serial(case="retained", *, complete=True, data=DATA):
    checkpoint = (f"TESSRYN_IO02_DMA_REVOKE_CHECKPOINT case={case} data=0x{data:016x} "
                  "cid=0x0037 cq_status=0x0001 bme=0 await=R\n").encode()
    prefix, done = dma_serial(_READY).split(b"TESSRYN_IO01_PCI_DONE", 1)
    prefix += checkpoint
    if not complete:
        return prefix
    fsts, lo, hi = (2, trace.DATA_IOVA, trace.FAULT_HIGH) if case == "revoked" else (0, 0, 0)
    final = (f"TESSRYN_IO02_DMA_REVOKE case={case} data=0x{data:016x} cid=0x0038 cq_status=0x0001 "
             f"iotlb=0x1200000000000000 fsts=0x{fsts:08x} fault_lo=0x{lo:016x} fault_hi=0x{hi:016x} bme=0\n").encode()
    return prefix + final + b"TESSRYN_IO01_PCI_DONE" + done


def snapshots(case="retained"):
    initial = transfer_snapshots("allowed")
    result = {}
    for stage in ("before", "after"):
        for name, raw in initial.items():
            name = name.replace("nvme-admin-final", "nvme-admin")
            result[f"{stage}-{name}"] = raw
    result["before-nvme-admin.bin"] = struct.pack("<I4xI4xIQQ", 0x00460001, 1, 0x10001, 0x01000000, 0x01001000)
    sq = bytearray(result["after-dma-sq.bin"])
    struct.pack_into("<I", sq, 64, 0x00380006)
    struct.pack_into("<Q", sq, 88, trace.DATA_IOVA)
    struct.pack_into("<I", sq, 104, 1)
    result["after-dma-sq.bin"] = bytes(sq)
    cq = bytearray(result["after-dma-cq.bin"])
    struct.pack_into("<IIHHHH", cq, 16, 0, 0, 0, 0, 0x38, 1)
    result["after-dma-cq.bin"] = bytes(cq)
    result["after-vtd-iotlb.bin"] = struct.pack("<Q", trace.IOTLB_ACK)
    if case == "revoked":
        tables = bytearray(result["after-vtd-tables.bin"])
        struct.pack_into("<Q", tables, 16400, 0)
        result["after-vtd-tables.bin"] = bytes(tables)
        result["after-vtd-fsts.bin"] = struct.pack("<I", 2)
        result["after-vtd-frcd.bin"] = struct.pack("<QQ", trace.DATA_IOVA, trace.FAULT_HIGH)
        result["after-dma-data.bin"] = b"\xa5" * 4096
    return {name: result[name] for name in trace.SNAPSHOT_FILES}


def transcript(data, case="retained"):
    sent = trace.expected_requests(data, case)
    received = [{"QMP": {}}]
    for request in sent:
        number, operation = request["id"], request["execute"]
        if operation in ("stop", "cont"):
            received.append({"event": "STOP" if operation == "stop" else "RESUME"})
        if operation == "quit":
            received.append({"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-qmp-quit"}})
        if operation == "query-status":
            running = number in (2, 16)
            reply = {"running": running, "status": "running" if running else "paused"}
        else:
            reply = pci_fixture() if operation == "query-pci" else {}
        received.append({"return": reply, "id": number})
    return received, sent


def observe(case="retained", *, data=None, files=None, received=None, sent=None, control=b"R", stderr=None):
    data = serial(case) if data is None else data
    files = snapshots(case) if files is None else files
    if received is None or sent is None:
        received, sent = transcript(data, case)
    stderr = trace.expected_stderr() if stderr is None and case == "revoked" else stderr or b""
    return runner.observations(case, data, stderr, wire(received), wire(sent), nvme_dma_revoke=True,
                               revoke_snapshots=files, control=control)


class RevocationTraceTests(unittest.TestCase):
    def test_case_bound_builds_use_the_same_complete_translation_profile(self):
        retained = builder.case_flags(False, nvme_dma_revoke=True, case="retained")
        self.assertEqual(builder.case_flags(False, nvme_dma_revoke=True, case="revoked"),
                         retained + ["--cfg", "io02_dma_revoked"])
        self.assertEqual(retained[-4:], ["--cfg", "io02_nvme_dma_test", "--cfg", "io02_nvme_dma_revoke"])
        self.assertEqual(runner.qemu_command("retained", nvme_dma_revoke=True),
                         runner.qemu_command("revoked", nvme_dma_revoke=True))
        self.assertIn("dma-translation=on", " ".join(runner.qemu_command("retained", nvme_dma_revoke=True)))
        for kwargs in ({"nvme_dma_revoke": True}, {"nvme_dma_revoke": True, "case": "allowed"},
                       {"case": "retained"}, {"nvme_dma_revoke": True, "nvme_dma_test": True, "case": "retained"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                builder.case_flags(False, **kwargs)

    def test_two_direct_stages_require_a_successful_first_and_controlled_second_dma(self):
        for case in builder.DMA_REVOKE_CASES:
            with self.subTest(case=case):
                self.assertEqual(observe(case)["nvme_dma_revoke"]["dma_attempts"], 2)
                self.assertEqual(len(runner.snapshot_requests(case, nvme_dma_revoke=True, serial=serial(case))), 19)
                before = {name: raw for name, raw in snapshots(case).items() if name.startswith("before-")}
                trace.verify_checkpoint(serial(case, complete=False), case, pci_fixture(), before)
        corruptions = (("before-dma-data.bin", 4), ("before-dma-data.bin", 24),
                       ("before-dma-cq.bin", 12), ("before-dma-sq.bin", 24),
                       ("before-nvme-admin.bin", 0), ("before-vtd-fsts.bin", 0),
                       ("before-vtd-tables.bin", 16400), ("after-vtd-tables.bin", 16400),
                       ("after-dma-cq.bin", 24), ("after-dma-cq.bin", 28), ("after-dma-cq.bin", 30),
                       ("after-dma-sq.bin", 64), ("after-dma-sq.bin", 88), ("after-dma-data.bin", 4095),
                       ("after-vtd-frcd.bin", 8), ("after-vtd-fsts.bin", 0), ("after-vtd-iotlb.bin", 7))
        for case in builder.DMA_REVOKE_CASES:
            for name, offset in corruptions:
                files = snapshots(case)
                raw = bytearray(files[name]); raw[offset] ^= 1; files[name] = bytes(raw)
                with self.subTest(case=case, name=name, offset=offset), self.assertRaises(ValueError):
                    observe(case, files=files)
        # The retained arm compares all bytes, beyond its fixed Identify prefix.
        files = snapshots()
        files["after-dma-data.bin"] = files["after-dma-data.bin"][:-1] + b"\x01"
        with self.assertRaises(ValueError):
            observe(files=files)

    def test_no_stage_can_request_aliased_or_unadmitted_memory(self):
        for address in (0, 0x121000, 0x122000, 0x125000, 0x129000, DATA + 1, 0x12C000, 0xFED90000):
            for complete in (False, True):
                with self.subTest(address=address, complete=complete), self.assertRaises(ValueError):
                    trace.snapshot_requests(serial(data=address, complete=complete), "retained", "before", complete=complete)
        data = serial()
        lines = data.splitlines(keepends=True)
        bad = (data + data, data.replace(b"await=R", b"await=X"), data.replace(b"bme=0", b"bme=1"),
               data.replace(b"iotlb=0x1200000000000000", b"iotlb=0x9000000000000000"),
               data.replace(b"case=retained", b"case=revoked", 1),
               b"".join(lines[:-3] + [lines[-2], lines[-3], lines[-1]]),
               b"".join(lines[:-3] + lines[-2:]), data + b"extra\n")
        for packet in bad:
            with self.subTest(packet=packet[-200:]), self.assertRaises(ValueError):
                trace.witness(packet, "retained")

    def test_staged_monitor_replay_requires_all_reads_acknowledgments_and_ordered_events(self):
        data = serial()
        for number in (6, 14, 20, 29):
            received, sent = transcript(data)
            sent[number - 1]["arguments"]["size"] = float(sent[number - 1]["arguments"]["size"])
            with self.subTest(number=number), self.assertRaises(ValueError):
                observe(received=received, sent=sent)
            received, sent = transcript(data)
            next(row for row in received if row.get("id") == number)["return"] = {"extra": 1}
            with self.assertRaises(ValueError):
                observe(received=received, sent=sent)
        received, sent = transcript(data)
        mutations = [received[:4] + received[5:], received + [{"event": "RESUME"}],
                     [{**row, "event": "RESET"} if row.get("event") == "RESUME" else row for row in received],
                     [row for row in received if row.get("event") != "RESUME"],
                     [row for row in received if row.get("id") != 14]]
        different_pci = copy.deepcopy(received)
        next(row for row in different_pci if row.get("id") == 19)["return"][0]["bus"] = 1
        mutations.append(different_pci)
        for rows in mutations:
            with self.subTest(rows=rows[-3:]), self.assertRaises(ValueError):
                observe(received=rows, sent=sent)
        for control in (b"", b"RR", b"r", b"R\n"):
            with self.subTest(control=control), self.assertRaises(ValueError):
                observe(control=control)
        for stderr in (b"", trace.expected_stderr() + b"extra\n", trace.expected_stderr().replace(b"sspte=0x0", b"sspte=0x1")):
            with self.assertRaises(ValueError):
                observe("revoked", stderr=stderr)

    def test_result_replay_hashes_all_nineteen_snapshots_and_exact_release_receipt(self):
        for case in builder.DMA_REVOKE_CASES:
            data = serial(case); received, sent = transcript(data, case)
            raw = dict(zip(runner.LOGS, (data, trace.expected_stderr() if case == "revoked" else b"", wire(received), wire(sent))))
            raw[trace.CONTROL_FILE] = b"R"
            raw.update(snapshots(case))
            inputs = (b"manifest", b"disk", "qemu hash", {})
            result = {**runner.header(case, nvme_dma_revoke=True), "status": "pass", "reason": runner.DMA_REVOKE_PASS_REASON,
                      "bindings": runner.bindings(inputs),
                      "execution": runner.execution(case, runner.Capture("completed", "serial, QMP and process streams completed", 0, 1), nvme_dma_revoke=True),
                      "observations": observe(case), "logs": [runner.reference(name, value) for name, value in raw.items()]}
            with tempfile.TemporaryDirectory() as temporary, patch.object(runner, "load_inputs", return_value=inputs):
                out = Path(temporary).resolve()
                for name, value in raw.items():
                    (out / name).write_bytes(value)
                (out / "result.json").write_text(json.dumps(result))
                self.assertEqual(runner.verify_result(out / "unused", out, case, nvme_dma_revoke=True)["status"], "consistent")
                for name in ("before-dma-data.bin", "after-vtd-iotlb.bin", trace.CONTROL_FILE):
                    (out / name).write_bytes(b"tampered")
                    with self.subTest(case=case, name=name), self.assertRaises(ValueError):
                        runner.verify_result(out / "unused", out, case, nvme_dma_revoke=True)
                    (out / name).write_bytes(raw[name])


_PROCESS_FIXTURE = r'''
import json, os, select, socket, sys
from pathlib import Path

bundle = json.loads(Path("synthetic-fixture.json").read_text())
mode = sys.argv[1]
Path("synthetic-pid").write_text(str(os.getpid()))
with socket.socket(socket.AF_UNIX) as listener:
    listener.bind("qmp.sock"); listener.listen(1)
    connection, _ = listener.accept()
    with connection, connection.makefile("rb") as commands:
        def send(row):
            connection.sendall(json.dumps(row).encode() + b"\n")
        send({"QMP": {}})
        first_reads = 0
        for line in commands:
            request = json.loads(line)
            number, operation = request["id"], request["execute"]
            if operation in ("stop", "cont"):
                send({"event": "STOP" if operation == "stop" else "RESUME"})
            if operation == "cont":
                assert first_reads == 9
                assert select.select([sys.stdin], [], [], .5)[0]
                assert os.read(sys.stdin.fileno(), 1) == b"R"
                Path("synthetic-release").write_bytes(b"R")
            if operation == "pmemsave":
                arguments = request["arguments"]
                value = bytes.fromhex(bundle["snapshots"][arguments["filename"]])
                assert len(value) == arguments["size"]
                Path(arguments["filename"]).write_bytes(value)
                first_reads += arguments["filename"].startswith("before-")
            if operation == "query-status":
                running = number in (2, 16)
                reply = {"running": running, "status": "running" if running else "paused"}
            else:
                reply = bundle["pci"] if operation == "query-pci" else {}
            if number == 14 and mode == "bad_ack":
                reply = {"invalid": True}
            if operation == "quit":
                send({"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-qmp-quit"}})
            send({"return": reply, "id": number})
            if number == 2:
                if mode == "early_done":
                    sys.stdout.buffer.write(b"TESSRYN_IO01_PCI_DONE count=3\n")
                elif mode != "before_timeout":
                    sys.stdout.buffer.write(bytes.fromhex(bundle["checkpoint"]))
                sys.stdout.buffer.flush()
                if mode == "broken_stdin":
                    os.close(sys.stdin.fileno())
            if number == 16 and mode != "after_timeout":
                sys.stdout.buffer.write(bytes.fromhex(bundle["terminal"]))
                sys.stdout.buffer.flush()
            if operation == "quit":
                break
'''


class RevocationCaptureTests(unittest.TestCase):
    def capture_fixture(self, mode="success", *, corrupt_before=False, write_error=None):
        with tempfile.TemporaryDirectory(prefix="tr-", dir=Path("/tmp").resolve()) as temporary:
            scratch = Path(temporary).resolve()
            checkpoint = serial(complete=False)
            files = snapshots()
            if corrupt_before:
                files["before-dma-data.bin"] = bytes(4096)
            bundle = {"checkpoint": checkpoint.hex(), "terminal": serial()[len(checkpoint):].hex(),
                      "snapshots": {name: raw.hex() for name, raw in files.items()}, "pci": pci_fixture()}
            (scratch / "synthetic-fixture.json").write_text(json.dumps(bundle))
            command = [sys.executable, "-I", "-B", "-c", _PROCESS_FIXTURE, mode]
            with (patch.object(runner, "QEMU", Path(sys.executable)), patch.object(runner, "qemu_command", return_value=command)):
                if write_error is not None:
                    with patch.object(runner.os, "write", side_effect=write_error):
                        captured = runner.capture("retained", scratch, nvme_dma_revoke=True, timeout=2)
                else:
                    captured = runner.capture("retained", scratch, nvme_dma_revoke=True, timeout=1 if "timeout" in mode else 3)
            pid = int((scratch / "synthetic-pid").read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
            release = (scratch / "synthetic-release").read_bytes() if (scratch / "synthetic-release").exists() else b""
            return captured, release

    def test_capture_requires_first_reads_and_release_before_resume_then_reaps(self):
        captured, release = self.capture_fixture()
        self.assertEqual(captured.status, "completed", captured.reason)
        self.assertEqual(captured.returncode, 0)
        self.assertEqual(captured.control, b"R")
        self.assertEqual(release, b"R")
        self.assertEqual(len(captured.revoke_snapshots), 19)
        self.assertEqual(runner.observations("retained", captured.serial, captured.stderr, captured.qmp_recv, captured.qmp_send,
                                            nvme_dma_revoke=True, revoke_snapshots=captured.revoke_snapshots,
                                            control=captured.control)["nvme_dma_revoke"]["dma_attempts"], 2)

    def test_before_and_after_release_timeouts_preserve_partial_evidence_and_reap(self):
        for mode, control, count in (("before_timeout", b"", 0), ("after_timeout", b"R", 9)):
            captured, release = self.capture_fixture(mode)
            with self.subTest(mode=mode):
                self.assertEqual(captured.status, "timeout", captured.reason)
                self.assertIn(captured.returncode, (-signal.SIGTERM, -signal.SIGKILL))
                self.assertEqual(captured.control, control)
                self.assertEqual(len(captured.revoke_snapshots), count)
                self.assertEqual(release, control)

    def test_missing_checkpoint_bad_read_ack_and_invalid_first_data_do_not_release(self):
        for mode, corrupt in (("early_done", False), ("bad_ack", False), ("success", True), ("broken_stdin", False)):
            captured, release = self.capture_fixture(mode, corrupt_before=corrupt)
            with self.subTest(mode=mode, corrupt=corrupt):
                self.assertEqual(captured.status, "fail", captured.reason)
                self.assertEqual(captured.control, b"")
                self.assertEqual(release, b"")
                self.assertIn(captured.returncode, (-signal.SIGTERM, -signal.SIGKILL))

    def test_nonblocking_control_write_failure_never_resumes_or_claims_release(self):
        for error in (BlockingIOError(), BrokenPipeError()):
            captured, release = self.capture_fixture(write_error=error)
            with self.subTest(error=type(error).__name__):
                self.assertEqual(captured.status, "fail", captured.reason)
                self.assertEqual(captured.reason, f"paused UART release write rejected ({type(error).__name__})")
                self.assertEqual(set(captured.revoke_snapshots),
                                 {name for name in trace.SNAPSHOT_FILES if name.startswith("before-")})
                self.assertEqual(len(captured.revoke_snapshots), 9)
                self.assertEqual(captured.control, b"")
                self.assertEqual(release, b"")
                self.assertNotIn("cont", [row["execute"] for row in runner.qmp_records(captured.qmp_send)])
