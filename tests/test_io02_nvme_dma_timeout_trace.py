"""Synthetic timeout evidence controls; these are not kernel execution evidence."""

import copy
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_io02_nvme_dma_revoke_trace import serial as revoke_serial, snapshots as revoke_snapshots
from test_io02_nvme_dma_test_trace import DATA
from test_io02_nvme_namespace_trace import (observe as namespace_observe, serial as namespace_serial,
                                             snapshots as namespace_snapshots, transcript as namespace_transcript)
from test_io02_nvme_trace import pci_fixture, wire
from tools import io02_nvme_dma_revoke_trace as revoke
from tools import io02_nvme_dma_timeout_trace as trace
from tools import build_io01_pci as builder
from tools import run_io01_pci as runner


def serial(*, complete=True, data=DATA):
    checkpoint = revoke_serial(complete=False, data=data)
    if not complete:
        return checkpoint
    done = revoke_serial().splitlines(keepends=True)[-1]
    return checkpoint + trace.CONTAINMENT_RECORD + b"\n" + done


def snapshots():
    files = revoke_snapshots()
    files["after-dma-sq.bin"] = files["before-dma-sq.bin"]
    files["after-dma-cq.bin"] = files["before-dma-cq.bin"]
    return files


def transcript(data):
    sent = trace.expected_requests(data, trace.CASE)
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


def observe(*, data=None, files=None, received=None, sent=None, control=b"", stderr=b"", case=trace.CASE):
    data = serial() if data is None else data
    files = snapshots() if files is None else files
    if received is None or sent is None:
        received, sent = transcript(data)
    return trace.verify_timeout(data, stderr, wire(received), wire(sent), control, case, files)


class DmaTimeoutTraceTests(unittest.TestCase):
    def test_timeout_image_is_case_bound_and_does_not_select_denial_or_revocation(self):
        flags = builder.case_flags(False, nvme_dma_timeout=True, case=trace.CASE)
        retained = builder.case_flags(False, nvme_dma_revoke=True, case="retained")
        self.assertEqual(flags, retained + ["--cfg", "io02_nvme_dma_timeout"])
        self.assertEqual(runner.qemu_command(trace.CASE, nvme_dma_timeout=True),
                         runner.qemu_command("retained", nvme_dma_revoke=True))
        for options in ({"nvme_dma_timeout": True},
                        {"nvme_dma_timeout": True, "case": "retained"},
                        {"nvme_dma_timeout": True, "case": "revoked"},
                        {"nvme_dma_timeout": True, "nvme_dma_revoke": True, "case": trace.CASE},
                        {"nvme_dma_timeout": True, "nvme_dma_test": True, "case": trace.CASE}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                builder.case_flags(False, **options)

    def test_completed_first_transfer_and_successful_timeout_cleanup_have_separate_outcomes(self):
        result = observe()["nvme_dma_timeout"]
        self.assertEqual(result["operation"], "control_timeout")
        self.assertEqual(result["operation_reason"], "revoke-uart-resume-timeout")
        self.assertEqual(result["cleanup"], "controller_disabled_admin_registers_cleared")
        self.assertEqual(result["cleanup_reason"], "none")
        self.assertEqual(result["dma_disposition"], "reserved_until_vm_exit")
        self.assertEqual(result["dma_attempts"], 1)
        self.assertEqual(result["control_hex"], "")
        self.assertEqual(result["bme"], 0)
        before = {name: raw for name, raw in snapshots().items() if name.startswith("before-")}
        trace.verify_checkpoint(serial(complete=False), trace.CASE, pci_fixture(), before)
        self.assertEqual(len(trace.snapshot_requests(serial(), trace.CASE, "before")), 9)
        self.assertEqual(len(trace.snapshot_requests(serial(), trace.CASE, "after")), 10)
        self.assertEqual(len(trace.expected_requests(serial(), trace.CASE)), 30)

    def test_any_release_byte_or_emulator_diagnostic_rejects_the_timeout_experiment(self):
        for control in (b"R", b"RR", b"\n", b"x", bytearray()):
            with self.subTest(control=control), self.assertRaises(ValueError):
                observe(control=control)
        for stderr in (b"unexpected\n", revoke.expected_stderr()):
            with self.subTest(stderr=stderr), self.assertRaises(ValueError):
                observe(stderr=stderr)

    def test_containment_must_report_exact_operation_cleanup_and_reserved_disposition(self):
        changes = (
            (b"operation=control_timeout", b"operation=completed"),
            (b"operation_reason=revoke-uart-resume-timeout", b"operation_reason=none"),
            (b"cleanup=controller_disabled_admin_registers_cleared", b"cleanup=unresolved"),
            (b"cleanup_reason=none", b"cleanup_reason=dma-disable-timeout"),
            (b"dma_disposition=reserved_until_vm_exit", b"dma_disposition=released"),
            (b"bme=0", b"bme=1"),
        )
        received, sent = transcript(serial())
        for old, new in changes:
            with self.subTest(field=old), self.assertRaises(ValueError):
                observe(data=serial().replace(old, new), received=received, sent=sent)
        lines = serial().splitlines(keepends=True)
        malformed = (b"".join(lines[:-2] + lines[-1:]), serial() + b"extra\n", serial() + serial(),
                     b"".join(lines[:-3] + [lines[-2], lines[-3], lines[-1]]),
                     serial().replace(trace.CONTAINMENT_RECORD, trace.CONTAINMENT_RECORD + b" extra=1"),
                     b"TESSRYN_IO02_DMA_REVOKE_FAIL reason=unexpected\n" + serial(),
                     b"TESSRYN_IO02_NAMESPACE_FAIL reason=unexpected\n" + serial())
        for data in malformed:
            with self.subTest(data=data[-200:]), self.assertRaises(ValueError):
                observe(data=data, received=received, sent=sent)

    def test_first_and_final_states_reject_changed_mapping_faults_data_or_controller(self):
        mutations = (("before-nvme-registers.bin", 0), ("before-nvme-admin.bin", 0),
                     ("before-vtd-state.bin", 20), ("before-vtd-tables.bin", 16400),
                     ("before-vtd-fsts.bin", 0), ("before-vtd-frcd.bin", 8),
                     ("before-dma-sq.bin", 24), ("before-dma-cq.bin", 12), ("before-dma-data.bin", 4),
                     ("after-nvme-admin.bin", 0), ("after-vtd-state.bin", 20),
                     ("after-vtd-tables.bin", 16400), ("after-vtd-fsts.bin", 0),
                     ("after-vtd-frcd.bin", 8), ("after-dma-data.bin", 4095),
                     ("after-dma-sq.bin", 64), ("after-dma-cq.bin", 16), ("after-vtd-iotlb.bin", 7))
        for name, offset in mutations:
            files = snapshots()
            raw = bytearray(files[name]); raw[offset] ^= 1; files[name] = bytes(raw)
            with self.subTest(name=name, offset=offset), self.assertRaises(ValueError):
                observe(files=files)
        files = snapshots()
        files["after-vtd-tables.bin"] = revoke_snapshots("revoked")["after-vtd-tables.bin"]
        with self.assertRaises(ValueError):
            observe(files=files)
        for name in trace.SNAPSHOT_FILES:
            files = snapshots(); files.pop(name)
            with self.subTest(missing=name), self.assertRaises(ValueError):
                observe(files=files)

    def test_timeout_cannot_be_replaced_by_a_second_completed_command(self):
        for name in ("after-dma-sq.bin", "after-dma-cq.bin"):
            files = snapshots(); files[name] = revoke_snapshots()[name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                observe(files=files)
        received, sent = transcript(serial())
        with self.assertRaises(ValueError):
            observe(data=revoke_serial(), received=received, sent=sent)

    def test_snapshot_addresses_need_a_retained_checkpoint_inside_distinct_image_spans(self):
        for address in (0, 0x121000, 0x122000, 0x125000, 0x129000, DATA + 1, 0x12C000, 0xFED90000):
            for complete in (False, True):
                with self.subTest(address=address, complete=complete), self.assertRaises(ValueError):
                    trace.snapshot_requests(serial(data=address, complete=complete), trace.CASE,
                                            "before", complete=complete)
        for case in ("retained", "revoked", "allowed", "unknown"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                trace.witness(serial(), case)
        with self.assertRaises(ValueError):
            trace.witness(serial().replace(b"case=retained", b"case=revoked"), trace.CASE)
        with self.assertRaises(ValueError):
            trace.snapshot_requests(serial(complete=False), trace.CASE, "after", complete=False)
        with self.assertRaises(ValueError):
            trace.witness(serial(), trace.CASE, complete=False)

    def test_staged_monitor_requires_exact_reads_both_inventories_and_ordered_run_states(self):
        for number in (6, 14, 20, 29):
            received, sent = transcript(serial())
            sent[number - 1]["arguments"]["size"] = float(sent[number - 1]["arguments"]["size"])
            with self.subTest(number=number), self.assertRaises(ValueError):
                observe(received=received, sent=sent)
            received, sent = transcript(serial())
            next(row for row in received if row.get("id") == number)["return"] = {"extra": 1}
            with self.assertRaises(ValueError):
                observe(received=received, sent=sent)
        received, sent = transcript(serial())
        different_pci = copy.deepcopy(received)
        next(row for row in different_pci if row.get("id") == 19)["return"][0]["bus"] = 1
        mutations = ([row for row in received if row.get("event") != "RESUME"],
                     received + [{"event": "STOP"}],
                     [row for row in received if row.get("id") != 14], different_pci)
        for rows in mutations:
            with self.subTest(rows=rows[-3:]), self.assertRaises(ValueError):
                observe(received=rows, sent=sent)

    def test_result_replay_hashes_nineteen_snapshots_and_requires_an_empty_receipt_file(self):
        data = serial(); received, sent = transcript(data)
        raw = dict(zip(runner.LOGS, (data, b"", wire(received), wire(sent))))
        raw[trace.CONTROL_FILE] = b""
        raw.update(snapshots())
        inputs = (b"manifest", b"disk", "qemu hash", {})
        measured = runner.observations(trace.CASE, data, b"", wire(received), wire(sent),
                                       nvme_dma_timeout=True, revoke_snapshots=snapshots(), control=b"")
        self.assertEqual(measured, observe())
        result = {**runner.header(trace.CASE, nvme_dma_timeout=True), "status": "pass",
                  "reason": runner.DMA_TIMEOUT_PASS_REASON, "bindings": runner.bindings(inputs),
                  "execution": runner.execution(trace.CASE, runner.Capture(
                      "completed", "serial, QMP and process streams completed", 0, 1), nvme_dma_timeout=True),
                  "observations": measured, "logs": [runner.reference(name, value) for name, value in raw.items()]}
        with tempfile.TemporaryDirectory() as temporary, patch.object(runner, "load_inputs", return_value=inputs):
            out = Path(temporary).resolve()
            for name, value in raw.items():
                (out / name).write_bytes(value)
            (out / "result.json").write_text(json.dumps(result))
            self.assertEqual(runner.verify_result(out / "unused", out, trace.CASE,
                                                  nvme_dma_timeout=True)["status"], "consistent")
            for name in ("before-dma-data.bin", "after-dma-sq.bin", "after-vtd-iotlb.bin", trace.CONTROL_FILE):
                (out / name).write_bytes(b"tampered")
                with self.subTest(name=name), self.assertRaises(ValueError):
                    runner.verify_result(out / "unused", out, trace.CASE, nvme_dma_timeout=True)
                (out / name).write_bytes(raw[name])
            (out / trace.CONTROL_FILE).unlink()
            with self.assertRaises(ValueError):
                runner.verify_result(out / "unused", out, trace.CASE, nvme_dma_timeout=True)
            (out / trace.CONTROL_FILE).write_bytes(b"R")
            changed = copy.deepcopy(result)
            changed["logs"] = [runner.reference(name, b"R" if name == trace.CONTROL_FILE else value)
                               for name, value in raw.items()]
            (out / "result.json").write_text(json.dumps(changed))
            with self.assertRaises(ValueError):
                runner.verify_result(out / "unused", out, trace.CASE, nvme_dma_timeout=True)


class NamespaceTimeoutIntegrationTests(unittest.TestCase):
    def test_namespace_and_timeout_flags_cannot_be_combined_or_bypass_profile_dispatch(self):
        mixed = {"nvme_namespace": True, "nvme_dma_timeout": True}
        for case in (trace.CASE, "present", "absent"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                builder.case_flags(False, case=case, **mixed)
            with self.subTest(case=case), self.assertRaises(ValueError):
                runner.qemu_command(case, **mixed)
        with self.assertRaises(ValueError):
            runner.profile_cases(**mixed)
        data = serial(); received, sent = transcript(data)
        # A fully valid timeout packet must not let timeout's dispatch priority
        # silently accept the simultaneously selected namespace profile.
        with self.assertRaises(ValueError):
            runner.observations(trace.CASE, data, b"", wire(received), wire(sent),
                                revoke_snapshots=snapshots(), control=b"", **mixed)

    def test_pure_namespace_cases_and_namespace_less_timeout_keep_their_own_evidence(self):
        for case in ("present", "absent"):
            with self.subTest(case=case):
                observed = namespace_observe(case)["nvme_namespace"]
                self.assertEqual(observed["state"], case)
                self.assertEqual(observed["nsid"], 1)
                self.assertEqual(observed["capacity_bytes"], 8388608 if case == "present" else 0)
                command = runner.qemu_command(case, nvme_namespace=True)
                self.assertEqual(any(item.startswith("nvme-ns,") for item in command), case == "present")
                self.assertEqual(any("namespace.raw" in item for item in command), case == "present")
                self.assertEqual(len(runner.snapshot_requests(case, nvme_namespace=True,
                                                              serial=namespace_serial(case))), 9)
                self.assertEqual(runner.header(case, nvme_namespace=True)["format"], runner.NAMESPACE_FORMAT)
        timeout_command = runner.qemu_command(trace.CASE, nvme_dma_timeout=True)
        self.assertFalse(any(item.startswith("nvme-ns,") or "namespace.raw" in item
                             for item in timeout_command))
        self.assertEqual(timeout_command, runner.qemu_command("retained", nvme_dma_revoke=True))
        self.assertEqual(observe()["nvme_dma_timeout"]["dma_attempts"], 1)
        self.assertEqual(runner.header(trace.CASE, nvme_dma_timeout=True)["format"], runner.DMA_TIMEOUT_FORMAT)
        self.assertEqual(len(runner.snapshot_requests(trace.CASE, nvme_dma_timeout=True, serial=serial())), 19)

    def test_namespace_identify_and_timeout_containment_packets_cannot_replace_each_other(self):
        for case in ("present", "absent"):
            data = namespace_serial(case); received, sent = namespace_transcript(data, case)
            with self.subTest(case=case), self.assertRaises(ValueError):
                trace.verify_timeout(data, b"", wire(received), wire(sent), b"", trace.CASE,
                                     namespace_snapshots(case))
            received, sent = transcript(serial())
            with self.subTest(case=case), self.assertRaises(ValueError):
                namespace_observe(case, data=serial(), received=received, sent=sent)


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
            if operation == "cont":
                assert first_reads == 9
                assert not select.select([sys.stdin], [], [], 0)[0], 'UART input must remain absent'
                Path("synthetic-resumed").write_bytes(b"no-uart-input")
            if operation in ("stop", "cont"):
                send({"event": "STOP" if operation == "stop" else "RESUME"})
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
            if operation == "quit":
                assert not select.select([sys.stdin], [], [], 0)[0]
                send({"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-qmp-quit"}})
            send({"return": reply, "id": number})
            if number == 2:
                sys.stdout.buffer.write(bytes.fromhex(bundle["checkpoint"]))
                sys.stdout.buffer.flush()
            if number == 16 and mode != "host_timeout":
                sys.stdout.buffer.write(bytes.fromhex(bundle["terminal"]))
                sys.stdout.buffer.flush()
            if operation == "quit":
                break
'''


class DmaTimeoutCaptureTests(unittest.TestCase):
    def capture_fixture(self, mode="success", *, corrupt_before=False):
        with tempfile.TemporaryDirectory(prefix="tt-", dir=Path("/tmp").resolve()) as temporary:
            scratch = Path(temporary).resolve()
            checkpoint = serial(complete=False)
            files = snapshots()
            if corrupt_before:
                files["before-dma-data.bin"] = bytes(4096)
            bundle = {"checkpoint": checkpoint.hex(), "terminal": serial()[len(checkpoint):].hex(),
                      "snapshots": {name: raw.hex() for name, raw in files.items()}, "pci": pci_fixture()}
            (scratch / "synthetic-fixture.json").write_text(json.dumps(bundle))
            command = [sys.executable, "-I", "-B", "-c", _PROCESS_FIXTURE, mode]
            with (patch.object(runner, "QEMU", Path(sys.executable)),
                  patch.object(runner, "qemu_command", return_value=command),
                  patch.object(runner.os, "write", side_effect=AssertionError("timeout profile must not write UART")) as write):
                captured = runner.capture(trace.CASE, scratch, nvme_dma_timeout=True,
                                          timeout=1 if mode == "host_timeout" else 3)
                write.assert_not_called()
            pid = int((scratch / "synthetic-pid").read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
            resumed = (scratch / "synthetic-resumed").exists()
            return captured, resumed

    def test_timeout_profile_resumes_after_first_capture_without_any_uart_write(self):
        captured, resumed = self.capture_fixture()
        self.assertEqual(captured.status, "completed", captured.reason)
        self.assertEqual(captured.returncode, 0)
        self.assertEqual(captured.control, b"")
        self.assertTrue(resumed)
        self.assertEqual(len(captured.revoke_snapshots), 19)
        result = runner.observations(trace.CASE, captured.serial, captured.stderr,
                                     captured.qmp_recv, captured.qmp_send, nvme_dma_timeout=True,
                                     revoke_snapshots=captured.revoke_snapshots, control=captured.control)
        self.assertEqual(result["nvme_dma_timeout"]["operation"], "control_timeout")
        self.assertEqual(result["nvme_dma_timeout"]["dma_attempts"], 1)

    def test_invalid_before_snapshot_prevents_resume_and_retains_first_stage(self):
        captured, resumed = self.capture_fixture(corrupt_before=True)
        self.assertEqual(captured.status, "fail", captured.reason)
        self.assertFalse(resumed)
        self.assertEqual(captured.control, b"")
        self.assertEqual(len(captured.revoke_snapshots), 9)
        self.assertIn(captured.returncode, (-signal.SIGTERM, -signal.SIGKILL))
        self.assertNotIn("cont", [row["execute"] for row in runner.qmp_records(captured.qmp_send)])

    def test_missing_guest_containment_times_out_host_and_never_claims_containment_success(self):
        captured, resumed = self.capture_fixture("host_timeout")
        self.assertEqual(captured.status, "timeout", captured.reason)
        self.assertTrue(resumed)
        self.assertEqual(captured.control, b"")
        self.assertEqual(len(captured.revoke_snapshots), 9)
        self.assertIn(captured.returncode, (-signal.SIGTERM, -signal.SIGKILL))
        self.assertNotIn(trace.CONTAINMENT_PREFIX, captured.serial)
        with self.assertRaises(ValueError):
            runner.observations(trace.CASE, captured.serial, captured.stderr,
                                captured.qmp_recv, captured.qmp_send, nvme_dma_timeout=True,
                                revoke_snapshots=captured.revoke_snapshots, control=captured.control)
