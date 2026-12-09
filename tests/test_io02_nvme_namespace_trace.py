"""Synthetic rejection controls for fixed namespace discovery; not guest evidence."""

import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from test_io02_nvme_dma_test_trace import serial as dma_serial, snapshots as dma_snapshots
from test_io02_nvme_trace import exchange, wire
from tools import build_io01_pci as builder
from tools import io02_nvme_namespace_trace as trace
from tools import run_io01_pci as runner


def serial(case="present"):
    values = (16384, 16384, 16384, 512, 8388608, 0x54535352594e0001) if case == "present" else (0,) * 6
    record = (f"TESSRYN_IO02_NAMESPACE nsid=1 state={case} nsze={values[0]} ncap={values[1]} "
              f"nuse={values[2]} lba_bytes={values[3]} capacity_bytes={values[4]} eui64=0x{values[5]:016x}\n").encode()
    return dma_serial().replace(b"TESSRYN_IO01_PCI_DONE", record + b"TESSRYN_IO01_PCI_DONE")


def snapshots(case="present"):
    files = dma_snapshots()
    command = bytearray(files[runner.SQ_FILE])
    struct.pack_into("<I", command, 4, 1)
    struct.pack_into("<I", command, 40, 0)
    files[runner.SQ_FILE] = bytes(command)
    payload = bytearray(4096)
    if case == "present":
        struct.pack_into("<QQQ", payload, 0, 16384, 16384, 16384)
        payload[25] = 7
        payload[120:128] = bytes.fromhex("54535352594e0001")
        payload[130] = 9
    files[runner.DATA_FILE] = bytes(payload)
    return files


def transcript(data, case):
    received, sent = exchange(present=True)
    received, sent = received[:6], sent[:5]
    reads = runner.snapshot_requests(case, nvme_namespace=True, serial=data)
    for request_id, arguments in enumerate(reads, 6):
        sent.append({"id": request_id, "execute": "pmemsave", "arguments": arguments})
        received.append({"id": request_id, "return": {}})
    request_id = 6 + len(reads)
    sent.append({"id": request_id, "execute": "quit"})
    received += [{"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-qmp-quit"}},
                 {"id": request_id, "return": {}}]
    return received, sent


def observe(case="present", *, data=None, files=None, received=None, sent=None):
    data = serial(case) if data is None else data
    files = snapshots(case) if files is None else files
    if received is None or sent is None:
        received, sent = transcript(data, case)
    return runner.observations(case, data, b"", wire(received), wire(sent), nvme_namespace=True,
                               nvme_snapshot=files["nvme-registers.bin"], admin_snapshot=files["nvme-admin-final.bin"],
                               vtd_state=files["vtd-state.bin"], vtd_tables=files["vtd-tables.bin"],
                               dma_snapshots={name: files[name] for name in runner.DMA_TEST_LOGS})


class NamespaceDiscoveryTests(unittest.TestCase):
    def test_profiles_bind_fixed_geometry_case_and_read_only_backing(self):
        present = builder.case_flags(False, nvme_namespace=True, case="present")
        absent = builder.case_flags(False, nvme_namespace=True, case="absent")
        self.assertEqual(absent, present + ["--cfg", "io02_namespace_absent"])
        self.assertIn("io02_nvme_dma_test", present)
        self.assertIn("io02_nvme_namespace", present)
        self.assertEqual(builder.artifact_type(False, False, nvme_namespace=True), builder.NAMESPACE_ARTIFACT_TYPE)
        for case in (None, "allowed", "denied", "blocked"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                builder.case_flags(False, nvme_namespace=True, case=case)
        with self.assertRaises(ValueError):
            builder.case_flags(False, nvme_dma_test=True, nvme_namespace=True, case="present")
        for case in ("present", "absent"):
            command = runner.qemu_command(case, nvme_namespace=True)
            self.assertTrue(any("dma-translation=on" in item for item in command))
            self.assertTrue(any("serial=TESSRYN-PCI" in item for item in command))
            self.assertEqual(any("nvme-ns," in item for item in command), case == "present")
        command = runner.qemu_command("present", nvme_namespace=True)
        self.assertIn("driver=file,node-name=namespace-file,filename=namespace.raw,read-only=on", command)
        self.assertIn("driver=raw,node-name=namespace,read-only=on,file=namespace-file", command)
        self.assertTrue(any("nsid=1,eui64=0x54535352594e0001,logical_block_size=512,physical_block_size=512" in item for item in command))

    def test_present_identity_capacity_and_format_and_absent_entire_zero_response(self):
        for case in ("present", "absent"):
            result = observe(case)["nvme_namespace"]
            self.assertEqual(result["nsid"], 1)
            self.assertEqual(result["state"], case)
            self.assertEqual(result["capacity_bytes"], 8388608 if case == "present" else 0)
            self.assertEqual(result["lba_bytes"], 512 if case == "present" else 0)
        files = snapshots("absent")
        files[runner.DATA_FILE] = bytes(4095) + b"\x01"
        with self.assertRaises(ValueError):
            observe("absent", files=files)

    def test_unsupported_and_malformed_geometry_are_rejected(self):
        for offset, value in ((1, 0), (9, 0), (17, 0), (25, 16), (26, 8), (26, 16),
                              (29, 1), (120, 0), (128, 8), (130, 12), (130, 63)):
            files = snapshots()
            payload = bytearray(files[runner.DATA_FILE])
            payload[offset] = value
            files[runner.DATA_FILE] = bytes(payload)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                observe(files=files)
        for offset, value in ((0, 16385), (8, 16385), (16, 16385), (0, (1 << 64) - 1)):
            files = snapshots()
            payload = bytearray(files[runner.DATA_FILE])
            struct.pack_into("<Q", payload, offset, value)
            files[runner.DATA_FILE] = bytes(payload)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                observe(files=files)

    def test_exact_namespace_command_faults_permissions_completion_and_teardown_required(self):
        for filename, offset in ((runner.SQ_FILE, 4), (runner.SQ_FILE, 40), (runner.SQ_FILE, 32),
                                  (runner.CQ_FILE, 12), (runner.FSTS_FILE, 0), (runner.FRCD_FILE, 0),
                                  ("vtd-tables.bin", 16400), ("nvme-admin-final.bin", 0)):
            files = snapshots()
            payload = bytearray(files[filename])
            payload[offset] ^= 1
            files[filename] = bytes(payload)
            with self.subTest(filename=filename, offset=offset), self.assertRaises(ValueError):
                observe(files=files)

    def test_case_and_geometry_serial_are_bound_to_response(self):
        for data in (serial("absent"), serial() + serial(), serial().replace(b"nsid=1", b"nsid=2"),
                      serial().replace(b"capacity_bytes=8388608", b"capacity_bytes=8388609"),
                      serial().replace(b"lba_bytes=512", b"lba_bytes=4096")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                observe(data=data)

    def test_same_paused_process_transcript_cannot_change_monitor_reads(self):
        received, sent = transcript(serial(), "present")
        sent[-2]["arguments"]["val"] += 4096
        with self.assertRaises(ValueError):
            observe(received=received, sent=sent)

    def test_replay_binds_every_snapshot_for_both_namespace_cases(self):
        for case in ("present", "absent"):
            data = serial(case)
            received, sent = transcript(data, case)
            logs = dict(zip(runner.LOGS, (data, b"", wire(received), wire(sent))))
            logs.update(snapshots(case))
            inputs = (b"manifest", b"disk", "qemu hash", {})
            result = {**runner.header(case, nvme_namespace=True), "status": "pass", "reason": runner.NAMESPACE_PASS_REASON,
                      "bindings": runner.bindings(inputs),
                      "execution": runner.execution(case, runner.Capture("completed", "serial, QMP and process streams completed", 0, 1),
                                                    nvme_namespace=True),
                      "observations": observe(case), "logs": [runner.reference(name, raw) for name, raw in logs.items()]}
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary, patch.object(runner, "load_inputs", return_value=inputs):
                out = Path(temporary).resolve()
                for name, raw in logs.items():
                    (out / name).write_bytes(raw)
                (out / "result.json").write_text(json.dumps(result))
                self.assertEqual(runner.verify_result(out / "unused.json", out, case, nvme_namespace=True)["status"], "consistent")
                (out / runner.DATA_FILE).write_bytes(b"\xa5" * 4096)
                with self.assertRaises(ValueError):
                    runner.verify_result(out / "unused.json", out, case, nvme_namespace=True)
