"""Synthetic block-read evidence rejection controls; these do not claim guest runs."""

import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import test_io02_nvme_dma_timeout_trace as timeout
from test_io02_nvme_namespace_trace import serial as namespace_serial, snapshots as namespace_snapshots
from test_io02_nvme_trace import exchange, wire
from tools import build_io01_pci as builder
from tools import io02_nvme_block_read_trace as trace
from tools import run_io01_pci as runner

NS_DATA, IO_SQ, IO_CQ, READ_DATA = 0x12b000, 0x12c000, 0x12d000, 0x12e000
# Expected SLBA, raw zero-based NLB and completion status including phase.
COMMANDS = {"read": (7, 0, 1), "out-of-range": (16384, 0, 0x8101),
            "last-four": (16380, 3, 1), "cross-end": (16381, 3, 0x8101)}


def sector(lba):
    return bytes((lba * 17 + i * 29 + 0x53) % 256 for i in range(512))


def serial(case="read"):
    data = b"".join(line for line in namespace_serial().splitlines(keepends=True)
                     if not line.startswith(b"TESSRYN_IO02_DMA_TEST"))
    data = data.replace(b"image_end=0x12c000", b"image_end=0x12f000")
    lba, _, status = COMMANDS[case]
    operation, reason = ("completed", "none") if status == 1 else ("rejected", "read-lba-range")
    read = (f"TESSRYN_IO02_NVME_READ case={case} ns_data=0x{NS_DATA:016x} iosq=0x{IO_SQ:016x} "
            f"iocq=0x{IO_CQ:016x} data=0x{READ_DATA:016x} lba={lba} cq_status=0x{status:04x} "
            "fsts=0x00000000 fault_lo=0x0000000000000000 fault_hi=0x0000000000000000 bme=0\n"
            f"TESSRYN_IO02_CONTAINMENT operation={operation} operation_reason={reason} "
            "cleanup=controller_disabled_admin_registers_cleared cleanup_reason=none "
            "dma_disposition=reserved_until_vm_exit bme=0\n").encode()
    return data.replace(b"TESSRYN_IO01_PCI_DONE", read + b"TESSRYN_IO01_PCI_DONE")


def snapshots(case="read"):
    files = namespace_snapshots()
    tables = bytearray(files["vtd-tables.bin"])
    for offset, physical, permissions in ((16408, IO_SQ, 1), (16416, IO_CQ, 2), (16424, READ_DATA, 2)):
        struct.pack_into("<Q", tables, offset, physical | permissions)
    files["vtd-tables.bin"] = bytes(tables)
    sq = bytearray(4096)
    # Construct the expected guest commands independently of the verifier.
    struct.pack_into("<II", sq, 0, 0x00370006, 1)
    struct.pack_into("<Q", sq, 24, 0x1002000)
    struct.pack_into("<I", sq, 64, 0x00380005)
    struct.pack_into("<Q", sq, 64 + 24, 0x1004000)
    struct.pack_into("<II", sq, 64 + 40, 0x10001, 1)
    struct.pack_into("<I", sq, 128, 0x00390001)
    struct.pack_into("<Q", sq, 128 + 24, 0x1003000)
    struct.pack_into("<II", sq, 128 + 40, 0x10001, 0x10001)
    files[runner.SQ_FILE] = bytes(sq)
    files[runner.CQ_FILE] = (struct.pack("<IIII", 0, 0, 1, 0x10037)
                            + struct.pack("<IIII", 0, 0, 2, 0x10038)
                            + struct.pack("<IIII", 0, 0, 3, 0x10039) + bytes(4048))
    iosq = bytearray(4096)
    struct.pack_into("<II", iosq, 0, 0x003a0002, 1)
    struct.pack_into("<Q", iosq, 24, 0x1005000)
    lba, nlb, status = COMMANDS[case]
    struct.pack_into("<Q", iosq, 40, lba)
    struct.pack_into("<H", iosq, 48, nlb)
    files[trace.IO_SQ_FILE] = bytes(iosq)
    files[trace.IO_CQ_FILE] = struct.pack("<IIII", 0, 0, 0x10001, (status << 16) | 0x3a) + bytes(4080)
    if case == "last-four":
        payload = sector(16380) + sector(16381) + sector(16382) + sector(16383)
    else:
        payload = sector(7) if case == "read" else b""
    files[trace.READ_DATA_FILE] = payload + b"\xa5" * (4096 - len(payload))
    return files


def transcript(data, case):
    received, sent = exchange(present=True)
    received, sent = received[:6], sent[:5]
    reads = runner.snapshot_requests(case, nvme_block_read=True, serial=data)
    for request_id, arguments in enumerate(reads, 6):
        sent.append({"id": request_id, "execute": "pmemsave", "arguments": copy.deepcopy(arguments)})
        received.append({"id": request_id, "return": {}})
    request_id = 6 + len(reads)
    sent.append({"id": request_id, "execute": "quit"})
    received += [{"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-qmp-quit"}},
                 {"id": request_id, "return": {}}]
    return received, sent


def observe(case="read", *, data=None, files=None, stderr=b"", received=None, sent=None):
    data, files = serial(case) if data is None else data, snapshots(case) if files is None else files
    if received is None or sent is None:
        received, sent = transcript(data, case)
    return runner.observations(case, data, stderr, wire(received), wire(sent), nvme_block_read=True,
                               nvme_snapshot=files["nvme-registers.bin"], admin_snapshot=files["nvme-admin-final.bin"],
                               vtd_state=files["vtd-state.bin"], vtd_tables=files["vtd-tables.bin"],
                               dma_snapshots={name: files[name] for name in trace.SNAPSHOT_LOGS})


class BlockReadTests(unittest.TestCase):
    def test_profiles_bind_case_and_both_use_the_same_read_only_namespace(self):
        self.assertEqual(set(builder.BLOCK_READ_CASES), set(COMMANDS))
        flags = builder.case_flags(False, nvme_block_read=True, case="read")
        four = flags + ["--cfg", "io02_read_four_blocks"]
        self.assertEqual(builder.case_flags(False, nvme_block_read=True, case="last-four"), four)
        self.assertEqual(builder.case_flags(False, nvme_block_read=True, case="cross-end"),
                         four + ["--cfg", "io02_read_out_of_range"])
        for case in COMMANDS:
            self.assertEqual(runner.qemu_command(case, nvme_block_read=True),
                             runner.qemu_command("read", nvme_block_read=True))
        self.assertEqual(builder.case_flags(False, nvme_block_read=True, case="out-of-range"),
                         flags + ["--cfg", "io02_read_out_of_range"])
        for name in ("io02_nvme_registers", "io02_nvme_admin_queues", "io02_nvme_dma_isolation",
                     "io02_nvme_dma_test", "io02_nvme_namespace", "io02_nvme_block_read"):
            self.assertIn(name, flags)
        for case in (None, "present", "absent", "allowed", "denied", "retained", "revoked", "checkpoint-timeout"):
            with self.subTest(case=case), self.assertRaises(ValueError):
                builder.case_flags(False, nvme_block_read=True, case=case)
        for other in ("nvme_dma_test", "nvme_dma_revoke", "nvme_namespace", "nvme_dma_timeout"):
            with self.subTest(other=other), self.assertRaises(ValueError):
                builder.case_flags(False, nvme_block_read=True, case="read", **{other: True})
        self.assertEqual(runner.qemu_command("read", nvme_block_read=True),
                         runner.qemu_command("out-of-range", nvme_block_read=True))
        command = runner.qemu_command("read", nvme_block_read=True)
        self.assertEqual(sum("nvme-ns," in item for item in command), 1)
        self.assertEqual(sum("read-only=on" in item for item in command), 2)
        self.assertTrue(any("dma-translation=on" in item for item in command))

    def test_read_and_timeout_cannot_share_a_build_or_evidence_dispatch(self):
        mixed = {"nvme_dma_timeout": True, "nvme_block_read": True}
        for case in (*builder.BLOCK_READ_CASES, *builder.DMA_TIMEOUT_CASES):
            with self.subTest(case=case), self.assertRaises(ValueError):
                builder.case_flags(False, case=case, **mixed)
            with self.subTest(case=case), self.assertRaises(ValueError):
                runner.qemu_command(case, **mixed)
        # Dispatch must reject the combination before a valid timeout can
        # mask the absence of the separate I/O queues and read response.
        data = timeout.serial()
        received, sent = timeout.transcript(data)
        with self.assertRaises(ValueError):
            runner.observations("checkpoint-timeout", data, b"", wire(received), wire(sent),
                                revoke_snapshots=timeout.snapshots(), **mixed)
        with self.assertRaises(ValueError):
            runner.snapshot_requests("checkpoint-timeout", serial=data, **mixed)
        self.assertNotIn("io02_nvme_dma_timeout",
                         builder.case_flags(False, nvme_block_read=True, case="read"))

    def test_backing_policy_is_exactly_one_seeded_sector_and_hash_bound(self):
        backing = builder.block_read_backing()
        self.assertEqual(len(backing), 8 << 20)
        self.assertEqual(backing[:7 * 512], bytes(7 * 512))
        self.assertEqual(backing[8 * 512:], bytes((8 << 20) - 8 * 512))
        self.assertEqual(backing[7 * 512:8 * 512], bytes((7 * 17 + i * 29 + 0x53) & 255 for i in range(512)))
        self.assertEqual(builder.digest(backing), builder.BLOCK_READ_PROFILE["backing_sha256"])
        bound = runner.bindings((b"manifest", b"disk", "qemu", {}), nvme_block_read=True, case="read")
        self.assertEqual(bound["namespace_backing"], builder.BLOCK_READ_PROFILE)
        self.assertNotIn("namespace_backing", runner.bindings((b"manifest", b"disk", "qemu", {})))

    def test_last_four_seeded_sectors_and_matching_negative_control(self):
        backing = builder.block_read_backing("last-four")
        self.assertEqual(len(backing), 8 << 20)
        self.assertEqual(builder.block_read_backing("cross-end"), backing)
        self.assertEqual(backing[:-2048], bytes((8 << 20) - 2048))
        sectors = [backing[lba * 512:(lba + 1) * 512] for lba in range(16380, 16384)]
        self.assertEqual(len(set(sectors)), 4)
        self.assertEqual(sectors, [sector(i) for i in range(16380, 16384)])
        for case in ("last-four", "cross-end"):
            inputs = (b"manifest", b"disk", "qemu", {})
            profile = runner.bindings(inputs, nvme_block_read=True, case=case)["namespace_backing"]
            self.assertEqual(profile["backing_sha256"], builder.digest(backing))
            self.assertEqual((profile["pattern_lba"], profile["pattern_blocks"]), (16380, 4))
            self.assertNotEqual(profile["backing_sha256"], builder.BLOCK_READ_PROFILE["backing_sha256"])

    def test_all_cases_retain_namespace_identity_and_independent_containment(self):
        for case in builder.BLOCK_READ_CASES:
            result = observe(case)
            self.assertNotIn("nvme_dma_test", result)
            self.assertEqual(result["nvme_namespace"]["capacity_bytes"], 8 << 20)
            lba, nlb, status = COMMANDS[case]
            self.assertEqual(result["nvme_block_read"]["lba"], lba)
            self.assertEqual(result["nvme_block_read"]["blocks"], nlb + 1)
            self.assertEqual(result["nvme_block_read"]["cq_status"], status)
            self.assertEqual(result["containment"]["operation"], "completed" if status == 1 else "rejected")
            self.assertEqual(result["containment"]["dma_disposition"], "reserved_until_vm_exit")
            self.assertEqual(len(runner.snapshot_requests(case, nvme_block_read=True, serial=serial(case))), 12)

    def test_every_dynamic_page_is_admitted_before_any_monitor_request(self):
        originals = (NS_DATA, IO_SQ, IO_CQ, READ_DATA)
        for key, original in zip(("ns_data", "iosq", "iocq", "data"), originals):
            for address in (0, 0x121000, 0x122000, 0x125000, 0x129000, 0x12f000, 0xfed90000,
                            original + 1, *[page for page in originals if page != original]):
                data = serial().replace(f"{key}=0x{original:016x}".encode(), f"{key}=0x{address:016x}".encode())
                with self.subTest(key=key, address=address), self.assertRaises(ValueError):
                    runner.snapshot_requests("read", nvme_block_read=True, serial=data)

    def test_exact_admin_commands_io_read_completions_and_no_extra_entries(self):
        controls = ((runner.SQ_FILE, offset) for offset in (0, 4, 24, 40, 64, 88, 104, 108, 128, 152, 168, 172, 192, 4095))
        controls = [*controls, *((runner.CQ_FILE, offset) for offset in (8, 12, 24, 28, 40, 44, 48, 4095)),
                    *((trace.IO_SQ_FILE, offset) for offset in (0, 4, 16, 24, 32, 40, 48, 64, 4095)),
                    *((trace.IO_CQ_FILE, offset) for offset in (8, 10, 12, 14, 16, 4095))]
        for case in builder.BLOCK_READ_CASES:
            for filename, offset in controls:
                files = snapshots(case)
                data = bytearray(files[filename]); data[offset] ^= 1; files[filename] = bytes(data)
                with self.subTest(case=case, filename=filename, offset=offset), self.assertRaises(ValueError):
                    observe(case, files=files)

    def test_multi_block_order_length_and_no_partial_transfer_across_end(self):
        files = snapshots("last-four")
        correct = files[trace.READ_DATA_FILE]
        for bad in (correct[512:1024] + correct[:512] + correct[1024:],
                    correct[:512] * 4 + correct[2048:], correct[:1536] + b"\xa5" * 2560):
            with self.assertRaises(ValueError):
                observe("last-four", files={**files, trace.READ_DATA_FILE: bad})
        for case in ("last-four", "cross-end"):
            for count in (0, 1, 2, 4, 7, 0x10003):
                changed = snapshots(case)
                sq = bytearray(changed[trace.IO_SQ_FILE])
                struct.pack_into("<I", sq, 48, count)
                changed[trace.IO_SQ_FILE] = bytes(sq)
                with self.subTest(case=case, count=count), self.assertRaises(ValueError):
                    observe(case, files=changed)
        # Even the valid three-sector prefix must not reach the DMA page.
        partial = snapshots("cross-end")
        partial[trace.READ_DATA_FILE] = correct[512:2048] + b"\xa5" * 2560
        with self.assertRaises(ValueError):
            observe("cross-end", files=partial)
        for case, other in (("read", "last-four"), ("out-of-range", "cross-end"),
                            ("last-four", "cross-end"), ("cross-end", "last-four")):
            with self.subTest(case=case, other=other), self.assertRaises(ValueError):
                observe(case, data=serial(other))

    def test_payload_and_canary_are_checked_in_full_in_all_cases(self):
        for case in builder.BLOCK_READ_CASES:
            for offset in (0, 511, 512, 1023, 1024, 1535, 1536, 2047, 2048, 4095):
                files = snapshots(case)
                data = bytearray(files[trace.READ_DATA_FILE]); data[offset] ^= 1
                files[trace.READ_DATA_FILE] = bytes(data)
                with self.subTest(case=case, offset=offset), self.assertRaises(ValueError):
                    observe(case, files=files)

    def test_namespace_response_faults_all_mapping_permissions_and_cleanup_are_independent(self):
        controls = [(runner.DATA_FILE, offset) for offset in (1, 9, 17, 25, 26, 29, 120, 128, 130)]
        controls += [("vtd-tables.bin", 16384 + i * 8) for i in range(6)]
        controls += [("vtd-tables.bin", 16432), ("vtd-state.bin", 20), (runner.FSTS_FILE, 0),
                     (runner.FRCD_FILE, 8), ("nvme-admin-final.bin", 0)]
        for filename, offset in controls:
            files = snapshots(); data = bytearray(files[filename]); data[offset] ^= (128 if filename == runner.DATA_FILE and offset == 25 else 1); files[filename] = bytes(data)
            with self.subTest(filename=filename, offset=offset), self.assertRaises(ValueError):
                observe(files=files)

    def test_case_status_serial_order_and_containment_failures_cannot_pass(self):
        changes = ((b"case=read", b"case=out-of-range"), (b"lba=7", b"lba=8"),
                   (b"cq_status=0x0001", b"cq_status=0x8101"), (b"fsts=0x00000000", b"fsts=0x00000002"),
                   (b"operation=completed", b"operation=failed"), (b"operation_reason=none", b"operation_reason=timeout"),
                   (b"cleanup=controller_disabled_admin_registers_cleared", b"cleanup=failed"),
                   (b"cleanup_reason=none", b"cleanup_reason=timeout"),
                   (b"dma_disposition=reserved_until_vm_exit", b"dma_disposition=released"),
                   (b"dma_disposition=reserved_until_vm_exit bme=0", b"dma_disposition=reserved_until_vm_exit bme=unresolved"))
        for old, new in changes:
            with self.subTest(old=old), self.assertRaises(ValueError):
                observe(data=serial().replace(old, new))
        for data in (serial() + serial(), serial("out-of-range"), serial().replace(b"TESSRYN_IO02_NAMESPACE", b"MISSING_NAMESPACE")):
            with self.assertRaises(ValueError):
                observe(data=data)
        with self.assertRaises(ValueError):
            observe(stderr=b"unexpected diagnostic\n")

    def test_monitor_addresses_lengths_replies_and_original_transcript_are_bound(self):
        for offset in range(5, 17):
            for key, value in (("val", 0xfed90000), ("size", 1), ("filename", "extra.bin")):
                received, sent = transcript(serial(), "read")
                sent[offset]["arguments"][key] = value
                with self.subTest(offset=offset, key=key), self.assertRaises(ValueError):
                    observe(received=received, sent=sent)
        received, sent = transcript(serial(), "read")
        received[-2]["data"]["guest"] = True
        with self.assertRaises(ValueError):
            observe(received=received, sent=sent)

    def test_replay_binds_case_backing_policy_and_every_raw_snapshot(self):
        for case in builder.BLOCK_READ_CASES:
            data, files = serial(case), snapshots(case)
            received, sent = transcript(data, case)
            logs = dict(zip(runner.LOGS, (data, b"", wire(received), wire(sent))))
            # Match the stable capture/manifest log order.
            logs.update(files)
            inputs = (b"manifest", b"disk", "qemu hash", {})
            result = {**runner.header(case, nvme_block_read=True), "status": "pass", "reason": runner.BLOCK_READ_PASS_REASON,
                      "bindings": runner.bindings(inputs, nvme_block_read=True, case=case),
                      "execution": runner.execution(case, runner.Capture("completed", "serial, QMP and process streams completed", 0, 1), nvme_block_read=True),
                      "observations": observe(case), "logs": [runner.reference(name, raw) for name, raw in logs.items()]}
            with tempfile.TemporaryDirectory() as temporary, patch.object(runner, "load_inputs", return_value=inputs):
                out = Path(temporary).resolve()
                for name, raw in logs.items(): (out / name).write_bytes(raw)
                (out / "result.json").write_text(json.dumps(result))
                self.assertEqual(runner.verify_result(out / "manifest.json", out, case, nvme_block_read=True)["status"], "consistent")
                altered = copy.deepcopy(result); altered["bindings"]["namespace_backing"]["backing_sha256"] = "0" * 64
                (out / "result.json").write_text(json.dumps(altered))
                with self.assertRaises(ValueError): runner.verify_result(out / "manifest.json", out, case, nvme_block_read=True)
                (out / "result.json").write_text(json.dumps(result))
                for name in trace.SNAPSHOT_LOGS:
                    original = (out / name).read_bytes(); (out / name).write_bytes(original[:-1])
                    with self.subTest(case=case, name=name), self.assertRaises(ValueError):
                        runner.verify_result(out / "manifest.json", out, case, nvme_block_read=True)
                    (out / name).write_bytes(original)

    def test_build_validation_rejects_changed_case_policy_flags_and_media(self):
        source, compiler = {"revision": "synthetic"}, {"toolchain": {"synthetic": True}}
        with tempfile.TemporaryDirectory() as temporary, patch.object(builder, "source_identity", return_value=source), \
                patch.object(builder, "compiler_profile", return_value=compiler), patch.object(builder, "inspect_pe", return_value={}), \
                patch.object(builder, "notice_records", return_value=[]), patch.object(builder, "make_disk", return_value=b"disk"):
            out = Path(temporary).resolve(); manifest_path = out / "manifest.json"
            (out / "BOOTX64.EFI").write_bytes(b"efi"); (out / "boot.img").write_bytes(b"disk")
            manifest = builder.description(source, compiler["toolchain"], b"efi", b"disk", [], nvme_block_read=True, case="read")
            manifest_path.write_bytes(builder.canonical(manifest))
            self.assertEqual(builder.validate_build(manifest_path, nvme_block_read=True, case="read")[1], b"disk")
            for edit in (lambda x: x.update(case="out-of-range"), lambda x: x["block_read_profile"].update(pattern_lba=8),
                         lambda x: x["rust_case_flags"].append("io02_read_out_of_range")):
                altered = copy.deepcopy(manifest); edit(altered); manifest_path.write_bytes(builder.canonical(altered))
                with self.assertRaises(ValueError): builder.validate_build(manifest_path, nvme_block_read=True, case="read")
            (out / "boot.img").write_bytes(b"changed")
            manifest_path.write_bytes(builder.canonical(manifest))
            with self.assertRaises(ValueError): builder.validate_build(manifest_path, nvme_block_read=True, case="read")

    def test_four_block_capture_rejects_a_single_block_disk_before_launch(self):
        inputs = (b"manifest", b"disk", "qemu hash", {})
        with tempfile.TemporaryDirectory() as temporary, patch.object(runner, "load_inputs", return_value=inputs), \
                patch.object(runner, "fresh_output", return_value=Path(temporary)), \
                patch.object(runner, "block_read_backing", return_value=builder.block_read_backing("read")), \
                patch.object(runner, "capture") as launch:
            result = runner.run(Path(temporary) / "manifest.json", Path(temporary), "last-four",
                                allow_qemu=True, nvme_block_read=True)
            self.assertEqual(result["status"], "fail")
            launch.assert_not_called()

    def test_capture_uses_fresh_expected_backing_and_rejects_changed_backing(self):
        inputs = (b"manifest", b"disk", "qemu hash", {})
        def capture(case, scratch, **options):
            self.assertEqual((scratch / "namespace.raw").read_bytes(), builder.block_read_backing())
            with (scratch / "namespace.raw").open("r+b") as backing: backing.write(b"changed")
            return runner.Capture("completed", "serial, QMP and process streams completed", 0, 1)
        with tempfile.TemporaryDirectory() as temporary, patch.object(runner, "load_inputs", return_value=inputs), \
                patch.object(runner, "capture", side_effect=capture), patch.object(runner, "fresh_output", return_value=Path(temporary)):
            result = runner.run(Path(temporary) / "manifest.json", Path(temporary), "read", allow_qemu=True, nvme_block_read=True)
            self.assertEqual(result["status"], "fail")
            self.assertEqual(result["reason"], "PCI capture inputs or evidence rejected")
