"""Synthetic channel controls. No test below boots a guest or qualifies hardware."""

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from tests.test_k02_region_trace import fixture as region_fixture
from tools import run_k04_channel as channel


def fixture():
    # Reuse a real K02 boot prefix and PE header. All channel steps are synthetic.
    original, header = region_fixture()
    lines = original[:10]
    binding = {key: header[key] for key in ("kernel_header_hex", "kernel_imagebase_offset")}
    binding["a"] = {"efi_rva": 0x4000, "returns": [108, 138, 177, 198, 237, 268, 307,
                                                 346, 392, 438, 464, 486, 510, 544, 561, 585]}
    binding["b"] = {"efi_rva": 0x5000, "returns": [22, 37, 47, 75], "fault": 77}
    records = 0

    def event(kind, fields):
        nonlocal records
        lines.append(f"TESSRYN_K04_{kind} sequence={records} {fields}")
        records += 1

    event("PROFILE", "cpu_count=1 fsgsbase=0 pce=0 syscall=0 sysenter=0 fs_base=0 gs_base=0 "
          "kernel_gs_base=0 ldtr=0 debug_enabled=0 osxsave=0 fp=legacy_fxsave")
    roots = {1: 0xdffa000, 2: 0xe00b000, 3: 0xe01c000}
    for domain, root in roots.items():
        code = 0xdfdf000 if domain == 1 else 0xdfe0000
        event("ENDPOINT", f"domain={domain} root={root:#x} code={code:#x} "
              f"stack={(domain * 2 - 1) * 4096} mailbox={domain * 8192}")

    def trap(domain, offset, action, value, request=0):
        client, fault = domain == 1, offset == 77
        registers = [0] * 15
        registers[12:] = [value, request, action]
        if client:
            registers[2:4] = [0x100000009, 0x100000002]
            registers[8:10] = [0x10000f000, 128]
        elif offset in (37, 47):
            registers[6:8] = [5, 80]
        flags = {108: 2, 77: 0x10046, 22: 3 if domain == 2 else 6, 47: 2, 75: 2}.get(offset, 0x46)
        frame = (f"vector={6 if fault else 128} error=0 rip={0x100000000 + offset:#x} cs=0x33 "
                 f"rflags={flags} rsp=0x100002ff0 cr2=0")
        lines.append(f"TESSRYN_K01_EXCEPTION {frame}")
        event("TRAP", f"task={domain - 1} domain={domain} root={roots[domain]:#x} {frame} ss=0x2b "
              f"frame=0xe0d2030 trap_start=0xe0ca0e0 trap_end=0xe0d20e0 rdi={registers[8]} "
              f"rsi={registers[9]} request_counter=0 "
              + " ".join(f"r{i}={number:#x}" for i, number in enumerate(registers))
              + " fp_sha256=3ab03a5a5ca4cbf464dc0327f798890b2cc43c64f925dd841de16f3796d63902")

    event("REGISTER", "owner=1 frame=28672 length=24 charged=3")
    trap(1, 108, 1, 40)
    event("DENIED", "caller=1 status=3")
    trap(1, 138, 1, 40)
    event("ACCEPT", "id=1 input=40")
    trap(2, 22, 4, 41, 1)
    event("RESULT", "id=1 service=2 status=0 milestone=2 output=41 generation=1")
    event("DRAIN", "id=1 charged=3 committed=3")
    trap(1, 177, 1, 50)
    event("ACCEPT", "id=2 input=50")
    trap(1, 198, 2, 2)
    event("RESULT", "id=2 service=2 status=10 milestone=5 output=0 generation=0")
    trap(1, 237, 1, 60)
    event("BUSY", "held=2 rejected=3 status=14")
    event("DRAIN", "id=2 charged=3 committed=3")
    trap(1, 268, 1, 60)
    event("ACCEPT", "id=3 input=60")
    trap(2, 77, 4, 60, 3)
    event("RESULT", "id=3 service=2 status=15 milestone=7 output=0 generation=0")
    event("DRAIN", "id=3 charged=3 committed=3")
    event("RESTART", "old=2 new=3")
    trap(1, 307, 1, 70)
    event("ACCEPT", "id=4 input=70")
    trap(3, 22, 4, 71, 4)
    event("RESULT", "id=4 service=3 status=0 milestone=2 output=71 generation=4")
    event("DRAIN", "id=4 charged=3 committed=3")
    trap(1, 346, 5, 80)
    event("ACCEPT", "id=5 input=80 offset=0")
    trap(1, 392, 5, 90)
    event("ACCEPT", "id=6 input=90 offset=8")
    trap(1, 438, 5, 100)
    event("FULL", "id=7 offset=16 status=14")
    trap(3, 37, 5, 80, 5)
    trap(3, 47, 4, 91, 6)
    trap(1, 464, 6, 0)
    event("EMPTY", "waiting=5 replied=6")
    trap(3, 75, 4, 81, 5)
    trap(1, 486, 6, 0)
    event("RESULT", "id=5 service=3 status=0 milestone=2 output=81 generation=5")
    event("DRAIN", "id=5 charged=3 committed=3")
    trap(1, 510, 6, 81, 5)
    event("RESULT", "id=6 service=3 status=0 milestone=2 output=91 generation=1")
    event("DRAIN", "id=6 charged=3 committed=3")
    trap(1, 544, 5, 100)
    event("ACCEPT", "id=7 input=100 offset=16")
    trap(3, 22, 4, 101, 7)
    trap(1, 561, 6, 0)
    event("RESULT", "id=7 service=3 status=0 milestone=2 output=101 generation=6")
    event("DRAIN", "id=7 charged=3 committed=3")
    trap(1, 585, 3, 101, 7)
    event("RELEASE", "owner=1 charged=2 committed=2")
    for domain, count in enumerate([16, 2, 5], 1):
        for i, va in enumerate((0x100002000, 0x10000f000)):
            slot = (domain - 1) * 2 + i
            for phase in ("fence", "clear", "invalidate", "quiesce"):
                event("MAP_EVENT", f"domain={domain} phase={phase} va={va:#x} frame={(slot + 1) * 4096} "
                      f"lease_slot={slot} lease_generation=1 charged={2 - i}")
        event("FINAL", f"domain={domain} charged=0 leaves=0 traps={count}")
    event("PASS", "requests=7 allocated=0")
    return ("\n".join(lines) + "\n").encode("ascii"), binding


class ChannelSmokeTests(unittest.TestCase):
    def test_complete_ordered_fixture(self):
        raw, binding = fixture()
        observed = channel.parse_transcript(raw, 33, b"", binding)
        self.assertEqual(observed["traps"], 23)
        self.assertEqual([row["status"] for row in observed["results"]], [0, 10, 15, 0, 0, 0, 0])
        self.assertEqual([row["output"] for row in observed["results"]], [41, 0, 0, 71, 81, 91, 101])
        self.assertEqual(observed["reply_order"], [1, 4, 6, 5, 7])
        self.assertEqual([row["id"] for row in observed["results"]], list(range(1, 8)))

    def test_reply_order_requires_private_saved_input_and_matching_traps(self):
        raw, binding = fixture()
        lines = raw.splitlines(keepends=True)
        for marker, before, after in (
            (b"r12=0x5b r13=0x6 ", b"r6=0x5 ", b"r6=0x6 "),
            (b"r12=0x5b r13=0x6 ", b"r7=0x50 ", b"r7=0x5a "),
            (b"r12=0x5b r13=0x6 ", b"r13=0x6 ", b"r13=0x5 "),
            (b"r12=0x51 r13=0x5 r14=0x4 ", b"r12=0x51 ", b"r12=0x5b "),
            (b"r12=0x51 r13=0x5 r14=0x6 ", b"r13=0x5 ", b"r13=0x6 "),
            (b"r12=0x65 r13=0x7 r14=0x3 ", b"r12=0x65 ", b"r12=0 "),
        ):
            with self.subTest(marker=marker, field=before):
                line, = [line for line in lines if marker in line]
                self.assertIn(before, line)
                changed = raw.replace(line, line.replace(before, after))
                with self.assertRaises(ValueError):
                    channel.parse_transcript(changed, 33, b"", binding)

    def test_queued_admission_order_and_deferred_publication_are_mandatory(self):
        raw, binding = fixture()
        for before, after in (
            (b"id=6 input=90 offset=8", b"id=6 input=90 offset=0"),
            (b"id=7 offset=16 status=14", b"id=7 offset=16 status=0"),
            (b"waiting=5 replied=6", b"waiting=6 replied=5"),
            (b"output=81 generation=5", b"output=91 generation=1"),
            (b"output=91 generation=1", b"output=91 generation=6"),
            (b"id=7 input=100 offset=16", b"id=7 input=100 offset=8"),
            (b"id=7 input=100 offset=16", b"id=7 input=101 offset=16"),
            (b"output=101 generation=6", b"output=101 generation=5"),
        ):
            with self.subTest(marker=before):
                self.assertIn(before, raw)
                with self.assertRaises(ValueError):
                    channel.parse_transcript(raw.replace(before, after), 33, b"", binding)

    def test_result_markers_alone_cannot_validate_a_guest(self):
        raw, binding = fixture()
        for data, code, diagnostics in (
            (raw, 35, b""), (raw, 33, b"warning"), (raw[:-1], 33, b""),
            (raw + b"TESSRYN_K01_FAIL\n", 33, b""), (raw.splitlines()[-1] + b"\n", 33, b""),
            (b"A" * channel.MAX_LOG_BYTES + raw, 33, b""),
        ):
            with self.assertRaises(ValueError):
                channel.parse_transcript(data, code, diagnostics, binding)

    def test_ownership_denial_and_release_are_distinct_from_terminal_results(self):
        raw, binding = fixture()
        for before, after in (
            (b"frame=28672 length=24", b"frame=8192 length=24"),
            (b"frame=28672 length=24", b"frame=655360 length=24"),
            (b"address=0xfad3522", b"address=0x70ff"),
            (b"owner=1 frame=28672", b"owner=2 frame=28672"),
            (b"held=2 rejected=3 status=14", b"held=2 rejected=3 status=0"),
            (b"output=0 generation=0", b"output=0 generation=2"),
            (b"output=71 generation=4", b"output=71 generation=1"),
            (b"id=2 charged=3 committed=3", b"id=2 charged=2 committed=2"),
            (b"owner=1 charged=2 committed=2", b"owner=1 charged=3 committed=3"),
        ):
            with self.subTest(field=before):
                self.assertIn(before, raw)
                with self.assertRaises(ValueError):
                    channel.parse_transcript(raw.replace(before, after), 33, b"", binding)

    def test_request_fault_restart_and_retirement_mutations(self):
        raw, binding = fixture()
        for before, after in (
            (b"sequence=0 ", b"sequence=1 "), (b"caller=1 status=3", b"caller=1 status=0"),
            (b"root=0xe01c000", b"root=0xe00b000"), (b"mailbox=8192", b"mailbox=4096"),
            (b"task=0 domain=1", b"task=1 domain=2"), (b"rip=0x10000006c", b"rip=0x10000006d"),
            (b"r2=0x100000009", b"r2=0x100000008"), (b"fp_sha256=3a", b"fp_sha256=2a"),
            (b"r12=0x29", b"r12=0x28"), (b"input=50", b"input=51"),
            (b"milestone=5", b"milestone=2"), (b"vector=6 ", b"vector=128 "),
            (b"old=2 new=3", b"old=2 new=2"), (b"service=3", b"service=2"),
            (b"output=71", b"output=70"), (b"phase=fence", b"phase=clear"),
            (b"lease_generation=1", b"lease_generation=2"), (b"leaves=0", b"leaves=1"),
            (b"traps=16", b"traps=15"), (b"allocated=0", b"allocated=1"),
            (b"status=15", b"status=15 status=15"),
        ):
            with self.subTest(field=before):
                self.assertIn(before, raw)
                with self.assertRaises(ValueError):
                    channel.parse_transcript(raw.replace(before, after), 33, b"", binding)

    def test_only_conventional_guest_ram_can_back_the_channel(self):
        raw, binding = fixture()
        for changed in (
            raw.replace(b"free_pages=53310", b"free_pages=7"),
            raw.replace(b"scratch=0x100000 ", b"scratch=0x10000000 "),
            raw.replace(b"0xe0f6000", b"0x10f60000").replace(b"0xe116000", b"0x11160000")
               .replace(b"0xe115f20", b"0x1115ff20"),
        ):
            self.assertNotEqual(changed, raw)
            with self.assertRaises(ValueError):
                channel.parse_transcript(changed, 33, b"", binding)

    def test_handoff_matches_fixed_loader_allocations_and_reserved_pages(self):
        raw, binding = fixture()
        for before, after in (
            (b"map_start=0xe0e6000", b"map_start=0xe0e5000"),
            (b"stack_end=0xe116000", b"stack_end=0xe117000"),
            (b"scratch=0x100000 ", b"scratch=0x7000 "),
            (b"free_pages=53310", b"free_pages=65536"),
            (b"address=0xfad3522", b"address=0x100001"),  # scratch page
            (b"address=0xfad3522", b"address=0x1fff"),    # client stack
        ):
            with self.subTest(field=before), self.assertRaises(ValueError):
                channel.parse_transcript(raw.replace(before, after), 33, b"", binding)
        # A self-consistent stack and retirement record still cannot use the VGA window.
        changed = raw.replace(b"stack=4096 ", b"stack=655360 ").replace(b"frame=4096 ", b"frame=655360 ")
        with self.assertRaises(ValueError):
            channel.parse_transcript(changed, 33, b"", binding)

    def test_every_firmware_attempt_must_fit_the_retained_map(self):
        raw, binding = fixture()
        start = raw.index(b"TESSRYN_K01_LIVE_RANGES")
        end = raw.index(b"TESSRYN_K01_EXIT_BOOT_SERVICES_OK")
        retry = (raw[:end] + b"TESSRYN_K01_EXIT_BOOT_SERVICES_RETRY\n"
                 + raw[start:].replace(b"attempt=1", b"attempt=2"))
        self.assertEqual(channel.parse_transcript(retry, 33, b"", binding),
                         channel.parse_transcript(raw, 33, b"", binding))
        for data in (raw, retry):
            changed = data.replace(b"descriptors=118 ", b"descriptors=4096 ", 1)
            with self.assertRaises(ValueError):
                channel.parse_transcript(changed, 33, b"", binding)

    def test_domain_roots_follow_the_kernel_array_even_if_traps_are_relabelled(self):
        raw, binding = fixture()
        second, third = b"root=0xe00b000", b"root=0xe01c000"
        changed = raw.replace(second, b"root=swap").replace(third, second).replace(b"root=swap", third)
        with self.assertRaises(ValueError):
            channel.parse_transcript(changed, 33, b"", binding)

    def test_retained_logs_must_match_captured_bytes_even_with_new_hashes(self):
        with tempfile.TemporaryDirectory() as name:
            out = Path(name).resolve()
            capture = SimpleNamespace(stdout=b"guest", stderr=b"")
            for stdout, stderr in ((b"guest", b""), (b"other", b""), (b"guest", b"warning")):
                refs = {}
                for stream, data in (("stdout", stdout), ("stderr", stderr)):
                    (out / stream).write_bytes(data)
                    refs[stream] = channel.file_ref(out, out / stream)
                if (stdout, stderr) == (capture.stdout, capture.stderr):
                    self.assertEqual(channel.retained_streams(out, refs, capture), (stdout, stderr))
                else:
                    with self.assertRaises(ValueError):
                        channel.retained_streams(out, refs, capture)

    def test_replay_checks_rebuilt_inputs_and_recomputes_facts(self):
        raw, binding = fixture()
        expected = {"build": {"programs": binding}}
        with tempfile.TemporaryDirectory() as name:
            out = Path(name).resolve()
            channel.write_json(out / "registration.json", expected)
            (out / "stdout.log").write_bytes(raw)
            (out / "stderr.log").write_bytes(b"")
            packet = {"format": "tessryn-k04-channel-smoke/v2", "status": "pass", "scope": channel.SCOPE,
                      "qualification": "not_established", "capture_authentication": "unverified_offline",
                      "registration": channel.file_ref(out, out / "registration.json"),
                      "execution": {"status": "completed", "returncode": 33, "elapsed_seconds": 1.0},
                      "stdout": channel.file_ref(out, out / "stdout.log"),
                      "stderr": channel.file_ref(out, out / "stderr.log"),
                      "observations": channel.parse_transcript(raw, 33, b"", binding)}
            channel.write_json(out / "result.json", packet)
            with patch.object(channel, "_execute", side_effect=AssertionError("unexpected guest")):
                self.assertEqual(channel.replay(out, expected), packet)
            with self.assertRaisesRegex(ValueError, "registration differs"):
                channel.replay(out, {"build": {}})
            for change in ({"qualification": "qualified"}, {"status": "fail"},
                           {"execution": {**packet["execution"], "elapsed_seconds": True}},
                           {"execution": {**packet["execution"], "returncode": 35}},
                           {"stdout": {**packet["stdout"], "path": "other.log"}},
                           {"observations": {**packet["observations"], "allocated": False}}):
                channel.write_json(out / "result.json", {**packet, **change})
                with self.assertRaises(ValueError):
                    channel.replay(out, expected)
            # Even a recomputed hash cannot turn a changed reply into the expected trap sequence.
            (out / "stdout.log").write_bytes(raw.replace(b"output=71", b"output=70"))
            packet["stdout"] = channel.file_ref(out, out / "stdout.log")
            channel.write_json(out / "result.json", packet)
            with self.assertRaises(ValueError):
                channel.replay(out, expected)

    def test_replay_never_builds_from_a_dirty_or_external_packet(self):
        with patch.object(channel, "source_identity", return_value={"dirty": True}), \
                patch.object(channel, "compiler_profile") as profile, patch.object(channel, "_execute") as launch:
            for path in (channel.ROOT / "build" / "packet", channel.ROOT / "packet"):
                with self.assertRaises(ValueError):
                    channel.verify(path)
            profile.assert_not_called()
            launch.assert_not_called()

    def test_opt_in_required_before_output_or_launch(self):
        with patch.object(channel, "fresh_output") as create, patch.object(channel, "run_bounded") as launch:
            for opt_in in (False, None, 1, "yes"):
                with self.assertRaises(ValueError):
                    channel.run(Path("build/unused"), allow_qemu=opt_in)
            create.assert_not_called()
            launch.assert_not_called()

    def test_divergent_twins_rejected_before_launch(self):
        with tempfile.TemporaryDirectory() as name, \
                patch.object(channel, "compilation_sources", return_value={}), \
                patch.object(channel, "build_one", side_effect=[{"a": 1}, {"a": 2}]), \
                patch.object(channel, "run_bounded") as launch:
            with self.assertRaisesRegex(ValueError, "twin builds differ"):
                channel.build_twins(Path(name), {})
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
