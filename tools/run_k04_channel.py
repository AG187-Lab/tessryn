#!/usr/bin/env python3
"""Build twins and run one opt-in K04 client/service smoke test under QEMU."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.build_fixture import source_identity
from tools.build_kernel import compiler_profile, copy_notices, inspect_pe
from tools.build_k02_native import compile_flags, dependency_paths
from tools.build_k02_region_service import compilation_sources, coff_regions, linked_region, object_bytes
from tools.g03.process import run_bounded
from tools.k01_media import make_disk
from tools.k02_region_protocol import (MAX_LOG_BYTES, PROFILE, digest, file_ref, fresh_output, read_ref,
                                       regular_bytes, require, retain_private_error, strict_json, write_json)
from tools.k02_region_trace import ANY, CODE, REQUEST, STACK, TRAP_FIELDS, _Trace, _disjoint, _startup
from tools.run_k02_native import launcher_command
from tools.run_k02_region_service import qemu_command
from tools.setup_uefi import verify_installation

SCOPE = "Single-CPU QEMU smoke test with fixed CPL3 programs and volatile memory"
TIMEOUT = 45
CFG = ("k01_emulator", "k02_native", "k02_region_service", "k04_channel")
ARTIFACTS = ("libtessryn_owned_memory.rlib", "libtessryn_channel.rlib", "kernel.obj", "BOOTX64.EFI", "boot.img")
ERRORS = (OSError, ValueError, KeyError, TypeError, struct.error, OverflowError, subprocess.SubprocessError)


def program_binding(obj, efi):
    """Locate the original assembled pages, post-INT80 continuations and deliberate UD2."""
    inspect_pe(efi)
    pe = struct.unpack_from("<I", efi, 60)[0]
    size = struct.unpack_from("<I", efi, pe + 24 + 60)[0]
    require(0 < size <= min(4096, len(efi)), "unexpected EFI header extent")
    binding = {"kernel_header_hex": efi[:size].hex(), "kernel_imagebase_offset": pe + 48}
    sections, symbols = coff_regions(obj)
    for name, calls in (("a", 16), ("b", 4)):
        start = symbols[f"region_program_{name}_start"]
        end = symbols[f"region_program_{name}_end"]
        require(end == (start[0], start[1] + 4096), "channel program is not exactly one page")
        code = object_bytes(obj, sections, start, 4096)
        page = linked_region(efi, code, True)
        returns = [m.end() for m in re.finditer(b"\xcd\x80", code)]
        require(page["efi_rva"] % 4096 == 0 and len(returns) == calls and code.count(b"\x0f\x0b") == 1,
                "unexpected channel program layout")
        binding[name] = {**page, "returns": returns, "fault": code.index(b"\x0f\x0b")}
    require(binding["a"]["efi_rva"] != binding["b"]["efi_rva"], "client and service code alias")
    return binding


def build_one(directory, sources, profile):
    directory.mkdir()
    dependencies, receipts = set(), []
    libraries = {}

    def compile_crate(crate, source, target, *, kernel=False):
        depfile = directory / (crate + ".d")
        flags = [flag for flag in compile_flags(profile, library=not kernel) if not flag.startswith("--crate-name=")]
        args = [source, *flags, "-Dwarnings", "--crate-name=" + crate,
                f"--remap-path-prefix={ROOT / 'build/uefi'}=rust-toolchain",
                f"--remap-path-prefix={directory}=channel-build", f"--remap-path-prefix={sources}=tessryn"]
        emit = f"--emit=link,dep-info={depfile}"
        if kernel:
            args += [arg for cfg in CFG for arg in ("--cfg", cfg)]
            args += [f"-Clinker={profile['linker']}"]
            emit += f",obj={directory / 'kernel.obj'}"
        for name, path in libraries.items():
            args += ["--extern", f"{name}={path}"]
        args += [emit, "-o", str(target)]
        child = run_bounded([str(profile["compiler"]), *args], sources, 90, MAX_LOG_BYTES)
        for stream in ("stdout", "stderr"):
            (directory / f"{crate}-{stream}.log").write_bytes(getattr(child, stream))
        require(child.status == "completed" and child.returncode == 0, f"{crate} compilation failed")
        dependencies.update(dependency_paths(regular_bytes(depfile, MAX_LOG_BYTES).decode(), sources,
                                             set(libraries.values())))
        receipts.append([arg.replace(str(sources), "tessryn").replace(str(directory), "channel-build")
                         .replace(str(ROOT / "build/uefi"), "rust-toolchain") for arg in args])
        if not kernel:
            libraries[crate] = target

    compile_crate("tessryn_owned_memory", "kernel-core/lib.rs", directory / ARTIFACTS[0])
    compile_crate("tessryn_channel", "kernel-core/channel.rs", directory / ARTIFACTS[1])
    compile_crate("tessryn_k04_channel", "kernel/main.rs", directory / "BOOTX64.EFI", kernel=True)
    require({"kernel-core/lib.rs", "kernel-core/channel.rs", "kernel/main.rs", "kernel/channel_runtime.rs",
             "kernel/channel_programs.S"} <= dependencies, "missing channel compiler dependencies")
    efi = regular_bytes(directory / "BOOTX64.EFI")
    binding = program_binding(regular_bytes(directory / "kernel.obj"), efi)
    (directory / "boot.img").write_bytes(make_disk(efi))
    return {"commands": receipts, "programs": binding, "dependencies": sorted(dependencies),
            "artifacts": [file_ref(directory, directory / name) for name in ARTIFACTS]}


def build_twins(out, profile):
    retained = compilation_sources()
    sources = out / "sources"
    for name, data in retained.items():
        path = sources / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o400)
    first, second = (build_one(out / twin, sources, profile) for twin in ("a", "b"))
    require(first == second, "channel twin builds differ")
    require(all(regular_bytes(sources / name) == data for name, data in retained.items()),
            "compiler inputs changed during build")
    first["dependencies"] = {name: digest(retained[name]) for name in first["dependencies"]}
    return first


def _check_inputs(out, build, setup):
    require(verify_installation() == setup, "pinned toolchain changed")
    for name, expected in build["dependencies"].items():
        require(digest(regular_bytes(ROOT / name)) == expected == digest(regular_bytes(out / "sources" / name)),
                "channel compiler input changed")
    for row in build["artifacts"]:
        a, b = out / "a", out / "b"
        require(not (a / row["path"]).samefile(b / row["path"]) and read_ref(a, row) == read_ref(b, row),
                "channel twin artifacts changed")


def _execute(out, setup, disk):
    qemu = ROOT / "build/toolchain/bin/qemu-system-x86_64"
    require(digest(regular_bytes(qemu, 256 << 20)) == setup["verified_tools"]["qemu"]["sha256"],
            "unexpected emulator identity")
    with tempfile.TemporaryDirectory(prefix="tessryn-channel-", dir=Path("/tmp").resolve()) as temp:
        scratch = Path(temp)
        for role in ("code", "vars"):
            record = setup["firmware"][role]
            data = regular_bytes(ROOT / "build/uefi" / record["path"], 16 << 20)
            require(digest(data) == record["sha256"] and len(data) == record["size_bytes"],
                    "pinned firmware differs")
            (scratch / (role + ".fd")).write_bytes(data)
        (scratch / "boot.img").write_bytes(disk)
        return run_bounded(launcher_command(qemu, qemu_command()[1:], scratch), scratch, TIMEOUT, MAX_LOG_BYTES)


def _channel_reservations(trace, live, reserved):
    """Apply the fixed Q35 RAM layout and the loader's K04 handoff bounds."""
    page = PROFILE["page_size"]
    ram_end = PROFILE["memory_bytes"]
    legacy = (0xa0000, 0x100000)  # VGA and legacy ROM window
    map_bytes = live["map_end"] - live["map_start"]
    require(map_bytes == 16 * page and live["stack_end"] - live["stack_start"] == 32 * page
            and live["image_end"] <= ram_end and live["stack_end"] <= ram_end
            and live["map_end"] <= ram_end and legacy[1] <= live["scratch"] <= ram_end - page
            and live["gop_start"] >= ram_end and all(_disjoint(legacy, span) for span in reserved),
            "channel handoff differs from the fixed RAM layout")
    # _startup checked that all retries report the same reservations and reset pointer.
    prefix = trace.rows[:trace.index]
    reset = next(row["address"] for kind, row in prefix if kind == "TESSRYN_K01_RESET_POINTER")
    reset_page = (reset // page * page, (reset // page + 1) * page)
    require(all(_disjoint(reset_page, span) for span in [*reserved, legacy]),
            "channel runtime reset page overlaps live memory")
    # Loader allocations and runtime firmware cannot count as conventional
    # memory. Scratch still counts, alongside six private pages and the region.
    loader_bytes = sum(live[k + "_end"] - live[k + "_start"] for k in ("image", "stack", "map"))
    maximum = (ram_end - loader_bytes - (legacy[1] - legacy[0])) // page - int(reset < ram_end)
    maps = [row for kind, row in prefix if kind == "TESSRYN_K01_MEMORY_MAP_VALID"]
    require(all(row["descriptors"] * row["stride"] <= map_bytes and row["free_pages"] <= maximum
                for row in maps) and maps[-1]["free_pages"] >= 8, "invalid channel firmware memory map")
    return [*reserved, legacy, reset_page]


def parse_transcript(stdout, returncode, stderr, binding):
    """Check the ordered channel run, including raw traps and physical mapping retirement."""
    require(type(returncode) is int and returncode == 33 and type(stderr) is bytes and not stderr,
            "channel guest failed or emitted diagnostics")
    trace = _Trace(stdout)
    live, reserved, kernel_root = _startup(trace, binding)
    reserved = _channel_reservations(trace, live, reserved)
    ram_end = PROFILE["memory_bytes"]
    sequence = 0

    def event(kind, **fields):
        nonlocal sequence
        row = trace.take("TESSRYN_K04_" + kind, {"sequence": sequence, **fields})
        sequence += 1
        return row

    event("PROFILE", cpu_count=1, fsgsbase=0, pce=0, syscall=0, sysenter=0, fs_base=0, gs_base=0,
          kernel_gs_base=0, ldtr=0, debug_enabled=0, osxsave=0, fp="legacy_fxsave")
    endpoints = {}
    regions = [(kernel_root, kernel_root + 129 * 4096)]
    for name in ("a", "b"):
        address = live["image_start"] + binding[name]["efi_rva"]
        regions.append((address, address + 4096))
    physical = set()

    def claim_page(frame):
        size = PROFILE["page_size"]
        require(type(frame) is int and 0 < frame <= ram_end - size and frame % size == 0
                and frame not in physical and all(_disjoint((frame, frame + size), r) for r in reserved),
                "channel page aliases another allocation or leaves guest RAM")
        physical.add(frame)

    # ROOTS is an array of Tables<16> with one bookkeeping page per root.
    stride = 17 * PROFILE["page_size"]
    for domain in (1, 2, 3):
        row = event("ENDPOINT", domain=domain, root=ANY, code=regions[1 if domain == 1 else 2][0],
                    stack=ANY, mailbox=ANY)
        require(type(row["root"]) is int and (domain == 1 or row["root"] == endpoints[domain - 1]["root"] + stride),
                "endpoint roots differ from the kernel page-table array")
        regions.append((row["root"], row["root"] + stride))
        claim_page(row["stack"])
        claim_page(row["mailbox"])
        endpoints[domain] = row
    require(all(start % 4096 == 0 and live["image_start"] <= start < end <= live["image_end"]
                and all(_disjoint((start, end), prior) for prior in regions[:i])
                for i, (start, end) in enumerate(regions)), "channel roots or code overlap")

    registered = event("REGISTER", owner=1, frame=ANY, length=24, charged=3)
    claim_page(registered["frame"])
    traps = {domain: 0 for domain in endpoints}
    trap_stack = None
    # These programs never touch the legacy FP state. The pinned QEMU CPU
    # stores the reset FCW, MXCSR and supported MXCSR mask in FXSAVE.
    fp = bytearray(512)
    struct.pack_into("<H22xII", fp, 0, 0x37f, 0x1f80, 0xffff)

    reply_order = []

    def trap(domain, command, value, *, request_id=None, fault=False):
        nonlocal trap_stack
        program = binding["a" if domain == 1 else "b"]
        # Domain 3 reuses the normal continuation after the deferred pair.
        site = traps[domain] if domain == 1 else {5: 1 if command == 5 else 3, 6: 2}.get(request_id, 0)
        offset = program["fault"] if fault else program["returns"][site]
        frame = trace.take("TESSRYN_K01_EXCEPTION", {
            "vector": 6 if fault else 128, "error": 0, "rip": CODE + offset, "cs": 0x33,
            "rflags": ANY, "rsp": STACK + 4080, "cr2": 0,
        })
        # The client starts at reset flags and later traps after equal
        # comparisons. A service can reply normally, defer after CMP 5,
        # return the two saved increments or fault after CMP 3.
        if domain == 1:
            flags = 0x46 if traps[domain] else 2
        elif fault:
            flags = 0x10046
        elif command == 5:
            flags = 0x46
        else:
            flags = {1: 3, 4: 6, 5: 2, 6: 2, 7: 6}[request_id]
        require(frame["rflags"] == flags, "channel saved flags differ")
        registers = [0] * 15
        if domain == 1:
            registers[2:4] = [0x100000009, 0x100000002]  # completion and region handles
            registers[8:10] = [REQUEST, 128]
        elif command == 5 or request_id == 6:
            # R9 and R8 retain the deferred service request across user entry.
            registers[6:8] = [5, 80]
        registers[12:] = [value, request_id or 0, command]
        expected = {**dict.fromkeys(TRAP_FIELDS, ANY), **frame, "task": domain - 1, "domain": domain,
                    "ss": 0x2b, "root": endpoints[domain]["root"], "fp_sha256": digest(fp),
                    "rdi": registers[8], "rsi": registers[9], "request_counter": 0,
                    **{f"r{i}": number for i, number in enumerate(registers)}}
        row = event("TRAP", **expected)
        require(all(type(row[k]) is int for k in ("trap_start", "trap_end", "frame")),
                "invalid channel trap stack fields")
        stack = row["trap_start"], row["trap_end"]
        require(live["image_start"] <= stack[0] < stack[1] <= live["image_end"]
                and stack[0] % 16 == 0 and stack[1] - stack[0] == 32768 and row["frame"] == stack[1] - 176
                and all(_disjoint(stack, region) for region in regions)
                and (trap_stack is None or stack == trap_stack), "invalid channel trap stack")
        trap_stack = stack
        if domain != 1 and not fault and command == 4:
            reply_order.append(row["r13"])
        traps[domain] += 1

    trap(1, 1, 40)
    event("DENIED", caller=1, status=3)
    results = []
    for request_id, (value, service, status, milestone, output) in enumerate(
            ((40, 2, 0, 2, 41), (50, 2, 10, 5, 0), (60, 2, 15, 7, 0), (70, 3, 0, 2, 71)), 1):
        trap(1, 1, value)
        event("ACCEPT", id=request_id, input=value)
        if request_id == 2:
            trap(1, 2, request_id)
        elif request_id == 3:
            trap(2, 4, value, request_id=request_id, fault=True)
        else:
            trap(service, 4, output, request_id=request_id)
        results.append(event("RESULT", id=request_id, service=service, status=status,
                             milestone=milestone, output=output, generation=request_id if status == 0 else 0))
        if request_id == 2:
            trap(1, 1, 60)
            event("BUSY", held=2, rejected=3, status=14)
        event("DRAIN", id=request_id, charged=3, committed=3)
        if request_id == 3:
            event("RESTART", old=2, new=3)

    trap(1, 5, 80)
    event("ACCEPT", id=5, input=80, offset=0)
    trap(1, 5, 90)
    event("ACCEPT", id=6, input=90, offset=8)
    trap(1, 5, 100)
    event("FULL", id=7, offset=16, status=14)
    trap(3, 5, 80, request_id=5)
    trap(3, 4, 91, request_id=6)
    trap(1, 6, 0)
    event("EMPTY", waiting=5, replied=6)
    trap(3, 4, 81, request_id=5)
    for request_id, output, generation in ((5, 81, 5), (6, 91, 1), (7, 101, 6)):
        if request_id == 7:
            trap(1, 5, 100)
            event("ACCEPT", id=7, input=100, offset=16)
            trap(3, 4, 101, request_id=7)
        # Request 6's poll still carries the preceding completion in RCX:RDX.
        trap(1, 6, 81 if request_id == 6 else 0, request_id=5 if request_id == 6 else 0)
        results.append(event("RESULT", id=request_id, service=3, status=0,
                             milestone=2, output=output, generation=generation))
        event("DRAIN", id=request_id, charged=3, committed=3)
    trap(1, 3, 101, request_id=7)
    event("RELEASE", owner=1, charged=2, committed=2)
    for domain, count in ((1, 16), (2, 2), (3, 5)):
        require(traps[domain] == count, "channel trap count differs")
        for index, (va, field) in enumerate(((STACK, "stack"), (REQUEST, "mailbox"))):
            for phase in ("fence", "clear", "invalidate", "quiesce"):
                event("MAP_EVENT", domain=domain, phase=phase, va=va, frame=endpoints[domain][field],
                      lease_slot=2 * (domain - 1) + index, lease_generation=1, charged=2 - index)
        event("FINAL", domain=domain, charged=0, leaves=0, traps=count)
    event("PASS", requests=7, allocated=0)
    require(trace.index == len(trace.rows), "trailing channel records")
    return {"results": results, "reply_order": reply_order, "traps": sum(traps.values()),
            "records": sequence, "allocated": 0}


def retained_streams(out, result, execution):
    stdout = read_ref(out, result["stdout"], MAX_LOG_BYTES)
    stderr = read_ref(out, result["stderr"], MAX_LOG_BYTES)
    require(stdout == execution.stdout and stderr == execution.stderr, "retained channel logs differ from capture")
    return stdout, stderr


def registration_for(out, source, profile, build):
    return {"scope": SCOPE, "source": source, "profile": PROFILE, "build": build,
            "toolchain": profile["toolchain"], "notices": copy_notices(out),
            "command": qemu_command(), "timeout_seconds": TIMEOUT, "max_log_bytes": MAX_LOG_BYTES}


def canonical(value):
    # JSON values such as false and 0 must not compare equal.
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def replay(out, expected):
    """Use only the rebuilt registration to select files and interpret the capture."""
    raw = regular_bytes(out / "result.json", 1 << 20)
    result = strict_json(raw)
    require(type(result) is dict and set(result) == {"format", "status", "scope", "qualification",
            "capture_authentication", "registration", "execution", "stdout", "stderr", "observations"}
            and result["format"] == "tessryn-k04-channel-smoke/v2" and result["status"] == "pass"
            and result["scope"] == SCOPE and result["qualification"] == "not_established"
            and result["capture_authentication"] == "unverified_offline", "invalid channel smoke result")
    execution = result["execution"]
    require(type(execution) is dict and set(execution) == {"status", "returncode", "elapsed_seconds"}
            and execution["status"] == "completed" and type(execution["elapsed_seconds"]) in (int, float)
            and math.isfinite(execution["elapsed_seconds"]) and 0 <= execution["elapsed_seconds"] <= TIMEOUT,
            "invalid channel execution")
    for key, name in (("registration", "registration.json"), ("stdout", "stdout.log"), ("stderr", "stderr.log")):
        row = result[key]
        require(type(row) is dict and set(row) == {"path", "size_bytes", "sha256"} and row["path"] == name,
                "unexpected channel evidence path")
    registration = strict_json(read_ref(out, result["registration"], 4 << 20))
    require(canonical(registration) == canonical(expected), "channel registration differs from rebuild")
    observations = parse_transcript(read_ref(out, result["stdout"], MAX_LOG_BYTES), execution["returncode"],
                                    read_ref(out, result["stderr"], MAX_LOG_BYTES), expected["build"]["programs"])
    require(canonical(observations) == canonical(result["observations"]), "channel observations differ")
    require(regular_bytes(out / "result.json", 1 << 20) == raw, "channel result changed during replay")
    return result


def verify(out):
    """Rebuild clean checkout inputs without running the retained guest or trusting its commands."""
    out = Path(out).absolute()
    require(out.is_relative_to(ROOT / "build") and ".." not in out.parts, "expected a local build packet")
    source = source_identity()
    require(source["dirty"] is False, "replay requires the clean capture revision")
    profile = compiler_profile()
    with tempfile.TemporaryDirectory(prefix="k04-verify-", dir=ROOT / "build") as tmp:
        work = Path(tmp)
        build = build_twins(work, profile)
        expected = registration_for(work, source, profile, build)
        for notice in expected["notices"]:
            read_ref(out, notice)
        _check_inputs(out, build, profile["toolchain"]["setup"])
        result = replay(out, expected)
    require(source_identity() == source, "channel source changed during replay")
    return result


def run(out, *, allow_qemu=False):
    require(allow_qemu is True, "channel execution requires --allow-qemu")
    out = fresh_output(out)
    result = {"format": "tessryn-k04-channel-smoke/v2", "status": "fail", "scope": SCOPE,
              "qualification": "not_established", "capture_authentication": "unverified_offline"}
    try:
        source = source_identity()
        profile = compiler_profile()
        setup = profile["toolchain"]["setup"]
        build = build_twins(out, profile)
        _check_inputs(out, build, setup)
        registration = registration_for(out, source, profile, build)
        write_json(out / "registration.json", registration)
        result["registration"] = file_ref(out, out / "registration.json")
        disk = next(row for row in build["artifacts"] if row["path"] == "boot.img")
        execution = _execute(out, setup, read_ref(out / "a", disk))
        result["execution"] = {"status": execution.status, "returncode": execution.returncode,
                               "elapsed_seconds": execution.elapsed_seconds}
        for stream in ("stdout", "stderr"):
            log = out / (stream + ".log")
            log.write_bytes(getattr(execution, stream))
            result[stream] = file_ref(out, log)
        require(execution.status == "completed", "channel capture incomplete")
        _check_inputs(out, build, setup)
        require(source_identity() == source, "channel source changed during capture")
        read_ref(out, result["registration"])
        stdout, stderr = retained_streams(out, result, execution)
        result["observations"] = parse_transcript(stdout, execution.returncode, stderr, build["programs"])
        result["status"] = "pass"
    except ERRORS as error:
        retain_private_error(out, error)
        result["error"] = type(error).__name__
    write_json(out / "result.json", result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="private packet under build/")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--allow-qemu", action="store_true", help="capture into a fresh output directory")
    mode.add_argument("--verify", action="store_true", help="rebuild and replay an existing packet without QEMU")
    args = parser.parse_args(argv)
    try:
        result = verify(args.out) if args.verify else run(args.out, allow_qemu=args.allow_qemu)
    except ERRORS as error:
        parser.exit(1, "K04 smoke setup rejected: " + type(error).__name__ + "\n")
    print("K04 single-CPU QEMU smoke", result["status"], "(qualification not established)")
    return 0 if result["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
