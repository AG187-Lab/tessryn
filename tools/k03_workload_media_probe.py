#!/usr/bin/env python3
"""Exercise the scheduled-arrival selector on a read-only UEFI CD in pinned QEMU."""

from __future__ import annotations

import argparse
import math
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import k03_native_arrivals as native
from tools.build_fixture import source_identity
from tools.build_k02_native import dependency_paths
from tools.build_kernel import compiler_profile
from tools.g03.process import run_bounded
from tools.k01_media import make_iso
from tools.k02_region_protocol import digest, file_ref, fresh_output, read_ref, regular_bytes, require, strict_json, write_json
from tools.k03_native_arrivals_binding import coff_binding
from tools.k03_native_arrivals_protocol import (
    MAX_LOG_BYTES, PROFILE_SHA256, TIMEOUT_SECONDS, config_bytes, load_profile, profile_bytes,
)
from tools.k03_native_arrivals_trace import replay_boot
from tools.k03_smp_budget import _inventory, _scheduler_archive
from tools.k03_smp_budget_protocol import LIBRARY
from tools.k03_smp_user_provenance import canonical
from tools.run_k03_smp_user import qemu_command
from tools.verify_k03_smp_user import completed

FORMAT = "tessryn-k03-workload-media-probe/v1"
SCOPE = "Local QEMU UEFI virtual CD selector and emulated COM1 capture."
BUILD = "image"
BUILD_FILES = (LIBRARY, "kernel.obj", "BOOTX64.EFI")
ENTRY = b"TESSRYN_K01_ENTRY\n"
POSITIVES = (("steady", 4), ("steady", 16), ("overload", 4))
NEGATIVES = (
    ("missing", None, "open"),
    ("truncated", b"\x00", "size"),
    ("overlong", b"\x00\x04\x00", "size"),
    ("invalid-scenario", b"\xff\x04", "selector"),
    ("invalid-quantum", b"\x00\x08", "selector"),
)


def _cases():
    positives = {f"{scenario}-{quantum}": {"selector_hex": config_bytes(scenario, quantum).hex(),
                                          "scenario": scenario, "quantum": quantum}
                 for scenario, quantum in POSITIVES}
    negatives = {name: {"selector_hex": None if selector is None else selector.hex(),
                        "fail_reason": "workload-media-" + reason}
                 for name, selector, reason in NEGATIVES}
    return {**positives, **negatives}


def _command():
    command = qemu_command()[:-4]
    command[command.index("-serial") + 1] = "file:com1.log"
    return [*command, "-drive", "if=ide,format=raw,readonly=on,media=cdrom,file=boot.iso", "-boot", "order=d"]


def _commands(profile, out, snapshot, prefix, linker):
    commands = native._commands(profile, out, snapshot, prefix, linker)
    commands["guest"].extend(("--cfg", "k03_smp_workload_media"))
    return commands


def _settings(profile, sources):
    prefix = ROOT / "build/uefi"
    require(profile["linker"].is_relative_to(prefix), "workload media linker escaped pinned toolchain")
    commands = _commands(profile, Path(native.BUILD_NAME), Path("tessryn"), Path("rust-toolchain"),
                         Path("rust-toolchain") / profile["linker"].relative_to(prefix))
    return {"format": FORMAT, "scope": SCOPE, "source": source_identity(), "toolchain": profile["toolchain"],
            "commands": commands, "source_files": {name: digest(data) for name, data in sources.items()},
            "workload_sha256": PROFILE_SHA256, "cases": _cases(), "qemu_command": _command(),
            "launcher_sha256": digest(regular_bytes(native.ENV, 16 << 20)), "timeout_seconds": TIMEOUT_SECONDS,
            "stdout_stderr_live_limit_bytes": MAX_LOG_BYTES, "com1_retained_limit_bytes": MAX_LOG_BYTES,
            "capture_authentication": "unverified_offline",
            "physical_qualified": False, "measurement_authorized": False}


def _build(out, profile, sources, expected):
    directory = out / BUILD
    directory.mkdir()
    prefix = ROOT / "build/uefi"
    receipts = []
    with tempfile.TemporaryDirectory(prefix="sources-", dir=out) as temporary:
        snapshot = Path(temporary)
        for name, data in sources.items():
            path = snapshot / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o400)
        commands = _commands(profile, directory, snapshot, prefix, profile["linker"])
        for role, command in commands.items():
            normalized = [arg.replace(str(prefix), "rust-toolchain").replace(str(directory), native.BUILD_NAME)
                          .replace(str(snapshot), "tessryn") for arg in command]
            require(normalized == expected[role], "workload media compiler command differs from registration")
            process = run_bounded([str(profile["compiler"]), *command], snapshot, 90, MAX_LOG_BYTES)
            row = {"role": role, **native._process(process), "logs": native._logs(out, directory, process, role + "-")}
            receipts.append(row)
            write_json(directory / "compile.json", receipts)
            require(completed(row), "workload media compiler failed; diagnostics retained locally")
            dep_file = directory / (role + ".d")
            generated = {directory / LIBRARY} if role == "guest" else set()
            names = dependency_paths(regular_bytes(dep_file, 1 << 20).decode(), snapshot, generated)
            require(set(names) == native.DEPENDENCIES[role], "workload media compiler dependencies differ")
            dep_file.unlink()
            row["dependencies"] = {name: digest(sources[name]) for name in names}
            write_json(directory / "compile.json", receipts)
        require(all(regular_bytes(snapshot / name, 4 << 20) == data for name, data in sources.items()),
                "workload media compiler snapshot changed")
    return [file_ref(out, directory / name) for name in (*BUILD_FILES, "compile.json")]


def _image(out, artifacts, sources):
    refs = _inventory(artifacts, {f"{BUILD}/{name}" for name in (*BUILD_FILES, "compile.json")})
    receipts = strict_json(read_ref(out, refs[f"{BUILD}/compile.json"], 1 << 20))
    require(type(receipts) is list and tuple(row["role"] for row in receipts) == native.ROLES,
            "workload media compiler receipt roles differ")
    for row in receipts:
        role = row["role"]
        expected = {name: digest(sources[name]) for name in native.DEPENDENCIES[role]}
        require(completed(row) and row["dependencies"] == expected, "workload media compiler receipt differs")
        native._read_logs(out, row["logs"], f"{BUILD}/{role}-")
    library, obj, efi = (read_ref(out, refs[f"{BUILD}/{name}"]) for name in BUILD_FILES)
    _scheduler_archive(library)
    return efi, coff_binding(obj, efi, sources[native.PROFILE_INCLUDE])


def _media(image, case):
    selector = case["selector_hex"]
    return make_iso(image, workload_selector=None if selector is None else bytes.fromhex(selector))


def _register(out):
    profile = compiler_profile()
    sources = native._compiler_sources(profile_bytes(load_profile()))
    settings = _settings(profile, sources)
    native._emulator(settings)
    artifacts = _build(out, profile, sources, settings["commands"])
    efi, binding = _image(out, artifacts, sources)
    (out / "media").mkdir()
    refs = []
    for name, case in settings["cases"].items():
        path = out / "media" / f"{name}.iso"
        path.write_bytes(_media(efi, case))
        refs.append(file_ref(out, path))
    registration = {**settings, "artifacts": artifacts, "binding": binding, "media": refs,
                    "firmware": native._seed_firmware(out, settings)}
    write_json(out / "registration.json", registration)


def _registration(out):
    raw = regular_bytes(out / "registration.json", 4 << 20)
    reg = strict_json(raw)
    workload = load_profile()
    sources = native._compiler_sources(profile_bytes(workload))
    settings = _settings(compiler_profile(), sources)
    require(set(reg) == set(settings) | {"artifacts", "binding", "media", "firmware"}
            and canonical({name: reg[name] for name in settings}) == canonical(settings),
            "workload media registration differs from source and pinned tools")
    efi, binding = _image(out, reg["artifacts"], sources)
    require(binding == reg["binding"], "workload media EFI/COFF binding differs")
    media = _inventory(reg["media"], {f"media/{name}.iso" for name in settings["cases"]})
    require(len({row["sha256"] for row in media.values()}) == len(media), "workload media images are not distinct")
    for name, case in settings["cases"].items():
        require(read_ref(out, media[f"media/{name}.iso"]) == _media(efi, case),
                f"workload media bytes differ for {name}")
    firmware = _inventory(reg["firmware"], {f"firmware/{leaf}" for leaf in native.FIRMWARE.values()})
    for role, leaf in native.FIRMWARE.items():
        origin = settings["toolchain"]["setup"]["firmware"][role]
        ref = firmware[f"firmware/{leaf}"]
        require(ref["sha256"] == origin["sha256"] and ref["size_bytes"] == origin["size_bytes"],
                "workload media firmware differs from pinned origin")
        read_ref(out, ref, 16 << 20)
    native._emulator(settings)
    return reg, digest(raw), workload, media, firmware


def _attempt(out, reg, reg_sha, name, media, firmware):
    directory = out / "runs" / name
    directory.mkdir()
    require(digest(regular_bytes(out / "registration.json", 4 << 20)) == reg_sha,
            "workload media registration changed before launch")
    qemu = native._emulator(reg)
    with tempfile.TemporaryDirectory(prefix="tessryn-media-", dir=Path("/tmp").resolve()) as temporary:
        scratch = Path(temporary)
        for leaf in ("code.fd", "vars.fd"):
            (scratch / leaf).write_bytes(read_ref(out, firmware[f"firmware/{leaf}"], 16 << 20))
        (scratch / "boot.iso").write_bytes(read_ref(out, media))
        command = [str(native.ENV), "TMPDIR=" + str(scratch), str(qemu), *reg["qemu_command"][1:]]
        process = run_bounded(command, scratch, TIMEOUT_SECONDS, MAX_LOG_BYTES)
        logs = native._logs(out, directory, process)
        # The child writes the UART file. Apply its retention limit after reap.
        serial = directory / "com1.log"
        serial.write_bytes(regular_bytes(scratch / "com1.log", MAX_LOG_BYTES))
    write_json(directory / "receipt.json", {"case": name, "registration_sha256": reg_sha,
                                           "media_sha256": media["sha256"], "execution": native._process(process),
                                           "logs": logs, "com1": file_ref(out, serial)})


def _observe(out, name, case, media, reg_sha, workload, binding):
    directory = out / "runs" / name
    receipt = directory / "receipt.json"
    row = strict_json(regular_bytes(receipt, 1 << 20))
    require(row["case"] == name and row["registration_sha256"] == reg_sha and row["media_sha256"] == media["sha256"]
            and row["com1"]["path"] == f"runs/{name}/com1.log", f"workload media capture binding differs for {name}")
    data, stderr = native._read_logs(out, row["logs"], f"runs/{name}/")
    serial = read_ref(out, row["com1"], MAX_LOG_BYTES)
    execution = row["execution"]
    elapsed = execution["elapsed_seconds"]
    code = execution["returncode"]
    require(execution["status"] == "completed" and type(elapsed) in (float, int) and math.isfinite(elapsed)
            and 0 <= elapsed <= TIMEOUT_SECONDS + 2 and type(code) is int and not stderr,
            f"workload media capture process failed for {name}")
    entry = serial.find(ENTRY)
    require(data.startswith(ENTRY) and serial.count(ENTRY) == 1 and entry >= 0 and serial[entry:] == data,
            f"emulated COM1 kernel bytes differ from debugcon for {name}")
    result = {"case": name, **case, "receipt": file_ref(out, receipt), "media_sha256": media["sha256"],
              "trace_sha256": digest(data), "trace_bytes": len(data), "com1_kernel_bytes_match": True,
              "com1_prefix_bytes": entry}
    if "fail_reason" in case:
        lines = data.decode("ascii").splitlines()
        require(code == 35 and data.endswith(b"\n") and lines[-1] == "TESSRYN_K01_FAIL reason=" + case["fail_reason"]
                and sum(line.startswith("TESSRYN_K01_FAIL ") for line in lines) == 1
                and b"TESSRYN_K01_EXIT_BOOT_SERVICES_OK" not in data and b"TESSRYN_K03_WORKLOAD_" not in data,
                f"workload media failed to reject {name} before firmware handoff")
        return {**result, "status": "rejected_as_expected"}
    observed = replay_boot(data, code, stderr, scenario=case["scenario"], quantum=case["quantum"],
                           profile=workload, binding=binding)
    require(observed["elapsed_ns"] <= int(elapsed * 1_000_000_000) + 20,
            f"workload media guest time exceeds capture duration for {name}")
    return {**result, "status": "pass", "offers": observed["offers"], "completed": observed["completed"],
            "canceled": observed["canceled"], "dispatches": observed["dispatches"]}


def _summarize(out):
    reg, reg_sha, workload, media, _ = _registration(out)
    require({path.name for path in (out / "runs").iterdir()} == set(reg["cases"]),
            "workload media capture inventory differs")
    results = [_observe(out, name, case, media[f"media/{name}.iso"], reg_sha, workload, reg["binding"])
               for name, case in _cases().items()]
    traces = {row["trace_sha256"] for row in results if row["status"] == "pass"}
    require(len(traces) == len(POSITIVES), "workload media reused a positive capture")
    return {"format": FORMAT, "status": "pass", "scope": SCOPE, "capture_authentication": reg["capture_authentication"],
            "physical_qualified": False, "measurement_authorized": False, "source": reg["source"],
            "registration_sha256": reg_sha, "efi_sha256": digest(read_ref(out, next(
                row for row in reg["artifacts"] if row["path"] == f"{BUILD}/BOOTX64.EFI"))), "attempts": results}


def run(out, *, allow_qemu=False):
    require(allow_qemu is True, "workload media capture requires explicit --allow-qemu")
    out = fresh_output(out)
    _register(out)
    reg, reg_sha, _, media, firmware = _registration(out)
    (out / "runs").mkdir()
    for name in _cases():
        _attempt(out, reg, reg_sha, name, media[f"media/{name}.iso"], firmware)
    summary = _summarize(out)
    write_json(out / "summary.json", summary)
    return summary


def verify(out):
    out = Path(out).absolute()
    require(out.is_relative_to(ROOT / "build") and ".." not in out.parts, "workload media packet must be under build/")
    retained = strict_json(regular_bytes(out / "summary.json", 1 << 20))
    summary = _summarize(out)
    require(canonical(retained) == canonical(summary), "workload media summary differs from replay")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    parser.add_argument("--allow-qemu", action="store_true")
    args = parser.parse_args()
    try:
        if args.verify:
            require(not args.allow_qemu, "workload media verification is read-only")
            summary = verify(args.verify)
        else:
            summary = run(args.out, allow_qemu=args.allow_qemu)
    except native.ERRORS as error:
        parser.exit(1, f"workload media probe rejected ({type(error).__name__}): {error}\n")
    print(canonical({**summary, "attempts": [{key: row[key] for key in ("case", "status", "trace_bytes")}
                                           for row in summary["attempts"]]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
