#!/usr/bin/env python3
"""Capture and verify bounded QEMU PCI discovery and NVMe experiments."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.build_io01_pci import (CASES, DMA_CASES, DMA_TEST_CASES, DMA_REVOKE_CASES, DMA_TIMEOUT_CASES,
                                    BLOCK_READ_CASES, NAMESPACE_PROFILE, PROFILE,
                                    block_read_backing, block_read_profile, canonical, validate_build)
from tools.check_kernel_display import QMP
from tools.g03.evidence import parse_json
from tools.io01_pci_trace import DONE_PREFIX, EvidenceRejected, require_evidence, verify
from tools.io02_nvme_admin_trace import ADMIN_SNAPSHOT_ARGUMENTS, ADMIN_SNAPSHOT_FILE, verify_admin_queues
from tools.io02_nvme_dma_trace import (VTD_STATE_FILE, VTD_TABLES_FILE, verify_dma_isolation,
                                      vtd_snapshot_requests)
from tools.io02_nvme_dma_test_trace import (SQ_FILE, CQ_FILE, DATA_FILE, FSTS_FILE, FRCD_FILE,
                                           snapshot_requests as dma_test_requests, verify_dma_test)
from tools.io02_nvme_dma_revoke_trace import (CHECKPOINT_PREFIX, CONTROL_BYTE, CONTROL_FILE, SNAPSHOT_FILES as REVOKE_SNAPSHOT_FILES,
                                             snapshot_requests as revoke_requests, verify_checkpoint, verify_revoke)
from tools.io02_nvme_block_read_trace import (SNAPSHOT_LOGS as BLOCK_READ_LOGS,
snapshot_requests as block_read_requests, verify_block_read)
from tools.io02_nvme_namespace_trace import snapshot_requests as namespace_requests, verify_namespace
from tools.io02_nvme_dma_timeout_trace import (snapshot_requests as timeout_requests,
                                              verify_checkpoint as verify_timeout_checkpoint, verify_timeout)
from tools.io02_nvme_trace import SNAPSHOT_ARGUMENTS, SNAPSHOT_FILE, admit_bar0, verify_registers
from tools.k02_region_protocol import digest, fresh_output, regular_bytes, require, write_json
from tools.setup_uefi import verify_installation

FORMAT = "tessryn-io01-pci-result/v1"
SCOPE = "original-kernel PCI configuration reads on one QEMU q35 TCG profile"
NVME_FORMAT = "tessryn-io02-nvme-registers-result/v1"
NVME_SCOPE = "original-kernel PCI configuration and NVMe register reads on one QEMU q35 TCG profile"
ADMIN_FORMAT = "tessryn-io02-nvme-admin-queues-result/v1"
ADMIN_SCOPE = "original-kernel NVMe admin queue setup and teardown on one QEMU q35 TCG profile"
DMA_TEST_FORMAT = "tessryn-io02-nvme-dma-test-result/v1"
DMA_TEST_SCOPE = "one allowed or denied NVMe Identify DMA transfer in the pinned QEMU VT-d profile"
DMA_TEST_PASS_REASON = "original NVMe DMA transfer matched paused queue, response and fault evidence"
NAMESPACE_FORMAT = "tessryn-io02-nvme-namespace-result/v1"
NAMESPACE_SCOPE = "one fixed read-only NVMe namespace discovery on the pinned QEMU VT-d profile"
NAMESPACE_PASS_REASON = "original namespace identity and geometry matched paused Identify, queue and VT-d evidence"
BLOCK_READ_FORMAT = "tessryn-io02-nvme-block-read-result/v1"
BLOCK_READ_SCOPE = "one fixed read-only NVMe block transfer or range rejection in the pinned QEMU VT-d profile"
BLOCK_READ_PASS_REASON = "original namespace identity, read data or rejection, queues, containment and VT-d evidence matched"
DMA_TEST_LOGS = (FSTS_FILE, FRCD_FILE, SQ_FILE, CQ_FILE, DATA_FILE)
DMA_REVOKE_FORMAT = "tessryn-io02-nvme-dma-revoke-result/v1"
DMA_REVOKE_SCOPE = "two NVMe Identify transfers before and after a retained or revoked mapping in one pinned QEMU VT-d guest"
DMA_REVOKE_PASS_REASON = "same-guest DMA checkpoints, invalidation, queues, data and fault evidence matched"
DMA_TIMEOUT_FORMAT = "tessryn-io02-nvme-dma-timeout-result/v1"
DMA_TIMEOUT_SCOPE = "bounded UART control timeout after completed Identify with independently verified cleanup and permanent page retention"
DMA_TIMEOUT_PASS_REASON = "expected checkpoint timeout, cleanup and retained pages matched paused evidence"
DMA_FORMAT = "tessryn-io02-nvme-dma-isolation-result/v1"
DMA_SCOPE = "original-kernel NVMe VT-d setup or capability refusal with bus mastering off on one QEMU q35 TCG profile"
PASS_REASON = "original PCI serial and paused QMP topology matched"
NVME_PASS_REASON = "original PCI and NVMe serial matched paused QMP topology and register evidence"
ADMIN_PASS_REASON = "original NVMe admin queue witness and paused QMP final register state matched"
DMA_PASS_REASON = "original NVMe VT-d witness and paused QMP state matched the selected control"
TIMEOUT_SECONDS = 30
MAX_LOG_BYTES = 1 << 20
MAX_QMP_BYTES = 1 << 20
# The pinned QEMU monitor rate-limits guest RTC changes to one per second.
MAX_RTC_EVENTS = TIMEOUT_SECONDS + 2
DONE = re.compile(rb"(?m)^" + re.escape(DONE_PREFIX) + rb"[0-9]{1,4}\r?\n")
CHECKPOINT = re.compile(rb"(?m)^" + re.escape(CHECKPOINT_PREFIX) + rb"[^\r\n]*\r?\n")
FAULT_MARKERS = (b"TESSRYN_IO01_PCI_FAIL", b"TESSRYN_IO02_NVME_FAIL", b"TESSRYN_IO02_NVME_ADMIN_FAIL",
                 b"TESSRYN_IO02_NVME_READ_FAIL", b"TESSRYN_IO02_NAMESPACE_FAIL", b"TESSRYN_IO02_VTD_FAIL",
                 b"TESSRYN_IO02_DMA_TEST_FAIL", b"TESSRYN_IO02_DMA_REVOKE_FAIL",
                 b"TESSRYN_K01_FAIL", b"TESSRYN_K01_UNEXPECTED",
                 b"TESSRYN_K01_EXCEPTION", b"TESSRYN_K01_PANIC")
CONTROLS = ("qmp_capabilities", "query-status", "stop", "query-status", "query-pci", "quit")
LOGS = ("serial.log", "stderr.log", "qmp-recv.log", "qmp-send.log")
FIRMWARE_FILES = {"code": "code.fd", "vars": "vars.fd", "notice": "NOTICE"}
QEMU = ROOT / "build/toolchain/bin/qemu-system-x86_64"


def snapshot_requests(case, *, nvme_registers=False, nvme_admin_queues=False,
                      nvme_dma_isolation=False, nvme_dma_test=False, nvme_dma_revoke=False, nvme_namespace=False,
                      nvme_dma_timeout=False, nvme_block_read=False, serial=b""):
    require(case in profile_cases(nvme_dma_isolation, nvme_dma_test, nvme_dma_revoke,
                                  nvme_namespace, nvme_dma_timeout, nvme_block_read),
            "unknown PCI case for the selected profile")
    if nvme_dma_timeout:
        return (*timeout_requests(serial, case, "before"), *timeout_requests(serial, case, "after"))
    if nvme_dma_revoke:
        return (*revoke_requests(serial, case, "before"), *revoke_requests(serial, case, "after"))
    if nvme_block_read:
        return SNAPSHOT_ARGUMENTS, ADMIN_SNAPSHOT_ARGUMENTS, *block_read_requests(serial, case)
    if nvme_namespace:
        return SNAPSHOT_ARGUMENTS, ADMIN_SNAPSHOT_ARGUMENTS, *namespace_requests(serial, case)
    if nvme_dma_test:
        return SNAPSHOT_ARGUMENTS, ADMIN_SNAPSHOT_ARGUMENTS, *dma_test_requests(serial, case)
    if nvme_dma_isolation:
        return SNAPSHOT_ARGUMENTS, ADMIN_SNAPSHOT_ARGUMENTS, *vtd_snapshot_requests(serial, case)
    if case != "present":
        return ()
    if nvme_admin_queues:
        return SNAPSHOT_ARGUMENTS, ADMIN_SNAPSHOT_ARGUMENTS
    return (SNAPSHOT_ARGUMENTS,) if nvme_registers else ()


def pass_reason(*, nvme_registers=False, nvme_admin_queues=False, nvme_dma_isolation=False, nvme_dma_test=False,
                nvme_dma_revoke=False, nvme_namespace=False, nvme_dma_timeout=False, nvme_block_read=False):
    if nvme_dma_timeout:
        return DMA_TIMEOUT_PASS_REASON
    if nvme_dma_revoke:
        return DMA_REVOKE_PASS_REASON
    if nvme_block_read:
        return BLOCK_READ_PASS_REASON
    if nvme_namespace:
        return NAMESPACE_PASS_REASON
    if nvme_dma_test:
        return DMA_TEST_PASS_REASON
    if nvme_dma_isolation:
        return DMA_PASS_REASON
    if nvme_admin_queues:
        return ADMIN_PASS_REASON
    return NVME_PASS_REASON if nvme_registers else PASS_REASON


def profile_cases(nvme_dma_isolation=False, nvme_dma_test=False, nvme_dma_revoke=False, nvme_namespace=False,
                  nvme_dma_timeout=False, nvme_block_read=False):
    require(sum((nvme_dma_test, nvme_dma_revoke, nvme_namespace, nvme_dma_timeout, nvme_block_read)) <= 1,
            "conflicting NVMe command profiles")
    if nvme_dma_timeout:
        return DMA_TIMEOUT_CASES
    if nvme_block_read:
        return BLOCK_READ_CASES
    if nvme_namespace:
        return CASES
    if nvme_dma_revoke:
        return DMA_REVOKE_CASES
    return DMA_TEST_CASES if nvme_dma_test else DMA_CASES if nvme_dma_isolation else CASES


def qemu_command(case: str, *, nvme_dma_isolation: bool = False, nvme_dma_test: bool = False,
                 nvme_dma_revoke: bool = False, nvme_namespace: bool = False, nvme_dma_timeout: bool = False,
                 nvme_block_read: bool = False) -> list[str]:
    require(case in profile_cases(nvme_dma_isolation, nvme_dma_test, nvme_dma_revoke,
                                  nvme_namespace, nvme_dma_timeout, nvme_block_read),
            "unknown PCI case for the selected profile")
    command = ["qemu-system-x86_64", "-machine", PROFILE["machine"] + ",accel=" + PROFILE["accelerator"],
               "-cpu", PROFILE["cpu"], "-m", f"{PROFILE['memory_mib']}M", "-smp", str(PROFILE["vcpus"]),
               "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none", "-serial", "stdio",
               "-nic", "none", "-no-reboot", "-device", "VGA,romfile=", "-global", "apic.vapic=off",
               "-drive", "if=pflash,format=raw,readonly=on,file=code.fd",
               "-drive", "if=pflash,format=raw,file=vars.fd",
               "-drive", "if=ide,format=raw,snapshot=on,file=boot.img", "-boot", "order=c"]
    dma_command = nvme_dma_test or nvme_dma_revoke or nvme_namespace or nvme_dma_timeout or nvme_block_read
    if nvme_dma_isolation or dma_command:
        translation = "on" if dma_command or case == "present" else "off"
        command += ["-device", "intel-iommu,intremap=off,aw-bits=39,scalable-mode=off,"
                    "caching-mode=off,device-iotlb=off,dma-translation=" + translation]
    command += ["-device", "pcie-root-port,id=io01-port,bus=pcie.0,addr=0x2,slot=2,chassis=1"]
    if case == "present" or nvme_dma_isolation or dma_command:
        command += ["-device", "nvme,id=io01-nvme,bus=io01-port,addr=0,serial=TESSRYN-PCI"]
    if nvme_block_read or (nvme_namespace and case == "present"):
        command += ["-blockdev", "driver=file,node-name=namespace-file,filename=namespace.raw,read-only=on",
                    "-blockdev", "driver=raw,node-name=namespace,read-only=on,file=namespace-file",
                    "-device", "nvme-ns,bus=io01-nvme,drive=namespace,nsid=1,eui64=0x"
                    + NAMESPACE_PROFILE["eui64"] + ",logical_block_size=512,physical_block_size=512,uuid="
                    + NAMESPACE_PROFILE["uuid"]]
    return command + ["-qmp", "unix:qmp.sock,server=on,wait=off"]


class LogLimit(ValueError):
    pass


def append_bounded(target: bytearray, block: bytes, remaining: int) -> None:
    target.extend(block[:remaining])
    if len(block) > remaining:
        raise LogLimit("capture exceeded byte budget")


class RecordedSocket:
    """Keep original QMP bytes, including events and unsuccessful exchanges."""

    def __init__(self, connection):
        self.connection = connection
        self.incoming = bytearray()
        self.outgoing = bytearray()

    def settimeout(self, timeout):
        self.connection.settimeout(timeout)

    def recv(self, size):
        block = self.connection.recv(size)
        append_bounded(self.incoming, block, MAX_QMP_BYTES - len(self.incoming) - len(self.outgoing))
        return block

    def sendall(self, block):
        append_bounded(self.outgoing, block, MAX_QMP_BYTES - len(self.incoming) - len(self.outgoing))
        self.connection.sendall(block)


@dataclass(frozen=True)
class Capture:
    status: str
    reason: str
    returncode: int | None = None
    elapsed_seconds: float = 0
    serial: bytes = b""
    stderr: bytes = b""
    qmp_recv: bytes = b""
    qmp_send: bytes = b""
    nvme_snapshot: bytes | None = None
    admin_snapshot: bytes | None = None
    vtd_state: bytes | None = None
    vtd_tables: bytes | None = None
    dma_snapshots: dict | None = None
    revoke_snapshots: dict | None = None
    control: bytes = b""


def capture(case: str, scratch: Path, *, timeout: float = TIMEOUT_SECONDS,
            nvme_registers: bool = False, nvme_admin_queues: bool = False,
            nvme_dma_isolation: bool = False, nvme_dma_test: bool = False, nvme_dma_revoke: bool = False,
            nvme_namespace: bool = False, nvme_dma_timeout: bool = False, nvme_block_read: bool = False) -> Capture:
    """Own the QEMU group, socket and nonblocking pipes through bounded cleanup."""
    require(type(timeout) in (int, float) and math.isfinite(timeout) and 0 < timeout <= TIMEOUT_SECONDS,
            "invalid PCI capture deadline")
    command = qemu_command(case, nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test,
                           nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                           nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read)
    staged = nvme_dma_revoke or nvme_dma_timeout
    staged_requests = timeout_requests if nvme_dma_timeout else revoke_requests
    selector = selectors.DefaultSelector()
    started = time.monotonic()
    deadline = started + timeout
    output = {"serial": bytearray(), "stderr": bytearray()}
    cancelled = False
    handlers = {}
    child = connection = recording = None
    snapshots = {}
    control = bytearray()
    status, reason = "unavailable", "emulator process launch failed"
    stage = "process launch"

    def cancel(*_):
        nonlocal cancelled
        cancelled = True

    def pump(delay=0):
        if cancelled:
            raise InterruptedError("capture cancelled")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("capture deadline expired")
        for key, _ in selector.select(min(delay, remaining)):
            try:
                block = os.read(key.fileobj.fileno(), 65536)
            except BlockingIOError:
                continue
            if not block:
                selector.unregister(key.fileobj)
            else:
                append_bounded(output[key.data], block, MAX_LOG_BYTES - sum(map(len, output.values())))

    def pause_and_inventory():
        require_evidence(qmp.command("stop") == {}, "QMP stop was not acknowledged")
        require_evidence(is_status(qmp.command("query-status"), "paused", False), "emulator pause not observed")
        pci = qmp.command("query-pci")
        require_evidence(type(pci) is list, "query-pci did not return a bus list")
        return pci

    def read_snapshots(pci, reads):
        if reads:
            admit_bar0(pci)
        for arguments in reads:
            require_evidence(qmp.command("pmemsave", arguments) == {}, "QMP register read reply was invalid")
            name, size = arguments["filename"], arguments["size"]
            snapshot = regular_bytes(scratch / name, size)
            require_evidence(len(snapshot) == size, "incomplete QMP register snapshot")
            snapshots[name] = snapshot

    try:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                handlers[sig] = signal.signal(sig, cancel)
        # The executed binary is fixed separately; argv contains only portable
        # names. QEMU's overlay and writable VARS live inside this scratch dir.
        child = subprocess.Popen(command, executable=str(QEMU), cwd=scratch, stdin=subprocess.PIPE if staged else subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                                 env={"PATH": os.defpath, "LANG": "C", "TZ": "UTC", "TMPDIR": str(scratch)})
        status, reason = "fail", "emulator capture incomplete"
        for name, pipe in (("serial", child.stdout), ("stderr", child.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        stage = "QMP connection and negotiation"
        while connection is None:
            pump(0.01)
            require_evidence(child.poll() is None, "emulator exited before QMP connected")
            attempt = socket.socket(socket.AF_UNIX)
            try:
                attempt.settimeout(0.05)
                attempt.connect(str(scratch / "qmp.sock"))
                connection = attempt
            except (FileNotFoundError, ConnectionRefusedError, socket.timeout):
                attempt.close()
            except BaseException:
                attempt.close()
                raise
        recording = RecordedSocket(connection)
        qmp = QMP(recording, deadline, pump)
        require_evidence(is_status(qmp.command("query-status"), "running", True), "emulator did not start running")
        if staged:
            stage = "first DMA checkpoint"
            while not CHECKPOINT.search(output["serial"]):
                pump(0.01)
                require_evidence(not DONE.search(output["serial"]), "guest terminated before the DMA checkpoint")
                require_evidence(not any(marker in output["serial"] for marker in FAULT_MARKERS), "guest reported failure")
                require_evidence(child.poll() is None, "emulator exited before the DMA checkpoint")
            require_evidence(not any(marker in output["serial"] for marker in FAULT_MARKERS), "guest reported failure")
            stage = "first paused DMA capture"
            pci = pause_and_inventory()
            reads = staged_requests(bytes(output["serial"]), case, "before", complete=False)
            read_snapshots(pci, reads)
            pump()
            check = verify_timeout_checkpoint if nvme_dma_timeout else verify_checkpoint
            check(bytes(output["serial"]), case, pci, snapshots)
            require_evidence(not output["stderr"], "emulator faulted before mapping revocation")
            if nvme_dma_revoke:
                stage = "paused UART release write"
                os.set_blocking(child.stdin.fileno(), False)
                require_evidence(os.write(child.stdin.fileno(), CONTROL_BYTE) == len(CONTROL_BYTE),
                                 "UART release byte was not written completely")
                control.extend(CONTROL_BYTE)
            stage = "QMP resume without UART release" if nvme_dma_timeout else "QMP resume after UART release"
            require_evidence(qmp.command("cont") == {}, "QMP resume was not acknowledged")
            require_evidence(is_status(qmp.command("query-status"), "running", True), "emulator resume not observed")
        stage = "terminal serial record"
        while not DONE.search(output["serial"]):
            pump(0.01)
            require_evidence(not any(marker in output["serial"] for marker in FAULT_MARKERS), "guest reported failure")
            require_evidence(child.poll() is None, "emulator exited before terminal serial line")
        stage = "QMP pause and inventory"
        pci = pause_and_inventory()
        reads = (staged_requests(bytes(output["serial"]), case, "after") if staged else
                 snapshot_requests(case, nvme_registers=nvme_registers, nvme_admin_queues=nvme_admin_queues,
                                   nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test,
                                   nvme_namespace=nvme_namespace, nvme_dma_timeout=nvme_dma_timeout,
                                   nvme_block_read=nvme_block_read, serial=bytes(output["serial"])))
        stage = "paused QMP NVMe register read"
        read_snapshots(pci, reads)
        stage = "QMP quit acknowledgement"
        require_evidence(qmp.command("quit") == {}, "QMP quit reply was invalid")
        stage = "QMP shutdown drain and process exit"
        socket_open = True
        while socket_open or child.poll() is None or selector.get_map():
            pump(0.01)
            if socket_open:
                try:
                    socket_open = bool(recording.recv(4096))
                except socket.timeout:
                    pass
                except ConnectionResetError:
                    # Linux can reset this socket during QEMU shutdown.
                    # Only the drain after a valid quit reply accepts it as EOF.
                    socket_open = False
        require_evidence(child.returncode == 0, "emulator did not exit cleanly after QMP quit")
        status, reason = "completed", "serial, QMP and process streams completed"
    except TimeoutError:
        status, reason = "timeout", "emulator or QMP capture exceeded deadline"
    except (InterruptedError, KeyboardInterrupt):
        status, reason = "cancelled", "emulator capture cancelled"
    except LogLimit:
        status, reason = "log_limit", "emulator capture exceeded byte budget"
    except EvidenceRejected as error:
        status, reason = "fail", str(error)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        if child is not None:
            status, reason = "fail", f"{stage} rejected ({type(error).__name__})"
    finally:
        try:
            if child is not None:
                # Sweep the owned group even if its leader already exited.
                for sig, grace in ((signal.SIGTERM, 0.2), (signal.SIGKILL, 1)):
                    try:
                        os.killpg(child.pid, sig)
                    except ProcessLookupError:
                        pass
                    except OSError:
                        status, reason = "fail", "emulator group cleanup failed"
                        if child.poll() is None:
                            try:
                                child.send_signal(sig)
                            except OSError:
                                pass
                    if child.poll() is None:
                        try:
                            child.wait(timeout=grace)
                        except subprocess.TimeoutExpired:
                            if sig == signal.SIGKILL:
                                status, reason = "fail", "emulator leader could not be reaped"
        finally:
            resources = [selector, connection]
            if child is not None:
                resources += [child.stdin, child.stdout, child.stderr]
            for resource in resources:
                if resource is not None:
                    try:
                        resource.close()
                    except OSError:
                        status, reason = "fail", "emulator capture resource cleanup failed"
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
    return Capture(status, reason, child.returncode if child is not None else None, time.monotonic() - started,
                   bytes(output["serial"]), bytes(output["stderr"]),
                   bytes(recording.incoming) if recording is not None else b"",
                   bytes(recording.outgoing) if recording is not None else b"",
                   snapshots.get(SNAPSHOT_FILE), snapshots.get(ADMIN_SNAPSHOT_FILE),
                   snapshots.get(VTD_STATE_FILE), snapshots.get(VTD_TABLES_FILE),
                   {name: snapshots[name] for name in (BLOCK_READ_LOGS if nvme_block_read else DMA_TEST_LOGS) if name in snapshots}
                   if nvme_dma_test or nvme_namespace or nvme_block_read else None,
                   dict(snapshots) if staged else None, bytes(control))


def is_status(value, name, running):
    return type(value) is dict and value.get("status") == name and value.get("running") is running


def qmp_records(data: bytes) -> list[dict]:
    require(data.endswith(b"\n"), "QMP transcript has an incomplete frame")
    lines = data.split(b"\n")[:-1]
    require(0 < len(lines) <= 1024 and all(0 < len(line) <= 65536 for line in lines),
            "QMP transcript has invalid frame bounds")
    return [parse_json(line) for line in lines]


def observations(case, serial, stderr, qmp_recv, qmp_send, *, nvme_registers=False, nvme_snapshot=None,
                 nvme_admin_queues=False, admin_snapshot=None, nvme_dma_isolation=False,
                 vtd_state=None, vtd_tables=None, nvme_dma_test=False, dma_snapshots=None,
                 nvme_dma_revoke=False, nvme_namespace=False, nvme_dma_timeout=False, nvme_block_read=False,
                 revoke_snapshots=None, control=b""):
    require_evidence(case in profile_cases(nvme_dma_isolation, nvme_dma_test, nvme_dma_revoke,
                                           nvme_namespace, nvme_dma_timeout, nvme_block_read),
                                           "unknown or conflicting NVMe command profile")
    if nvme_dma_timeout:
        require_evidence(not any(marker in serial for marker in FAULT_MARKERS), "guest reported failure")
        return verify_timeout(serial, stderr, qmp_recv, qmp_send, control, case, revoke_snapshots or {})
    if nvme_dma_revoke:
        require_evidence(not any(marker in serial for marker in FAULT_MARKERS), "guest reported failure")
        return verify_revoke(serial, stderr, qmp_recv, qmp_send, control, case, revoke_snapshots or {})
    require_evidence(revoke_snapshots is None and control == b"", "unexpected revocation stage evidence")
    require_evidence(nvme_dma_test or not stderr, "emulator wrote to stderr")
    require(len(serial) + len(stderr) <= MAX_LOG_BYTES and len(qmp_recv) + len(qmp_send) <= MAX_QMP_BYTES,
            "capture logs exceed their bounds")
    markers = list(DONE.finditer(serial))
    require_evidence(len(markers) == 1 and markers[0].end() == len(serial)
            and not any(marker in serial for marker in FAULT_MARKERS), "missing terminal serial line or unexpected guest output")
    requests = qmp_records(qmp_send)
    reads = snapshot_requests(case, nvme_registers=nvme_registers, nvme_admin_queues=nvme_admin_queues,
                              nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test,
                              nvme_namespace=nvme_namespace, nvme_dma_timeout=nvme_dma_timeout,
                              nvme_block_read=nvme_block_read, serial=serial)
    controls = (*CONTROLS[:-1], *("pmemsave" for _ in reads), CONTROLS[-1])
    expected_requests = [{"id": i, "execute": op} for i, op in enumerate(controls, 1)]
    for request, arguments in zip(expected_requests[len(CONTROLS) - 1:-1], reads):
        request["arguments"] = arguments
    require_evidence(canonical(requests) == canonical(expected_requests), "unexpected QMP command sequence")
    replies = qmp_records(qmp_recv)
    require_evidence(set(replies[0]) == {"QMP"} and type(replies[0]["QMP"]) is dict, "missing original QMP greeting")
    returned = []
    events = set()
    rtc_path, rtc_count = None, 0
    for row in replies[1:]:
        if "event" in row:
            event = row["event"]
            require_evidence(event in ("RTC_CHANGE", "STOP", "SHUTDOWN")
                    and (event == "RTC_CHANGE" or event not in events) and "id" not in row
                    and "error" not in row and "return" not in row, "unexpected QMP event")
            if event == "RTC_CHANGE":
                # QEMU can deliver a rate-limited boot RTC update after STOP.
                # The event has no effect on the paused PCI inventory.
                data = row.get("data")
                require_evidence("SHUTDOWN" not in events and len(returned) < len(controls) and type(data) is dict
                        and set(data) == {"offset", "qom-path"} and type(data["offset"]) is int
                        and -(1 << 63) <= data["offset"] < 1 << 63 and type(data["qom-path"]) is str
                        and re.fullmatch(r"/machine/unattached/device\[[0-9]{1,3}\]/rtc", data["qom-path"])
                        and rtc_count < MAX_RTC_EVENTS and (rtc_path is None or data["qom-path"] == rtc_path),
                        "invalid QMP RTC change")
                rtc_path, rtc_count = data["qom-path"], rtc_count + 1
            elif event == "STOP":
                require_evidence(len(returned) in (2, 3) and "data" not in row, "QMP stop is out of order")
            else:
                data = row.get("data")
                require_evidence(len(returned) in (len(controls) - 1, len(controls)) and type(data) is dict
                        and data.get("guest") is False and data.get("reason") == "host-qmp-quit",
                        "shutdown was not attributed to the host QMP quit")
            events.add(event)
        else:
            require_evidence(set(row) == {"return", "id"} and type(row["id"]) is int and row["id"] == len(returned) + 1,
                    "unexpected QMP reply")
            returned.append(row["return"])
    require_evidence(len(returned) == len(controls) and returned[0] == returned[2] == returned[-1] == {}
            and is_status(returned[1], "running", True) and is_status(returned[3], "paused", False)
            and type(returned[4]) is list, "QMP replies do not prove the paused PCI observation")
    require_evidence(all(reply == {} for reply in returned[len(CONTROLS) - 1:-1]),
                     "QMP register read was not acknowledged")
    if nvme_dma_test or nvme_namespace or nvme_block_read:
        snapshots = {SNAPSHOT_FILE: nvme_snapshot, ADMIN_SNAPSHOT_FILE: admin_snapshot,
                     VTD_STATE_FILE: vtd_state, VTD_TABLES_FILE: vtd_tables, **(dma_snapshots or {})}
        verifier = verify_block_read if nvme_block_read else verify_namespace if nvme_namespace else verify_dma_test
        return verifier(serial, stderr, returned[4], case, snapshots)
    require_evidence(dma_snapshots is None, "unexpected DMA transfer snapshots")
    if nvme_dma_isolation:
        return verify_dma_isolation(serial, returned[4], case, nvme_snapshot, admin_snapshot, vtd_state, vtd_tables)
    require_evidence(vtd_state is None and vtd_tables is None, "unexpected QMP VT-d snapshot")
    if nvme_admin_queues:
        return verify_admin_queues(serial, returned[4], case, nvme_snapshot, admin_snapshot)
    require_evidence(admin_snapshot is None, "unexpected QMP admin register snapshot")
    if nvme_registers:
        return verify_registers(serial, returned[4], case, nvme_snapshot)
    require_evidence(nvme_snapshot is None, "unexpected QMP register snapshot")
    return verify(serial, returned[4], case)


def reference(name: str, data: bytes) -> dict:
    return {"path": name, "sha256": digest(data), "size_bytes": len(data)}


def load_inputs(manifest_path: Path, *, nvme_registers=False, nvme_admin_queues=False, nvme_dma_isolation=False,
                nvme_dma_test=False, nvme_dma_revoke=False, nvme_namespace=False, nvme_dma_timeout=False,
                nvme_block_read=False, dma_test_case=None):
    original = regular_bytes(manifest_path, 2 << 20)
    manifest, disk = validate_build(manifest_path, nvme_registers=nvme_registers, nvme_admin_queues=nvme_admin_queues,
                                    nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test,
                                    nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                                    nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read,
                                    case=dma_test_case)
    require(regular_bytes(manifest_path, 2 << 20) == original, "manifest changed while checking inputs")
    setup = verify_installation()
    require(setup == manifest["toolchain"]["setup"], "verified emulator setup differs from the build")
    qemu_sha = digest(regular_bytes(QEMU, 256 << 20))
    require(qemu_sha == setup["verified_tools"]["qemu"]["sha256"], "emulator hash differs from verified setup")
    firmware = {}
    for role, name in FIRMWARE_FILES.items():
        row = setup["firmware"][role]
        raw = regular_bytes(ROOT / "build/uefi" / row["path"], 16 << 20)
        require(digest(raw) == row["sha256"] and len(raw) == row["size_bytes"], "firmware bytes differ from verified setup")
        firmware[name] = raw
    return original, disk, qemu_sha, firmware


def bindings(inputs, *, nvme_block_read=False, case="read"):
    original, disk, qemu_sha, firmware = inputs
    return {"manifest_sha256": digest(original), "boot_image_sha256": digest(disk), "qemu_sha256": qemu_sha,
            "firmware": [reference(name, raw) for name, raw in firmware.items()],
            **({"namespace_backing": block_read_profile(case)} if nvme_block_read else {})}


def execution(case, captured, *, nvme_dma_isolation=False, nvme_dma_test=False, nvme_dma_revoke=False,
              nvme_namespace=False, nvme_dma_timeout=False, nvme_block_read=False):
    return {"status": captured.status, "reason": captured.reason, "returncode": captured.returncode,
            "elapsed_seconds": captured.elapsed_seconds,
            "command": qemu_command(case, nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test,
                                    nvme_dma_revoke=nvme_dma_revoke, nvme_namespace=nvme_namespace,
                                    nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read),
            "timeout_seconds": TIMEOUT_SECONDS, "max_log_bytes": MAX_LOG_BYTES, "max_qmp_bytes": MAX_QMP_BYTES}


def header(case, *, nvme_registers=False, nvme_admin_queues=False, nvme_dma_isolation=False, nvme_dma_test=False,
           nvme_dma_revoke=False, nvme_namespace=False, nvme_dma_timeout=False, nvme_block_read=False):
    if nvme_dma_timeout:
        format_name, scope = DMA_TIMEOUT_FORMAT, DMA_TIMEOUT_SCOPE
    elif nvme_dma_revoke:
        format_name, scope = DMA_REVOKE_FORMAT, DMA_REVOKE_SCOPE
    elif nvme_block_read:
        format_name, scope = BLOCK_READ_FORMAT, BLOCK_READ_SCOPE
    elif nvme_namespace:
        format_name, scope = NAMESPACE_FORMAT, NAMESPACE_SCOPE
    elif nvme_dma_test:
        format_name, scope = DMA_TEST_FORMAT, DMA_TEST_SCOPE
    elif nvme_dma_isolation:
        format_name, scope = DMA_FORMAT, DMA_SCOPE
    elif nvme_admin_queues:
        format_name, scope = ADMIN_FORMAT, ADMIN_SCOPE
    else:
        format_name, scope = (NVME_FORMAT, NVME_SCOPE) if nvme_registers else (FORMAT, SCOPE)
    return {"format": format_name, "case": case, "scope": scope, "qualification": "not_established",
            "capture_origin": "local_runner_claim_unverified_offline"}


def run(manifest_path: Path, out: Path, case: str, *, allow_qemu: bool = False,
        nvme_registers: bool = False, nvme_admin_queues: bool = False, nvme_dma_isolation: bool = False,
        nvme_dma_test: bool = False, nvme_dma_revoke: bool = False, nvme_namespace: bool = False,
        nvme_dma_timeout: bool = False, nvme_block_read: bool = False) -> dict:
    require(case in profile_cases(nvme_dma_isolation, nvme_dma_test, nvme_dma_revoke,
                                  nvme_namespace, nvme_dma_timeout, nvme_block_read) and allow_qemu is True,
            "explicit --allow-qemu and a case for the selected profile are required")
    manifest_path = Path(manifest_path).absolute()
    out = fresh_output(out)
    captured = Capture("unavailable", "verified PCI build or emulator setup unavailable")
    bound, observed = None, None
    status, reason = "unavailable", captured.reason
    options = {"nvme_registers": nvme_registers, "nvme_admin_queues": nvme_admin_queues,
               "nvme_dma_isolation": nvme_dma_isolation, "nvme_dma_test": nvme_dma_test,
               "nvme_dma_revoke": nvme_dma_revoke, "nvme_namespace": nvme_namespace,
               "nvme_dma_timeout": nvme_dma_timeout, "nvme_block_read": nvme_block_read}
    build_case = case if nvme_dma_test or nvme_dma_revoke or nvme_namespace or nvme_dma_timeout or nvme_block_read else None
    try:
        inputs = load_inputs(manifest_path, **options, dma_test_case=build_case)
        bound = bindings(inputs, nvme_block_read=nvme_block_read, case=case)
        with tempfile.TemporaryDirectory(prefix="tessryn-io01-", dir=Path("/tmp").resolve()) as temporary:
            scratch = Path(temporary)
            for name, raw in inputs[3].items():
                (scratch / name).write_bytes(raw)
            (scratch / "boot.img").write_bytes(inputs[1])
            backing = None
            if nvme_block_read:
                backing = block_read_backing(case)
                require(len(backing) == NAMESPACE_PROFILE["size_bytes"]
                        and digest(backing) == bound["namespace_backing"]["backing_sha256"],
                        "read-only namespace does not match the selected profile")
            elif nvme_namespace and case == "present":
                backing = bytes(NAMESPACE_PROFILE["size_bytes"])
            if backing is not None:
                (scratch / "namespace.raw").write_bytes(backing)
            captured = capture(case, scratch, **options)
            if backing is not None:
                require(regular_bytes(scratch / "namespace.raw", len(backing)) == backing,
                        "read-only namespace backing changed")
        status, reason = captured.status, captured.reason
        require(load_inputs(manifest_path, **options, dma_test_case=build_case) == inputs, "capture inputs changed")
        if captured.status == "completed":
            observed = observations(case, captured.serial, captured.stderr, captured.qmp_recv, captured.qmp_send,
                                    nvme_snapshot=captured.nvme_snapshot, admin_snapshot=captured.admin_snapshot,
                                    vtd_state=captured.vtd_state, vtd_tables=captured.vtd_tables,
                                    dma_snapshots=captured.dma_snapshots, revoke_snapshots=captured.revoke_snapshots, control=captured.control, **options)
            status, reason = "pass", pass_reason(**options)
    except EvidenceRejected as error:
        status, reason = "fail", str(error)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        if bound is not None:
            status, reason = "fail", "PCI capture inputs or evidence rejected"
    logs = (captured.serial, captured.stderr, captured.qmp_recv, captured.qmp_send)
    names = LOGS
    if nvme_dma_revoke or nvme_dma_timeout:
        names += (CONTROL_FILE,)
        logs += (captured.control,)
    for name, snapshot in ((SNAPSHOT_FILE, captured.nvme_snapshot), (ADMIN_SNAPSHOT_FILE, captured.admin_snapshot),
                           (VTD_STATE_FILE, captured.vtd_state), (VTD_TABLES_FILE, captured.vtd_tables)):
        if snapshot is not None:
            logs += (snapshot,)
            names += (name,)
    if captured.dma_snapshots is not None:
        for name in (BLOCK_READ_LOGS if nvme_block_read else DMA_TEST_LOGS):
            if name in captured.dma_snapshots:
                names += (name,)
                logs += (captured.dma_snapshots[name],)
    if captured.revoke_snapshots is not None:
        for name in REVOKE_SNAPSHOT_FILES:
            if name in captured.revoke_snapshots:
                names += (name,)
                logs += (captured.revoke_snapshots[name],)
    refs = []
    for name, raw in zip(names, logs):
        with (out / name).open("xb") as file:
            file.write(raw)
        refs.append(reference(name, raw))
    result = {**header(case, **options), "status": status, "reason": reason, "bindings": bound,
              "execution": execution(case, captured, nvme_dma_isolation=nvme_dma_isolation,
                                     nvme_dma_test=nvme_dma_test, nvme_dma_revoke=nvme_dma_revoke,
                                     nvme_namespace=nvme_namespace, nvme_dma_timeout=nvme_dma_timeout,
                                     nvme_block_read=nvme_block_read),
              "observations": observed, "logs": refs}
    write_json(out / "result.json", result)
    return result


def verify_result(manifest_path: Path, out: Path, case: str, *, nvme_registers: bool = False,
                  nvme_admin_queues: bool = False, nvme_dma_isolation: bool = False, nvme_dma_test: bool = False,
                  nvme_dma_revoke: bool = False, nvme_namespace: bool = False, nvme_dma_timeout: bool = False,
                  nvme_block_read: bool = False) -> dict:
    """Recheck a passed packet; this does not run a guest or authenticate capture."""
    require(case in profile_cases(nvme_dma_isolation, nvme_dma_test, nvme_dma_revoke,
                                  nvme_namespace, nvme_dma_timeout, nvme_block_read),
            "unknown PCI case for the selected profile")
    result = parse_json(regular_bytes(out / "result.json", 2 << 20))
    options = {"nvme_registers": nvme_registers, "nvme_admin_queues": nvme_admin_queues,
               "nvme_dma_isolation": nvme_dma_isolation, "nvme_dma_test": nvme_dma_test,
               "nvme_dma_revoke": nvme_dma_revoke, "nvme_namespace": nvme_namespace,
               "nvme_dma_timeout": nvme_dma_timeout, "nvme_block_read": nvme_block_read}
    expected = header(case, **options)
    require(set(result) == set(expected) | {"status", "reason", "bindings", "execution", "observations", "logs"}
            and all(result[key] == value for key, value in expected.items()) and result["status"] == "pass"
            and result["reason"] == pass_reason(**options), "not a passed PCI/NVMe packet for the selected profile")
    build_case = case if nvme_dma_test or nvme_dma_revoke or nvme_namespace or nvme_dma_timeout or nvme_block_read else None
    inputs = load_inputs(manifest_path, **options, dma_test_case=build_case)
    require(canonical(result["bindings"]) == canonical(bindings(inputs, nvme_block_read=nvme_block_read, case=case)),
            "PCI packet input bindings differ")
    observed_execution = result["execution"]
    elapsed = observed_execution.get("elapsed_seconds") if type(observed_execution) is dict else None
    require(type(elapsed) in (int, float) and math.isfinite(elapsed) and 0 <= elapsed <= TIMEOUT_SECONDS + 2
            and type(observed_execution.get("returncode")) is int
            and canonical(observed_execution) == canonical(execution(
                case, Capture("completed", "serial, QMP and process streams completed", 0, elapsed),
                nvme_dma_isolation=nvme_dma_isolation, nvme_dma_test=nvme_dma_test, nvme_dma_revoke=nvme_dma_revoke,
                nvme_namespace=nvme_namespace, nvme_dma_timeout=nvme_dma_timeout, nvme_block_read=nvme_block_read)),
            "invalid successful execution record")
    raw = [regular_bytes(out / name, MAX_LOG_BYTES if i < 2 else MAX_QMP_BYTES) for i, name in enumerate(LOGS)]
    refs = [reference(name, data) for name, data in zip(LOGS, raw)]
    control = regular_bytes(out / CONTROL_FILE, 1) if nvme_dma_revoke or nvme_dma_timeout else b""
    if nvme_dma_revoke or nvme_dma_timeout:
        refs.append(reference(CONTROL_FILE, control))
    snapshots = {}
    for arguments in snapshot_requests(case, serial=raw[0], **options):
        name, size = arguments["filename"], arguments["size"]
        snapshots[name] = regular_bytes(out / name, size)
        refs.append(reference(name, snapshots[name]))
    if case == "blocked":
        require(not os.path.lexists(out / VTD_TABLES_FILE), "blocked case retained an unexpected VT-d table snapshot")
    if case == "absent" and not nvme_namespace:
        for arguments in snapshot_requests("present", **options):
            require(not os.path.lexists(out / arguments["filename"]), "unexpected QMP register snapshot")
    require(canonical(result["logs"]) == canonical(refs),
            "PCI packet raw log hashes differ")
    measured = observations(case, *raw, nvme_snapshot=snapshots.get(SNAPSHOT_FILE),
                            admin_snapshot=snapshots.get(ADMIN_SNAPSHOT_FILE),
                            vtd_state=snapshots.get(VTD_STATE_FILE), vtd_tables=snapshots.get(VTD_TABLES_FILE),
                            dma_snapshots={name: snapshots[name] for name in (BLOCK_READ_LOGS if nvme_block_read else DMA_TEST_LOGS)}
                            if nvme_dma_test or nvme_namespace or nvme_block_read else None,
                            revoke_snapshots=snapshots if nvme_dma_revoke or nvme_dma_timeout else None, control=control, **options)
    require(canonical(result["observations"]) == canonical(measured), "PCI packet observations differ from raw captures")
    return {**expected, "status": "consistent", "observations": measured, "new_guest_execution": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--case",
                        choices=(*CASES, "blocked", *DMA_TEST_CASES, *DMA_REVOKE_CASES, *DMA_TIMEOUT_CASES, *BLOCK_READ_CASES), required=True)
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--nvme-registers", action="store_true", help="use the separate IO02 register profile")
    profile.add_argument("--nvme-admin-queues", action="store_true", help="use the IO02 admin-queue profile")
    profile.add_argument("--nvme-dma-isolation", action="store_true", help="use the IO02 VT-d setup profile")
    profile.add_argument("--nvme-dma-test", action="store_true", help="use the allowed/denied Identify DMA profile")
    profile.add_argument("--nvme-dma-revoke", action="store_true", help="use the staged retained/revoked mapping profile")
    profile.add_argument("--nvme-namespace", action="store_true", help="use the fixed namespace discovery profile")
    profile.add_argument("--nvme-dma-timeout", action="store_true", help="verify expected checkpoint timeout and retained-page cleanup")
    profile.add_argument("--nvme-block-read", action="store_true", help="use the fixed one- or four-block read profile")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--allow-qemu", action="store_true")
    mode.add_argument("--verify", action="store_true", help="check an existing packet without starting a guest")
    args = parser.parse_args()
    options = {"nvme_registers": args.nvme_registers, "nvme_admin_queues": args.nvme_admin_queues,
               "nvme_dma_isolation": args.nvme_dma_isolation, "nvme_dma_test": args.nvme_dma_test,
               "nvme_dma_revoke": args.nvme_dma_revoke, "nvme_namespace": args.nvme_namespace,
               "nvme_dma_timeout": args.nvme_dma_timeout, "nvme_block_read": args.nvme_block_read}
    try:
        result = (verify_result(args.manifest, args.out, args.case, **options)
                  if args.verify else run(args.manifest, args.out, args.case, allow_qemu=args.allow_qemu, **options))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"PCI audit rejected: {type(error).__name__}\n")
    print(f"{result['case']}: {result['status']} ({result['qualification']})")
    if result["status"] not in ("pass", "consistent"):
        process = result["execution"]
        print(f"{result['reason']} (capture {process['status']}, exit {process['returncode']})", file=sys.stderr)
    return 0 if result["status"] in ("pass", "consistent") else 1


if __name__ == "__main__":
    raise SystemExit(main())
