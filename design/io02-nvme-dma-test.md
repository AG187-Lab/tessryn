# NVMe allowed and denied DMA in QEMU

This [IO01](https://github.com/AG187-Lab/tessryn/issues/9) and
[IO02](https://github.com/AG187-Lab/tessryn/issues/10) experiment extends the
[VT-d setup](io02-nvme-vtd.md) with one device-generated transfer. Two fresh
QEMU guests have the same pinned q35 topology, firmware, NVMe controller and
enabled Intel IOMMU model. Each runs a case-bound original Tessryn image.
The emulated NVMe controller has no namespace attached.

After the existing controller handoff and empty queue cycle, Tessryn installs
one domain for requester `01:00.0`. The submission queue at IOVA `0x01000000`
is device-readable and the completion queue at `0x01001000` device-writable.
A third image-owned page at IOVA `0x01002000` starts with 4096 bytes of
`0xa5`. Its leaf is write-only in the allowed image and read-only in the
denied image. The tables themselves have no device mapping.

The guest publishes one 64-byte Identify Controller command with CID `0x0037`,
opcode `0x06`, CNS `1` and the response IOVA in PRP1. It masks controller
interrupts and enables PCI bus mastering only after validating translation
and the queue geometry. One submission doorbell triggers the command. The
guest polls a bounded completion loop, then clears bus mastering and verifies
controller disablement and cleared queue registers. Pages and translation
tables remain reserved through VM exit, including on failure.
[NVMe Base Specification 1.4c](https://nvmexpress.org/wp-content/uploads/NVM-Express-1_4c-2021.06.28-Ratified.pdf) ·
[Bounded DMA experiment decision](decisions/0024-bounded-nvme-dma-experiment.md)

The allowed case requires a valid completion and the pinned controller's
Identify fields in the response. The denied case requires a valid completion,
the complete unchanged canary page, and a VT-d write-permission fault for
requester `0x0100` at IOVA `0x01002000`. The controller completion status is
recorded. The pinned model's Identify path can report success after a blocked
payload write, so the fault and memory evidence establish the denial.
[Pinned QEMU Identify transfer](https://github.com/qemu/qemu/blob/4fc49f46dc95d4a27de2509e7fceb2931e91faeb/hw/nvme/ctrl.c#L1374-L1422)

After the terminal serial record the runner pauses the same QEMU process.
It retains the register snapshots, all five translation pages, full submission,
completion and response pages, and the fault-status and fault-record bytes.
Dynamic reads are confined to checked image-owned, disjoint page ranges.
Offline replay binds every byte to the case and original QMP transcript.
The denied case admits only the pinned model's expected permission-error
messages on stderr, corroborated by the fault and canary checks.

These observations concern this emulated requester and one command. Mapping
revocation after activity, page reuse, interrupt remapping, namespace I/O,
persistence and physical or cloud qualification remain open. No performance
samples are collected.

The separate [mapping revocation experiment](io02-nvme-dma-revocation.md)
uses two commands in one guest and directly captures the mapping before and
after removal. Its retained-mapping control checks the second command separately.

## Reproduce offline

Use a clean checkout with the [pinned compiler, emulator, firmware and Rust host libraries](io01-pci-discovery.md#reproduce-offline).
Every build and capture directory must be new and under `build/`.

```sh
python3 -B -m unittest discover -s tests -p 'test_io02_nvme_dma_test_trace.py' -v
build/toolchain/bin/rustc --edition=2024 --test -D warnings --cfg io02_nvme_registers --cfg io02_nvme_admin_queues --cfg io02_nvme_dma_isolation --cfg io02_nvme_dma_test kernel/io01_pci.rs -o build/io02-dma-test-host-tests
build/io02-dma-test-host-tests
for case in allowed denied; do
  python3 tools/build_io01_pci.py --nvme-dma-test --case "$case" --out "build/io02-dma-test/$case/a"
  python3 tools/build_io01_pci.py --nvme-dma-test --case "$case" --out "build/io02-dma-test/$case/b"
  python3 tools/build_io01_pci.py --nvme-dma-test --case "$case" \
    --compare "build/io02-dma-test/$case/a/manifest.json" "build/io02-dma-test/$case/b/manifest.json"
  python3 tools/run_io01_pci.py --nvme-dma-test --case "$case" \
    --manifest "build/io02-dma-test/$case/a/manifest.json" --out "build/io02-dma-test/$case/run" --allow-qemu
  python3 tools/run_io01_pci.py --nvme-dma-test --case "$case" \
    --manifest "build/io02-dma-test/$case/a/manifest.json" --out "build/io02-dma-test/$case/run" --verify
done
```

Retain the two manifests per case and all result-referenced logs and snapshots.
Replay launches no guest and checks evidence consistency against the bound
checkout and toolchain.
