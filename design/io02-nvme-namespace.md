# Fixed NVMe namespace discovery in QEMU

This scoped [IO02](https://github.com/AG187-Lab/tessryn/issues/10) experiment
extends the [reviewed Identify transport](io02-nvme-dma-test.md) with one
Identify Namespace command. It queries fixed NSID `1`, CNS `0`, CID `0x0037`
and a single 4096-byte response through the existing three-page VT-d domain.
It creates no I/O queues and submits no namespace read, write or format command.

The present case attaches one disposable, zero-filled, read-only 8 MiB raw
namespace to the pinned QEMU controller. Its EUI64 is `0x54535352594e0001`,
logical and physical blocks are 512 bytes, and NSZE, NCAP and NUSE must each
be 16384 blocks. The original kernel verifies the identity and capacity,
rejects unsupported selected LBA formats, metadata and protection information,
and checks capacity arithmetic before reporting the geometry. The absent
case retains the controller and VT-d topology but attaches no namespace;
Identify Namespace must complete successfully with a fully zero response.
Each case is bound to a separate build manifest and image.

This profile admits only the selected namespace geometry. A separate
[block read](io02-nvme-block-read.md) exercises one 512-byte read and an
out-of-range rejection. Namespace enumeration, writes, persistent state,
journal replay and installation remain open. Capability-scoped experiment authority does not grant production
installation authority. All queue, response and translation pages stay reserved
through VM exit. Bus mastering is cleared before controller disablement, final
queue registers are checked, and interrupts remain masked. This slice does not
implement active mapping revocation or page reuse and is independent of that
work. It establishes no physical/cloud qualification or performance result.

The runner captures the same paused guest's full SQ, CQ and response pages,
translation tables, fault state, controller registers and original QMP transcript.
Replay verifies the exact command, successful completion, identity/capacity or
complete absent response, directional mappings and final disabled state.
The backing file is created inside disposable scratch space and opened read-only;
no host device or external disk image is accepted.

## Reproduce offline

Use the [pinned offline setup](io01-pci-discovery.md#reproduce-offline).
Build and capture directories must be new and under ignored `build/`.

```sh
python3 -B -m unittest discover -s tests -p 'test_io02_nvme_namespace*.py' -v
build/toolchain/bin/rustc --edition=2024 --test -D warnings kernel/io02_nvme_namespace.rs -o build/io02-namespace-parser-tests
build/io02-namespace-parser-tests
for case in present absent; do
  python3 tools/build_io01_pci.py --nvme-namespace --case "$case" --out "build/io02-namespace/$case/a"
  python3 tools/build_io01_pci.py --nvme-namespace --case "$case" --out "build/io02-namespace/$case/b"
  python3 tools/build_io01_pci.py --nvme-namespace --case "$case" \
    --compare "build/io02-namespace/$case/a/manifest.json" "build/io02-namespace/$case/b/manifest.json"
  python3 tools/run_io01_pci.py --nvme-namespace --case "$case" \
    --manifest "build/io02-namespace/$case/a/manifest.json" --out "build/io02-namespace/$case/run" --allow-qemu
  python3 tools/run_io01_pci.py --nvme-namespace --case "$case" \
    --manifest "build/io02-namespace/$case/a/manifest.json" --out "build/io02-namespace/$case/run" --verify
done
```

The PCI workflow repeats both cases and uploads an explicit evidence allowlist.
Offline replay checks retained evidence consistency; it does not authenticate
capture provenance. See [ADR 0026](decisions/0026-fixed-nvme-namespace-discovery.md)
for the scope decision. The inference performance measurement gate remains
pending: this discovery experiment collects no performance samples.
