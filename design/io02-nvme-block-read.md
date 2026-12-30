# Fixed one- and four-block NVMe reads in QEMU

This bounded [IO02](https://github.com/AG187-Lab/tessryn/issues/10) experiment
builds on [namespace discovery](io02-nvme-namespace.md) and
[post-completion mapping revocation](io02-nvme-dma-revocation.md).
The original kernel admits the same fixed NSID 1, EUI64 `0x54535352594e0001`,
8 MiB capacity and 512-byte format, then issues one NVM Read command.
It creates exactly one two-entry I/O completion queue and submission queue,
with queue ID 1 and interrupts disabled. It submits no namespace write,
format, persistence or installation command.

## Fixed command and media contract

Each positive case and its range control share a disposable read-only raw
namespace image. The single-block pair seeds only LBA 7. The four-block pair
seeds only LBAs 16380 through 16383, the last four logical blocks. Within
each seeded sector byte `i` is `(lba * 17 + i * 29 + 0x53) & 255` for `0 ≤ i < 512`.
All other sectors are zero. The runner constructs the chosen image in private
scratch space, checks its pinned digest before launch, opens both QEMU block
layers read-only and verifies all 8 MiB unchanged afterward. No external
backing file or host device is accepted.

The guest uses four-entry admin queues. It publishes and awaits three commands
sequentially: Identify Namespace (CID `0x0037`), Create I/O CQ (`0x0038`) and
Create I/O SQ (`0x0039`). Their complete SQ/CQ entries remain available in the
final capture without queue wrap or overwrite. Namespace admission occurs
before I/O queue creation. A separate response page preserves the full Identify
response throughout the operation.

Each image submits one Read with CID `0x003a`, opcode `0x02`, NSID 1, one
page-aligned PRP1 and all other pointers and flags zero. NLB encodes the
number of blocks minus one. The entire response page initially holds `0xa5`.

| Image case | SLBA | NLB | Expected response | Raw CQ status |
| --- | ---: | ---: | --- | --- |
| `read` | 7 | 0 | 512 pattern bytes and 3584 unchanged bytes | `0x0001` |
| `out-of-range` | 16384 | 0 | 4096 unchanged bytes | `0x8101` |
| `last-four` | 16380 | 3 | 2048 ordered pattern bytes and 2048 unchanged bytes | `0x0001` |
| `cross-end` | 16381 | 3 | 4096 unchanged bytes | `0x8101` |

The four-block positive command ends exactly at the namespace boundary.
Advancing its start by one leaves three valid sectors but crosses the boundary.
The range control must reject the entire command without copying even that
valid prefix. Sector-specific patterns expose duplication or reordering.
The spare half-page makes an excess transfer observable. All cases require
the exact CID, SQID, head and phase, and zero VT-d fault state.
The pinned model checks bounds before payload mapping.
[Pinned QEMU read path](https://github.com/qemu/qemu/blob/4fc49f46dc95d4a27de2509e7fceb2931e91faeb/hw/nvme/ctrl.c#L3642-L3712)

## DMA authority and terminal outcomes

The domain maps exactly six distinct, aligned image-owned pages. None overlaps
any of the five translation-table pages, and no table page has a device mapping.

| IOVA | Page | Device access |
| --- | --- | --- |
| `0x01000000` | Admin submission queue | Read |
| `0x01001000` | Admin completion queue | Write |
| `0x01002000` | Identify Namespace response | Write |
| `0x01003000` | I/O submission queue | Read |
| `0x01004000` | I/O completion queue | Write |
| `0x01005000` | Read response | Write |

The queue initialization, PCI admission, masked interrupts, publication fences
and bounded polling retain the reviewed transport rules. No next command is
published after an unexpected completion, namespace refusal or other failure.
Every post-enable outcome attempts the reviewed stop sequence: clear bus
mastering and require exact readback, disable only a known controller state,
then clear AQA/ASQ/ACQ registers only after disabled-controller readback.
Operation outcome and cleanup outcome are recorded independently. Successful
cleanup does not authorize memory reuse. Every queue, data and table page and
the live translation domain remain reserved until VM exit on every outcome.

Each expected range error has its own manifest-bound case and is reported as a
rejected operation with verified cleanup. Ordinary unexpected guest failures
continue to reject a capture. In-flight cancellation, page retirement/reuse and
a general block service remain separate work.

The [checkpoint timeout](io02-nvme-dma-timeout.md) uses a separate image
without an attached namespace. It pauses after Identify Controller and
withholds the UART release. The block read profile instead runs to its
terminal record before the monitor captures the I/O queues and data.
The builder and runner reject mixed selections, including during replay.

## Evidence and reproduction

The runner pauses the same original guest after its terminal record. It retains
all six full pages, five translation pages, fault state, register snapshots and
both directions of the original QMP transcript. Every dynamic monitor read is
admitted against distinct image-owned ranges before use. Offline replay checks
the exact commands, completions, namespace identity/geometry, pattern or canary,
permissions, zero fault state and final disabled controller/admin registers.
Replay establishes consistency of the retained packet, not host authentication.

Use the [pinned offline setup](io01-pci-discovery.md#reproduce-offline).
Every output directory must be new and under ignored `build/`.

```sh
python3 -B -m unittest discover -s tests -p 'test_io02_nvme_block_read*.py' -v
build/toolchain/bin/rustc --edition=2024 --test -D warnings --cfg io02_nvme_registers --cfg io02_nvme_admin_queues --cfg io02_nvme_dma_isolation --cfg io02_nvme_dma_test --cfg io02_nvme_namespace --cfg io02_nvme_block_read kernel/io01_pci.rs -o build/io02-block-read-host-tests
build/io02-block-read-host-tests
build/toolchain/bin/rustc --edition=2024 --test -D warnings --cfg io02_nvme_registers --cfg io02_nvme_admin_queues --cfg io02_nvme_dma_isolation --cfg io02_nvme_dma_test --cfg io02_nvme_namespace --cfg io02_nvme_block_read --cfg io02_read_four_blocks kernel/io01_pci.rs -o build/io02-four-block-host-tests
build/io02-four-block-host-tests
for case in read out-of-range last-four cross-end; do
  python3 tools/build_io01_pci.py --nvme-block-read --case "$case" --out "build/io02-block-read/$case/a"
  python3 tools/build_io01_pci.py --nvme-block-read --case "$case" --out "build/io02-block-read/$case/b"
  python3 tools/build_io01_pci.py --nvme-block-read --case "$case" \
    --compare "build/io02-block-read/$case/a/manifest.json" "build/io02-block-read/$case/b/manifest.json"
  python3 tools/run_io01_pci.py --nvme-block-read --case "$case" \
    --manifest "build/io02-block-read/$case/a/manifest.json" --out "build/io02-block-read/$case/run" --allow-qemu
  python3 tools/run_io01_pci.py --nvme-block-read --case "$case" \
    --manifest "build/io02-block-read/$case/a/manifest.json" --out "build/io02-block-read/$case/run" --verify
done
```

The PCI workflow builds twins and captures and replays all four cases.
The original single-block artifact and the four-block artifact each have
a separate 66-file allowlist. This exact-profile experiment does not complete IO01
or IO02. Namespace writes, persistence, journal recovery, installation,
physical/cloud qualification and inference performance measurement remain
pending. No performance samples are collected.
[ADR 0028](decisions/0028-fixed-nvme-block-read.md)
