# NVMe DMA checkpoint timeout in QEMU

Status. Intended experiment contract. Actual original-kernel captures, packet
replay and clean-revision verification are pending. Commands below describe
the opt-in profile; they are not recorded execution evidence.

This bounded [IO01](https://github.com/AG187-Lab/tessryn/issues/9) and
[IO02](https://github.com/AG187-Lab/tessryn/issues/10) experiment exercises a
control timeout in the [mapping-revocation transport](io02-nvme-dma-revocation.md).
It uses the pinned q35/TCG profile, one BSP, 256 MiB RAM, enabled Intel IOMMU
model and namespace-less NVMe requester `01:00.0`. The new case is
`--nvme-dma-timeout --case checkpoint-timeout`, with its own artifact/source
binding and the initially retained response mapping.
It remains separate from [namespace discovery](io02-nvme-namespace.md): the
builder, image guards and evidence routing reject mixed namespace/timeout
selections.
The scope decision is recorded in
[ADR 0027](decisions/0027-bounded-nvme-control-timeout.md).

The original kernel completes Identify Controller CID `0x0037` through the
three directional DMA mappings, clears and reads back PCI bus mastering,
checks controller identity and clean fault state, and waits at its UART checkpoint.
The runner pauses the same QEMU process, captures and verifies the first-stage
evidence, then resumes without writing the release byte `R`. The bounded guest
wait must expire with exactly `revoke-uart-resume-timeout`.

The timeout occurs before completion-head acknowledgment, mapping mutation,
canary reset or preparation of CID `0x0038`. No second command may be submitted.
Cleanup clears bus mastering before disabling the controller, waits within the
existing bound for disablement, then clears and checks the admin queue registers.
The runner pauses that same process again to capture the final state. Queue and
response bytes are preserved; no queue/data page is scrubbed or reused. Every
DMA page and translation table remains reserved through VM exit on every path.

## Result and evidence contract

Operation outcome, cleanup outcome and memory disposition remain separate:

| Field | Required value |
| --- | --- |
| `operation` | `control_timeout` |
| `operation_reason` | `revoke-uart-resume-timeout` |
| `cleanup` | `controller_disabled_admin_registers_cleared` |
| `cleanup_reason` | `none` |
| `dma_disposition` | `reserved_until_vm_exit` |

The terminal `TESSRYN_IO02_CONTAINMENT` record carries these exact fields and
`bme=0`; the result's `observations.nvme_dma_timeout` preserves those outcomes.
Containment records for failed attempts retain independent operation and cleanup
reasons; unresolved cleanup reports `bme=unresolved` and still fails verification.

A passing experiment verifies this exact expected operation failure and cleanup;
it does not turn the timed-out operation into a successful transfer. An unresolved
cleanup, host process timeout, different guest failure, unexpected UART byte or
ordinary profile failure cannot pass as this expected result. Ordinary profiles
continue to reject guest failures.

The first paused observation must establish the completed CID `0x0037`, pinned
Identify response, writable payload leaf, clean faults and live controller.
The final observation must retain the same SQ, CQ, response and translation-table
bytes, with no CID `0x0038`, unchanged root/translation enablement and clean faults.
It must independently show zero CC, CSTS, AQA, ASQ and ACQ. PCI BME is a checked
guest readback; QMP does not independently expose it. The retained-page lifetime
is source-checked rather than inferred from controller disablement.

Each packet uses the same 19 named `before-`/`after-` snapshots as the revocation
profile, four process/QMP logs, an empty hashed `control.log`, and `result.json`.
Two eight-file build directories bind the manifests, EFI/media bytes and notices.
The CI upload allowlist names all 41 files explicitly. Replay checks the exact
case, source, manifests, hashes, stage order, no-release control receipt and both
paused PCI inventories against the retained QMP transcript. Offline evidence
replay establishes consistency, not capture-host authentication or storage
journal recovery. Synthetic rejection tests alone do not establish guest execution.

## Reproduce offline

Use a clean checkout and the [pinned tools and Rust host libraries](io01-pci-discovery.md#reproduce-offline).
Every output directory must be new and under ignored `build/`.

```sh
python3 -B -m unittest discover -s tests -p 'test_io02_nvme_dma_timeout*.py' -v
build/toolchain/bin/rustc --edition=2024 --test -D warnings --cfg io02_nvme_registers --cfg io02_nvme_admin_queues --cfg io02_nvme_dma_isolation --cfg io02_nvme_dma_test --cfg io02_nvme_dma_revoke --cfg io02_nvme_dma_timeout kernel/io01_pci.rs -o build/io02-dma-timeout-host-tests
build/io02-dma-timeout-host-tests
python3 tools/build_io01_pci.py --nvme-dma-timeout --case checkpoint-timeout --out build/io02-dma-timeout/checkpoint-timeout/a
python3 tools/build_io01_pci.py --nvme-dma-timeout --case checkpoint-timeout --out build/io02-dma-timeout/checkpoint-timeout/b
python3 tools/build_io01_pci.py --nvme-dma-timeout --case checkpoint-timeout \
  --compare build/io02-dma-timeout/checkpoint-timeout/a/manifest.json build/io02-dma-timeout/checkpoint-timeout/b/manifest.json
python3 tools/run_io01_pci.py --nvme-dma-timeout --case checkpoint-timeout \
  --manifest build/io02-dma-timeout/checkpoint-timeout/a/manifest.json --out build/io02-dma-timeout/checkpoint-timeout/run --allow-qemu
python3 tools/run_io01_pci.py --nvme-dma-timeout --case checkpoint-timeout \
  --manifest build/io02-dma-timeout/checkpoint-timeout/a/manifest.json --out build/io02-dma-timeout/checkpoint-timeout/run --verify
```

Retain both manifests and every result-referenced file. Verification launches
no guest. Actual captures and replay must pass at the final clean revision before
this intended contract is described as an observed implementation result.

## Remaining gates

The first DMA command has completed before this timeout. The experiment tests
no in-flight DMA cancellation, hung-device recovery, page reuse or new mapping
revocation. It creates no I/O queues and performs no namespace data I/O.

IO01 still requires selected PCI and ACPI/platform discovery with validated
mappings, interrupts and capability-scoped DMA regions on qualified physical
profiles, with unauthorized-DMA containment and mapping/reset evidence recording
required reset/power behavior. IO02 still requires selected native storage,
a persistent journal/object store, original-image installation and boot,
interrupted-write recovery and journal replay, versioned images and recoverable
installation metadata, with integrity and installation/reboot evidence.
Production storage and installation authority remain distinct from untrusted
candidate permissions under the [evaluation authority policy](decisions/0008-evaluation-and-recursive-improvement.md).
Neither issue is completed by this experiment.

Physical/cloud qualification, GPU and inference capability remain open. The
[native performance measurement gate](inference-performance.md) is pending;
this experiment collects no performance samples.
