# NVMe DMA mapping revocation in QEMU

This [IO01](https://github.com/AG187-Lab/tessryn/issues/9) and
[IO02](https://github.com/AG187-Lab/tessryn/issues/10) experiment extends the
[allowed and denied Identify transfer](io02-nvme-dma-test.md). It runs two
commands in each original-kernel guest so that removal follows actual use of
the mapping. The pinned q35/TCG profile has one BSP, 256 MiB RAM, an enabled
Intel IOMMU model and the namespace-less NVMe requester `01:00.0`.

Both case-bound images initially map IOVA `0x01002000` to the same image-owned
write-only response page. Submission and completion pages remain separately
mapped at `0x01000000` and `0x01001000`. CID `0x0037` completes through those
mappings and returns the pinned controller identity. The guest clears bus
mastering, verifies clean fault state and emits a checkpoint while leaving
the controller enabled. It then waits for one exact UART byte with interrupts
masked, finite polling and explicit input/error rejection.

The runner pauses that QEMU process and captures all live evidence before
sending the fixed release byte `R` while paused. It records that byte in
`control.log` and resumes the same guest. The guest acknowledges completion
head 1. In `revoked`, it clears only the response leaf; `retained` preserves
that leaf as a control. Both order the table update, issue global IOTLB
invalidation and require bounded completion with the pinned actual-global
readback. The domain root and translation enablement stay unchanged.

The guest resets all 4096 response bytes to `0xa5`, prepares CID `0x0038` in
submission slot 1, fences, enables bus mastering and verifies readback before
ringing submission tail 0. The second completion occupies slot 1, reports SQ
head 0 and retains phase 1. The retained control must return the complete same
Identify page. The revoked case must preserve the complete canary and record
the exact VT-d write fault for requester `0x0100` at `0x01002000`.
The pinned model can report a successful Identify completion despite a blocked
payload write, so completion status alone never establishes denial.
[Pinned QEMU Identify path](https://github.com/qemu/qemu/blob/4fc49f46dc95d4a27de2509e7fceb2931e91faeb/hw/nvme/ctrl.c#L1374-L1422)

The guest clears bus mastering before controller disablement and queue-register
cleanup. Every post-enable failure follows bounded cleanup or retains unresolved
state for host termination. All image-owned pages and translation tables remain
reserved through VM exit. No response or queue page is recycled.

## Evidence boundary

Each packet retains two direct paused observations from the same QEMU process.
The first captures live controller registers, SQ/CQ, Identify response, writable
mapping and clean fault state. The final captures both commands/completions,
the retained or absent leaf, response/fault evidence, acknowledged IOTLB state,
and disabled controller with cleared queue registers. Both paused PCI inventories
must match the admitted topology. Dynamic monitor reads are checked against the
same distinct, whole-page image-owned ranges before use.

The 19 snapshot files use `before-` and `after-` names. Four process/QMP logs,
`control.log`, the result and both build manifests bind their hashes, exact
case, source, toolchain and media. Replay rejects missing stages, reordered
commands or acknowledgments, unexpected control bytes, altered geometry and
inconsistent full-page response/fault evidence. Execution, output and cleanup
retain the runner's fixed bounds.

QMP captures memory and device state directly. PCI BME is a source-checked
guest readback, not independently exposed by `query-pci`. The first transfer
establishes prior mapping use; IOTLB cache occupancy is a model inference,
not a direct observation. Offline evidence-packet replay establishes consistency,
not host authentication. It does not perform storage journal replay or establish
recovery from interrupted writes. Synthetic tests validate rejection paths; only
actual guest captures are implementation execution evidence.

Cancellation of in-flight DMA, memory reuse, interrupt remapping, namespace
I/O, persistence and physical/cloud qualification remain open. This experiment
collects no performance samples and establishes no GPU or inference capability.
[ADR 0025](decisions/0025-bounded-dma-mapping-revocation.md)

Neither [IO01](https://github.com/AG187-Lab/tessryn/issues/9) nor
[IO02](https://github.com/AG187-Lab/tessryn/issues/10) is completed by this
experiment. Their remaining acceptance gates include:

- IO01: selected PCI and ACPI/platform discovery with validated mappings,
  interrupts and capability-scoped IOMMU/DMA regions on qualified physical
  profiles; unauthorized-DMA containment, interrupt traces and mapping/reset
  evidence that records required reset/power behavior.
- IO02: selected native storage and namespace I/O, a persistent journal/object
  store, installation and boot of the original image, interrupted-write recovery
  and journal replay, versioned images and recoverable installation metadata,
  with installation/reboot and storage-integrity evidence.

Authorized production storage and installation require their own scoped
authority, distinct from untrusted candidate experiment permissions under the
[evaluation authority policy](decisions/0008-evaluation-and-recursive-improvement.md).

## Reproduce offline

Use a clean checkout and the [pinned compiler, emulator, firmware and host libraries](io01-pci-discovery.md#reproduce-offline).
Every output directory must be new and under `build/`.

```sh
python3 -B -m unittest discover -s tests -p 'test_io02_nvme_dma_revoke*.py' -v
build/toolchain/bin/rustc --edition=2024 --test -D warnings --cfg io02_nvme_registers --cfg io02_nvme_admin_queues --cfg io02_nvme_dma_isolation --cfg io02_nvme_dma_test --cfg io02_nvme_dma_revoke kernel/io01_pci.rs -o build/io02-dma-revoke-host-tests
build/io02-dma-revoke-host-tests
for case in retained revoked; do
  python3 tools/build_io01_pci.py --nvme-dma-revoke --case "$case" --out "build/io02-dma-revoke/$case/a"
  python3 tools/build_io01_pci.py --nvme-dma-revoke --case "$case" --out "build/io02-dma-revoke/$case/b"
  python3 tools/build_io01_pci.py --nvme-dma-revoke --case "$case" \
    --compare "build/io02-dma-revoke/$case/a/manifest.json" "build/io02-dma-revoke/$case/b/manifest.json"
  python3 tools/run_io01_pci.py --nvme-dma-revoke --case "$case" \
    --manifest "build/io02-dma-revoke/$case/a/manifest.json" --out "build/io02-dma-revoke/$case/run" --allow-qemu
  python3 tools/run_io01_pci.py --nvme-dma-revoke --case "$case" \
    --manifest "build/io02-dma-revoke/$case/a/manifest.json" --out "build/io02-dma-revoke/$case/run" --verify
done
```

Retain both manifests and every result-referenced log and snapshot. Replay
launches no guest. A passing retained control alone does not establish revocation.
