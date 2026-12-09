# ADR 0027. Observe bounded control timeout after completed DMA

Date. 2026-12-08.
Status. Implementation experiment. Qualification evidence must be bound to the
exact revision and recorded in PR/result packets. Synthetic, host and build
checks alone do not establish execution qualification.

## Decision

Add a separate opt-in `--nvme-dma-timeout --case checkpoint-timeout` image and
runner profile using the initially retained mappings of the
[DMA revocation transport](0025-bounded-dma-mapping-revocation.md). Complete
Identify Controller CID `0x0037`, clear and read back bus mastering, and hold
the guest at its bounded UART checkpoint. The trusted runner pauses that process
and verifies the first transfer's live queues, response, translation tables,
faults and controller state before resuming without the release byte `R`.

Require the guest wait to expire with `revoke-uart-resume-timeout`, before
completion-head acknowledgment, mapping update, canary reset or a second command.
Run bounded cleanup that clears bus mastering before controller disablement and
clears the admin queue registers only after disablement is established. Capture
the same paused process again to verify the final controller state and preserved
queue, response and translation-table bytes. Retain an empty hashed `control.log`.

Record operation and cleanup outcomes independently. The exact accepted result
is `operation=control_timeout`,
`operation_reason=revoke-uart-resume-timeout`,
`cleanup=controller_disabled_admin_registers_cleared`, `cleanup_reason=none`,
and `dma_disposition=reserved_until_vm_exit`, with a checked guest BME readback
of zero. An unresolved cleanup preserves its own reason without overwriting the
operation outcome. No cleanup outcome authorizes page reuse.
Containment records for failed attempts retain independent operation and cleanup
reasons; unresolved cleanup reports `bme=unresolved` and still fails verification.

Only this case-bound expected-failure profile may pass the specified control
timeout with verified cleanup. A different guest error, changed outcome,
unexpected UART input, host timeout, missing snapshot or unresolved cleanup
fails verification. Ordinary profiles retain their existing guest-failure
rejection. A successful experiment result records an expected failed operation;
it does not report that the timed-out operation succeeded.

## Consequences

The first device command has already completed. This tests failure to receive a
trusted control release and the resulting cleanup; it does not establish
in-flight DMA cancellation, abort/reset recovery under a hung device or safe
memory reuse. No second command is prepared or submitted, and no mapping is
removed. Queue and response bytes are not scrubbed. Every DMA page and translation
table stays reserved until VM exit, including unresolved failure paths.

QMP independently captures controller and memory state. PCI bus-master status
remains a guest readback, and page retention is source-checked. Evidence-packet
replay checks consistency, not capture-host authentication or storage journal
recovery. Host execution, output, guest polling and process cleanup remain bounded.
The [reproduction guide](../io02-nvme-dma-timeout.md) defines the 41-file evidence
packet and required independent outcomes.

Neither [IO01](https://github.com/AG187-Lab/tessryn/issues/9) nor
[IO02](https://github.com/AG187-Lab/tessryn/issues/10) is completed. IO01 still
requires qualified physical discovery/mappings, interrupts, capability-scoped DMA
and unauthorized-DMA containment with reset/power evidence. IO02 still requires
native storage and namespace I/O, a persistent journal/object store, original-image
installation and boot, interrupted-write recovery and journal replay, versioned
images and recoverable installation metadata with integrity/reboot evidence.
Production storage and installation authority remain separate from untrusted
candidate permissions under the [evaluation authority policy](0008-evaluation-and-recursive-improvement.md).
Physical/cloud qualification and native performance measurement remain pending;
this experiment collects no performance samples and establishes no GPU or
inference capability.
