# ADR 0025. Observe DMA mapping revocation after completed device activity

Date. 2026-12-02.
Status. Implementation experiment with exact-profile review pending.

## Decision

Extend the [bounded Identify experiment](0024-bounded-nvme-dma-experiment.md)
with two commands in the same disposable QEMU guest. Complete the first
command through a writable response mapping, clear PCI bus mastering and
hold the guest at an explicit serial checkpoint. The trusted runner pauses
that process and captures its live queues, response, translation tables,
fault state and controller registers before releasing the guest.

Keep the controller enabled and the same queue pages, requester, domain and
root throughout the transition. A revoked image removes only the response
leaf; a retained control keeps it writable. Both perform a bounded global
IOTLB invalidation, reset the response to a full-page canary and publish a
second command with a distinct identifier. Enable and read back bus mastering
before ringing the second submission doorbell.

Require a completed second command in both cases. Revoked requires an absent
response leaf, exact requester/address/write fault and an unchanged canary.
Retained requires a fresh Identify response matching the entire first response
page and no fault. Pause and capture the same process again after disabling
bus mastering, disabling the controller and clearing queue registers.

## Consequences

This tests mapping removal and acknowledged invalidation after completed
emulated DMA. It does not test cancellation of in-flight DMA, page reuse,
interrupt remapping, namespace I/O or physical device isolation. Every queue,
response and table page remains reserved through VM exit, including failures.
Invalidation or checkpoint failure prevents the second command. Host execution,
logs, UART waiting and register polling remain bounded.

The first transfer establishes prior use of the mapping. Cache occupancy is
not independently observed. QMP independently captures memory and device
state; PCI bus-master status remains a guest readback. Offline replay checks
packet consistency and does not authenticate the capture host.

The [reproduction and evidence contract](../io02-nvme-dma-revocation.md) and
[evaluation authority policy](0008-evaluation-and-recursive-improvement.md)
govern this experiment. Native performance and hardware qualification gates
remain pending.
