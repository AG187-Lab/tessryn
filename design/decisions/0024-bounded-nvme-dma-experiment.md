# ADR 0024. Bound the first device-generated DMA experiment

Date. 2026-12-02.
Status. Implementation experiment with exact-profile review pending.

## Decision

Use an opt-in QEMU image to issue one namespace-less Identify Controller
command from the original kernel. Admit the exact PCI requester and firmware
DMAR, and install legacy VT-d translation before enabling bus mastering. Map
only the submission, completion and response pages with per-page directions.
Bind writable and protected response-page variants to separate build cases.

Require a completed command and controller identity in the allowed case.
Require the exact VT-d requester, IOVA and write fault together with an intact
full-page canary in the denied case. Independently capture the paused model's
registers, tables and memory after clearing PCI bus mastering and disabling
the controller. Keep every page and the live domain reserved until VM exit.

## Consequences

This creates bounded DMA authority for an emulated original-kernel driver
experiment. Physical device access and hostile-candidate qualification require
their separate gates. The experiment checks a transfer and a write-permission
denial. It postpones mapping revocation, reuse and arbitrary concurrent driver
execution. Failure paths revoke bus mastering and retain memory when controller
state cannot be resolved within the fixed bound.

The [reproduction guide](../io02-nvme-dma-test.md) defines the capture contract.
The [evaluation authority policy](0008-evaluation-and-recursive-improvement.md)
continues to govern promotion, recovery and physical trials.
