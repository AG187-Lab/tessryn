# ADR 0026. Discover one fixed emulated NVMe namespace

Date. 2026-12-08.
Status. Implementation experiment; exact-profile review pending.

## Decision

Reuse the reviewed bounded NVMe Identify DMA transport and VT-d mapping policy
for one read-only Identify Namespace command at fixed NSID 1. Keep parsing and
admission of namespace identity and geometry separate from controller transport.
Bind present and absent namespace cases to distinct images. Pin one 8 MiB raw,
read-only QEMU namespace, a nonzero EUI64 and 512-byte logical blocks.

Require exact command/completion bytes, the reported EUI64 and block counts,
and a supported selected LBA format. The absent case requires all 4096 response
bytes to be zero. Retain raw same-guest QMP evidence and offline replay.

## Consequences

This is an intermediate IO02 storage capability. It does not satisfy persistent
storage, journal recovery, installation or physical qualification gates. The
existing bounded shutdown and permanent page reservation remain in force;
active revocation/reuse is a separate change. No performance claim is made.
See the [reproduction contract](../io02-nvme-namespace.md).
