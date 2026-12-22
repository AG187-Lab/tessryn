# ADR 0029. Copy a bounded request between isolated local services

Proposed on December 22, 2026 for the single-CPU emulator experiment.

## Context

The [region service](../k02-region-service.md) can return a capability to
another program at bootstrap. An ordinary client needs a request, a terminal
result and a way to continue after its service stops. Safe buffer reuse also
requires proof that the old service can no longer touch those bytes.

## Decision

Use the [local registered channel](../k04-registered-channel.md) with a
kernel-owned ring. Reserve a completion slot on acceptance. Copy the
descriptor once from the stopped client's private mailbox and derive the
caller from its protected context. The kernel alone owns an exclusive
operation lease on the registered slice. Neither endpoint maps that slice.
Copy the scalar input and output via registers. This keeps physical addresses,
drain acknowledgments and the other endpoint's authority private.

Use one cooperative CPU with masked interrupts. The suspended supervisor
continuation owns the channel and its exclusive policy reference. Entry
ends every borrow of task storage and page tables. The trap callback can
save protected context but cannot access the suspended channel or policy.
Keep the original region and timer images separate.

Fail closed on any unexpected trap. The one admitted service fault must
match the linked invalid instruction. Stop the faulting endpoint permanently,
fence the request and deliver a peer failure with no output. Drain before
restarting under a fresh domain, private root, stack and mailbox. Retain the
old context and all baseline mappings until global teardown. A missing drain
blocks reuse. Handle page teardown using the existing fence, remove, reload
and quiesce sequence.

## Consequences

The [emulator exercise](../k04-registered-channel.md#single-cpu-service-exercise)
has fixed programs and preallocated restart capacity. An endpoint that never
traps can monopolize the CPU. General service loading, asynchronous wakeups,
cross-core ordering, device access and reusable service identities need their
own lifetime proofs. This experiment makes no change to the public ABI.
