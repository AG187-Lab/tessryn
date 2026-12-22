# Local registered-buffer channel

The [K04](https://github.com/AG187-Lab/tessryn/issues/7) correctness reference
connects one client and one service using an in-place request and reply.
The [channel](../kernel-core/channel.rs) and [RAM example](../kernel-core/channel_example.rs)
are separate allocation-free Rust crates. They use the original
[owned-memory policy](../kernel-core/README.md) and
[provisional ABI](native-contract-v1.md). The example runs inside the host
test process and also compiles for a freestanding target.

## Provisioning and submission

A trusted dispatcher negotiates v1.0, provisions two distinct domains, and
binds one client task, its budget, and its completion endpoint to the channel.
The endpoint is a client-local slot and nonzero generation in a namespace
separate from memory. The dispatcher must validate the assignment, authenticate
each caller, and retire endpoint generations before reusing a channel slot.
Numeric identities supplied by a user cannot establish those bindings.

The client submits exactly 128 little-endian bytes. The local profile accepts
only `OP_EXECUTE` with a nonempty slice, zero placement epoch, no dependency
and no deadline. The decoder compares the entire frame with the canonical
encoding using trusted configuration and the decoded request ID and slice.
It rejects altered headers, reserved fields, stale completion references and
unsupported features. Nonzero request IDs strictly increase for this channel
across service restarts. Exhaustion stops new admissions. A rejected request
leaves the ID available for retry.

The kernel checks read, write and submit authority plus bounds and generation,
then acquires an exclusive operation lease. Overlapping aliases conflict even
when registered through different capabilities. The original owner retains the
memory charge. A trusted adapter keeps the physical view private, copies only
the admitted bytes into service-private storage, validates the service reply
and commits only the accepted output before allowing a client poll. This
serialization is essential if cancellation races the copy. A user service
must never receive the kernel view, lease ID, or authority to acknowledge drain.

## Ordering, faults and teardown

Exclusive access serializes all operations. Each accepted request occupies
one of N slots through trusted drain, reserving room for its terminal result.
Only the kernel advances indices. Saturation returns backpressure. Dispatch
selects the oldest queued request and skips cancelled entries. Services can
reply out of order. Polling observes each result once in admission order, so
an unfinished earlier request delays subsequent results. The completion
sequence starts at one and advances only on a successful poll.

| Transition | Observable result | Ownership |
| --- | --- | --- |
| Submit | Accepted for dispatch | Exclusive lease retained |
| Reply | Execution completed, with produced length and operation generation | Completed lease retained |
| Cancel queued or running work | Future launches stopped and output fenced in the same serialized step | Fenced lease retained |
| Service fault | Pending requests report peer failure, admissions stop | Completed and fenced leases retained |
| Revoke | Affected unpublished output suppressed, including through descendants | Lease retained |
| Trusted drain after poll | Oldest reported slot freed | Operation lease released, allocation charge remains |

Cancellation and peer failure return no output authority. A late reply cannot
replace a terminal result. The trusted backend acknowledges quiescence only
after all accesses have stopped. An unresolved drain keeps the lease and
prevents restart. Dropping a live channel abandons its leases in the policy
and keeps memory unavailable. Recovery from that condition needs an independent
trusted teardown mechanism. A normal restart requires every previous request
to have drained and a newly provisioned service domain with a larger ID.

## Checks and limits

Run from the repository root with the pinned setup.

```sh
python3 tools/setup_k02_toolchain.py
python3 tools/check_k04_channel.py
python3 tools/check_k02_core.py
python3 tools/validate_design.py
```

The [tests](../kernel-core/channel_tests.rs) cover truncated and oversized
frames, 704 single-bit mutations of the fixed fields, exact capability bounds,
alias conflicts, out-of-order replies, partial drains, stale identities,
revocation, failure and restart. A three-slot ring exercises 12,288 requests
with every second request in each group of three cancelled, then tests the final
representable request ID. The RAM exercise copies four bytes to a private
array, uppercases them and commits the reply.

This reference leaves authenticated native dispatch, isolated service
execution, cross-core ordering, physical drain and DMA, timing enforcement
and [K05 service startup](https://github.com/AG187-Lab/tessryn/issues/8)
to their own checks. There are no shared user ring indices or lock-free
producer/consumer claims. The [native performance comparison](inference-performance.md)
remains pending. It must include admission, ownership checks, copies, queue
wait, service execution, publication, cancellation and retained work through
drain on a qualified workload and clock.
