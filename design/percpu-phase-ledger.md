# Per-CPU workload phase ledger

Status: offline analysis preparation. The ledger partitions already verified
native-workload observations; it adds no kernel probes or timing acceptance.
It does not qualify physical hardware or select an inference quantum.

## Inputs and verification

Use the complete retained native scheduled-arrival packet and its independently
reviewed registration digest. The ledger calls the existing full packet verifier,
which checks source/build bindings, raw logs and workload replay. A standalone
summary JSON is not an accepted CLI input. Failed or incomplete sweeps reject.
The registration pin is checked around verification. Choose a new output
file outside the packet. The writer checks each ancestor by directory
identity, including alternate spellings on case-insensitive filesystems.

```sh
python3 tools/percpu_phase_ledger.py \
  --packet build/native-arrivals \
  --registration-sha256 "$NATIVE_REGISTRATION_SHA256" \
  --out build/native-arrivals-phase-ledger.json
```

The original packet verifier requires the captured clean source checkout and
pinned toolchain environment. Historical packets cannot be relabeled as
observations from a newer ledger or kernel revision.

The physical operator capture importer and campaign collection auditor have
separate purposes. Their offline receipts do not substitute for the native
runtime replay required here. These existing native-workload packets describe
the declared QEMU profile and remain unverified as physical captures.

## Count the enclosing lease once

For each verified lease, retain its task, lease, CPU, stop vector, drain flag
and outcome. Partition the enclosing charge at these adjacent endpoints:

| Start | End | Included path |
| --- | --- | --- |
| select_start | select_done | BSP policy selection and reservation |
| select_done | arm_before | Command publication, handoff and AP preparation |
| arm_before | arm_after | Instrumented timer-arm bracket |
| arm_after | entry | Preparation up to the supervisor pre-entry sample |
| entry | trap | Remaining entry work, user work and trap capture |
| trap | retired | Stop validation, interrupt acknowledgement/drain and protected retirement |

The sum must equal the recorded elapsed lease charge exactly. The ledger does
not add the overlapping timer-expiry-to-trap uncertainty interval to that sum.
It retains timer stops, completion stops and completions that drain a pending
timer as separate populations.

After retirement, report retirement-to-receipt-observation, observation-to-
reconciliation-start and reconciliation duration separately. They do not extend
the recorded worker lease charge. BSP and AP work may overlap: adding these
intervals to worker charge is not a whole-system CPU or wall-time measurement.
Yielded tasks become ready at their prior retirement timestamp. Their later
queue-wait interval already includes receipt observation and reconciliation;
adding those observer intervals again would double-count that elapsed time.
Admission application also lacks an independent bracket.

The entry sample precedes ownership checks, context preparation, CR3 switching
and IRET. The trap sample follows assembly register/FP saves and closing-phase
publication. These are inclusive instrumented path durations, not isolated user
execution or bare interrupt delivery costs. A completion drain is not an
independently observed timer stop.

## Remaining measurement gates

Admission and cancellation policy calls have no separate begin/end brackets.
Their application cost remains unmeasured. Queuing and event-observation delay
must retain their current endpoint definitions. Timestamp/buffer observer cost,
controller CPU consumption and the residual worker interval cannot be inferred
from this partition.

Before physical collection, qualify clock ordering, cross-core uncertainty,
timestamp read-pair cost, LAPIC conversion and matched instrumentation controls.
The QEMU conversion and replay margins provide no physical calibration. Confirm
physical workload demand and actual timer-stop coverage before registering any
work scaling. The 13-boot 4/16 comparison is a pilot of two complete configurations;
independent repetitions and uncertainty belong at the boot level.

The output keeps capture authentication unverified, physical qualification false
and measurement authorization false. Inference quantum selection still requires
representative native model execution, numerical quality, registered latency and
goodput objectives, and independent runs under the
[inference performance contract](inference-performance.md). AWS remains on hold.

The native scheduled-arrival CI workflow also runs the ledger during its verified
export. Its public summary includes only ledger scope, counts, qualification
flags and the report digest. The complete report remains in the ignored build
directory; the existing public artifact allowlist is unchanged.
