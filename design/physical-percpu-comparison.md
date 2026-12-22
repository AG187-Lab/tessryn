# Physical per-CPU scheduling comparison

The physical trial awaits an admitted machine, a native workload port and
owner-reviewed evidence. The first comparison measures one protected CPL3
worker on an application processor (AP) and one bootstrap processor (BSP)
coordinating offers, cancellation and accounting. The original kernel runs
the experiment. This is a CPU scheduling workload with synthetic work units.
Inference performance requires the separate
[inference performance contract](inference-performance.md).

The [scheduled-arrival replay](scheduled-arrival-replay.md) supplies the
fixed offers and the logical policy reference. The [two-CPU timer
fixture](k03-smp-budget.md) supplies the QEMU reference for authenticated
local timer traps and protected retirement. The paired QEMU workload uses
10 ms per offered tick, 80/320 ms hard grants for quanta 4/16 and nominal
20/80 ms timer targets. The physical plan preserves those durations in
physical time and 64,000 CPL3 iterations per work unit. Derive the timer
count from the admitted platform calibration. Record the actual grants and
timer settings on each boot so the comparison can distinguish configured
values from delivered slices.

## Physical admission and portability

Complete the [physical laboratory intake](hardware-intake.md) for the exact
delivered x86-64 machine. Keep this CPU-only admission separate from the
broader [G01 platform qualification](platform-qualification.md). Establish
the authorized UEFI boot route, firmware
policy, console, disk-free fallback and independent reset and recovery.
Retain the exact CPU, board, firmware and microcode identities, enabled
processor topology, power and frequency policy, and any applicable access
window and spending bound. Confirm that the route preserves recoverability
after a kernel halt.

The kernel owner supplies and reviews the physical port. The port needs
explicit admission of the platform's ACPI topology, interrupt-controller
resources and firmware memory ranges. The QEMU fixture assumes two enabled
legacy xAPIC CPUs, a fixed HPET profile and a fixed I/O APIC layout. A
physical port must prove its chosen BSP and AP, private stacks and address
spaces, and interrupt ownership and routing on the delivered configuration.
Keep the CPL3 frame, generation, source, EOI and protected-retirement checks
on the path that releases a lease. [Intel SDM, Volume 3A, APIC chapter](https://cdrdv2-public.intel.com/812386/253668-sdm-vol-3a.pdf).

Use one image for both arms. The port needs a bounded selector for the
scenario and quantum that the kernel validates and the capture binds to the
image and registration. A reviewed UEFI load option or an equivalent
boot-media input can replace the emulator's `fw_cfg` selector.
Confirm that the selected route works on the exact firmware and that the
operator can restore its original settings.
[UEFI Boot Manager and Load Options](https://uefi.org/specs/UEFI/2.10_A/03_Boot_Manager.html#load-options).

Admit a common monotonic clock for the BSP and AP. Record its identity, raw
unit, period or conversion ratio, resolution, calibration window, cross-core
ordering bound and drift allowance over the boot. Validate the absolute time
unit against an independent reference. Calibrate the selected
LAPIC mode and divider against that clock and use the resulting conversion
and error bound when programming and interpreting timers. The physical
expiry bracket must come from that calibration and the observed arm
interval. Preserve both bracket endpoints and the raw counter values.
Clock regression, missing calibration or an unbounded uncertainty leaves
that attempt rejected.

Qualify a complete capture path, such as a platform-owned serial channel,
and a versioned terminal marker observable after protected retirement.
Budget console drain and recovery separately from the guest measurement
window. The capture must retain all records through the terminal marker.
Exercise the independent reset and known-good RAM-only recovery route before
the workload trial.

## Registration and boot order

The [registration template](../planning/physical-percpu-comparison.json)
starts with an unresolved target, runtime and prerequisites. Fill a private
copy using the public profile label of the owned or borrowed x86-64 lab
machine. Bind the runtime source revision, UEFI selector type and image
SHA-256. Provide distinct relative file references and SHA-256 digests
for owner approval, platform admission, recovery rehearsal, native
preflight and clock calibration. Keep the evidence files beside that
private registration or in its subdirectories.

```sh
python3 tools/prepare_physical_percpu_comparison.py
python3 tools/prepare_physical_percpu_comparison.py \
  --registration build/physical-percpu/reviewed-registration.json \
  --out build/physical-percpu/prepared.json --require-complete
```

The preparation tool emits the frozen workload and order, a status of
`blocked` or `registration-complete`, and a list of missing inputs.
`--require-complete` requires a complete record with matching local
file digests. `measurement_authorized` is always `false`. Before launch,
the operator and owners must independently review the evidence and
authorize the exact machine, image, procedure and access window through
the lab procedure.

For the execution preregistration, freeze the reviewed intake registration,
source revision, boot image and per-boot selector hashes, toolchain, firmware and platform
identities, and the verifier. Retain the workload and CPL3 payload hashes,
offered-tick conversion, timer programming rule, measurement limits, capture
and recovery deadlines, and exclusion and abort rules. Fix CPU placement,
power policy and a temperature and cooldown window across arms. Leave an
external wall-clock reserve for boot, run, console drain and independent
recovery. Tie the execution registration hash to each boot receipt.

Arm A selects quantum 4 and arm B selects quantum 16. The directed quantum-4
boot runs first and demonstrates queued cancellation, a cancellation observed
during a live slice, authenticated retirement and terminal drain. Its samples
stay separate from the paired comparison. Every letter in the table is a
fresh boot. Each adjacent pair runs both arms with identical offers and work.
Using ABBA in each scenario preserves the historical QEMU boot order and
gives each arm the same boot-position assignment across scenarios.

| Scenario | Offers | Scheduled cancellations | Boot order |
| --- | ---: | ---: | --- |
| Steady | 8 | 0 | A B · B A |
| Burst | 12 | 4 | A B · B A |
| Overload | 30 | 4 | A B · B A |

Capture from before boot through terminal status. Verify the actual selector,
machine and image for each attempt. Preserve failures, timeouts, missing
records and aborted attempts in the registered sequence. Abort on an
out-of-bounds clock, thermal or power state, wrong interrupt or lease
identity, hard-grant overrun, unexplained charge, missing trace, or timeout.
Use the independent recovery route and stop the campaign if recovery fails.
Changes to platform conditions, calibration policy, image or work
require a fresh registration. At the end, detach trial media, restore the
known-good boot route and record a fresh recovery boot and the cleanup
disposition.

## Campaign media preparation

The campaign media tool prepares an offline bundle from a reviewed QEMU UEFI
selector probe packet. Obtain the expected SHA-256 of that packet's original
registration from the independent review record and set
`PROBE_REGISTRATION_SHA256` to that value. Supply the same external digest
when creating and verifying the bundle.

```sh
python3 tools/percpu_workload_media.py \
  --probe build/k03-workload-media-proof \
  --registration-sha256 "$PROBE_REGISTRATION_SHA256" \
  --out build/physical-percpu/media
python3 tools/percpu_workload_media.py \
  --verify build/physical-percpu/media \
  --registration-sha256 "$PROBE_REGISTRATION_SHA256"
```

Use a fresh output directory. The bundle preserves `probe-registration.json`
and the probe's EFI executable. It constructs exactly seven ISO selections
through `k01_media`, covering directed 4 and steady, burst and overload at
both 4 and 16. Every ISO contains the same EFI bytes and its selected two-byte
configuration. `manifest.json` binds all 13 scheduled boot slots to their
ISO and selector hashes, including each repeated selection in the ABBA
order. Verification reads and checks the retained bundle offline.

The external registration digest binds the expected prior packet.
Recomputing hashes within the bundle checks consistency, while the
independent review record supplies the expected input identity. The input
probe uses `k01_emulator`, so the bundle always records
`physical_qualified: false` and `measurement_authorized: false`.
Media preparation is complete when the bundle verifies. Physical execution
still requires the admitted physical build, qualified clock and capture
path, and the separate lab approval described above.

## Offline capture intake

The selected ISO and a retained console transcript need a per-attempt binding.
Use `tools/percpu_workload_capture.py` to retain the exact raw bytes with the
campaign slot, selected ISO digest, selector, image, source and workload hashes.
Obtain the selected ISO digest from the verified manifest and compare it with
the file actually supplied to the boot route. Keep the independently reviewed
probe registration digest as the external input anchor.

For example, slot 2 selects `steady-4`. After a QEMU rehearsal capture has
finished and its raw console file has closed:

```sh
python3 tools/percpu_workload_capture.py \
  --media build/physical-percpu/media \
  --registration-sha256 "$PROBE_REGISTRATION_SHA256" \
  --slot 2 --selected-iso-sha256 "$SELECTED_ISO_SHA256" \
  --capture build/rehearsal/steady-4-com1.log \
  --origin qemu_rehearsal --outcome completed \
  --out build/physical-percpu/slot-02-attempt-01
python3 tools/percpu_workload_capture.py \
  --verify build/physical-percpu/slot-02-attempt-01 \
  --media build/physical-percpu/media \
  --registration-sha256 "$PROBE_REGISTRATION_SHA256"
```

Choose a fresh output directory for every attempt, including repeated ABBA
selections. Keep all attempts in the operator's registered sequence; this
single-attempt tool neither enforces campaign order nor authorizes retries.
Use the actual declared outcome (`completed`, `failed`, `timeout` or `aborted`)
and retain empty or partial captures for unsuccessful attempts. A declared
completed transcript must contain one boot entry, the expected workload
selector and a complete terminal workload marker. A malformed completed
transcript is retained with rejected observations and a nonzero exit status.
An incorrectly selected ISO is also retained with its declared digest and a
rejected media binding. Keep each packet and the `receipt_sha256` printed by
the command; do not replace it with a later success.

Intake verifies file consistency and transcript structure. It does not replay
the scheduler, authenticate capture origin, measure physical time or establish
that a boot was fresh. `fixture`, `qemu_rehearsal` and `physical_operator` are
explicit operator-supplied origin labels. Every receipt retains
`capture_authentication: unverified_offline`, `physical_qualified: false` and
`measurement_authorized: false`. The QEMU selector probe's full workload replay
remains separate from these structural observations.

No exact physical machine is admitted in the checked-in registration: its
target, runtime and prerequisites remain unresolved. The retained campaign EFI
uses `k01_emulator`; the SMP build requires that profile, and generic physical
deployment grants no UART I/O. Selecting an ISO through firmware KVM therefore
does not establish a byte-complete COM1 capture route. Before a physical run,
admit the physical workload port, exact console transport and host recording
procedure; rehearse capture from before boot through terminal drain, then
independent reset and known-good recovery. Bind each physical attempt to the
separately approved execution registration and machine evidence through the
lab procedure. A `physical_operator` intake label cannot satisfy those gates.

## Audit the collected campaign

Record every retained attempt in `campaign-index.json`, in the operator's
declared collection order. Pin the canonical media manifest hash and each
receipt hash. Packet paths are relative to the index directory.

```json
{
  "format": "tessryn-percpu-campaign-index/v1",
  "canonical_manifest_sha256": "<reviewed canonical media manifest SHA-256>",
  "attempts": [
    {"packet": "attempt-001", "receipt_sha256": "<retained receipt SHA-256>"}
  ]
}
```

```sh
python3 tools/percpu_campaign_audit.py \
  --bundle build/physical-percpu/media \
  --registration-sha256 "$PROBE_REGISTRATION_SHA256" \
  --index build/physical-percpu/campaign-index.json \
  --out build/physical-percpu/campaign-audit.json
```

Choose a new report file outside the media bundle and every indexed
capture packet. These directories have fixed file inventories. Omit
`--out` to print the report to standard output.

The auditor verifies the media bundle and each retained capture receipt.
It reports missing boot slots, failed or retried attempts, reused receipts
or nonempty captures, mixed declared origins and departures from the frozen
boot order. Every declared attempt stays in the report, including failed
attempts followed by a retry. Changed bytes, a foreign campaign, or a
malformed index reject the audit.

These checks cover the attempts declared in the index. The auditor cannot
detect an actual attempt that the operator omitted, establish a complete
capture history, or prove that a capture came from a fresh boot.

Exit code 0 means that one completed, structurally consistent, distinct
capture occupies each of the 13 slots in order. Exit code 1 requires review
of the collection report. Exit code 2 rejects the inputs. Reused bytes are
a reason to review their origin and freshness. The audit retains the
operator's origin labels and leaves physical qualification and measurement
authorization false. Trusted runtime replay, physical clock admission and
independent machine evidence remain separate acceptance gates.

## Evidence and decision boundary

Retain per-boot raw traces and receipts with the registration and artifact
hashes, capture outcome, clock checks and calibration uncertainty. Report
offer due time, controller observation, readiness and selection separately.
Keep selection, pre-entry, countdown arm, interrupt capture, EOI, protected
retirement and BSP reconciliation as distinct endpoints. Carry the clock
uncertainty into each reported interval. Preserve per-job outcome and
progress, task and lease generations, actual grants and the charge through
trusted retirement. Retain scheduled, observed and terminal cancellation
dispositions. For a running cancellation, keep the observation-to-retirement
interval and the separate controller reconciliation interval.

Retain observed idle and controller work alongside the worker's accounted
time. Count each charged interval once. Report instrumentation controls
alongside the results and retain the original intervals. Report per-boot
results and paired differences by scenario, including misses and censored
outcomes under the registered rules. Keep the original evidence private
until reviewed. Publish the reviewed scope, hashes, uncertainty, failures
and recovery outcome with account and machine identifiers redacted as in the
[hardware intake procedure](hardware-intake.md#ready-runbook-once-a-machine-and-access-are-authorized).

The physical CPU comparison can establish measurements for the admitted
machine and this workload. Choosing an inference quantum remains pending a
preregistered, representative inference comparison with numerical quality,
absolute latency and goodput SLOs, resource limits, acceptable regression
margins and sufficient independent runs. That later comparison can
randomize balanced ABBA and BAAB blocks within each scenario. Apply the
[evaluation evidence requirements](evaluation-evidence.md#preregister-before-execution).
