# Development coordination

The public [Tessryn development Project](https://github.com/orgs/AG187-Lab/projects/1) coordinates work across [GitHub Issues](https://github.com/AG187-Lab/tessryn/issues). The [milestones](https://github.com/AG187-Lab/tessryn/milestones) group work into evidence gates; the [roadmap](roadmap.md) explains their exit criteria. The machine-readable [backlog](../planning/backlog.json) records logical work IDs and the initial dependency graph; the [GitHub map](../planning/github-map.json) resolves them to live resource URLs.

## Current work and acceptance evidence

The initial backlog designated G01 and G03 as prerequisite-free P0 tasks with the `phase:Now` label. That planning graph does not establish their current execution state:

- [G01: Qualify the first stable-node and native notebook platforms](https://github.com/AG187-Lab/tessryn/issues/1) remains open. [PR #52](https://github.com/AG187-Lab/tessryn/pull/52) landed its inventory tooling and [qualification packet](platform-qualification.md); exact physical records, access/artifact constraints and the initial engineering-target decision remain qualification work. Fixtures and virtual reference inventory do not replace those gates.
- [G03: Establish reproducible builds and independent evaluation tooling](https://github.com/AG187-Lab/tessryn/issues/2) is complete through [PR #51](https://github.com/AG187-Lab/tessryn/pull/51). Its [tooling foundation](build-and-evaluation.md) provides pinned builds, provenance, bounded evaluation and evidence formats; the fixture records zero performance samples. Later [runtime experiments](runtime-benchmarks.md) report separate QEMU observations.

Select an open task using its live state, prerequisites and acceptance evidence.
G01's independent physical inventory/access lane remains available; claim an
exact authorized target in the issue before collecting evidence. [G02's portable
host conformance foundation](https://github.com/AG187-Lab/tessryn/pull/54) is
merged; its wider interfaces, compatibility/runtime choices and target decisions
remain open with G01's platform dependency.

The [K01 implementation and evidence](first-kernel.md) landed through
[PR #53](https://github.com/AG187-Lab/tessryn/pull/53), and its three bounded emulator
bring-up criteria are complete in [issue #4](https://github.com/AG187-Lab/tessryn/issues/4).
The AWS CPU proof remains limited to its recorded boot/reprovisioning profile.
K01 does not complete G02's broader native-device contracts.

[K02 PR #58](https://github.com/AG187-Lab/tessryn/pull/58) merged the
[ten-case single-CPU matrix](k02-native-matrix.md), with
[clean execution evidence](../evidence/k02-native-matrix/README.md) and passing
historical slice/K01 regressions. The [resumable region service](k02-region-service.md)
now extends that baseline with reusable request dispatch and two CPL3 programs.
Its [clean evidence](../evidence/k02-region-service/README.md) records three accepted
boots, 68 actual traps, 21 service-policy host tests, 658 Python tests and passing
K01, four-probe, ten-case and guest-benchmark regressions. Arbitrary program
loading, production native services, SMP and device quiescence
remain open in [issue #5](https://github.com/AG187-Lab/tessryn/issues/5).

[K03 policy preparation](https://github.com/AG187-Lab/tessryn/pull/61) is merged.
The [single-CPU timer integration](k03-timer-preemption.md) now implements HPET
preemption and actual-time budget/deadline enforcement for the two image-bound
programs. Its [clean evidence](../evidence/k03-timer/README.md) records four accepted boots,
69 actual traps, matching 14-artifact twins, 90 focused host checks, 697 Python
tests and passing regressions. The two-CPU profiles below extend this work. Physical clock qualification and general idle/wakeup remain open. [Issue #6](https://github.com/AG187-Lab/tessryn/issues/6)
remains open and dependent on K02. The [host benchmark harness](kernel-benchmarks.md)
is merged. The separate [in-kernel benchmark experiment](native-kernel-benchmarks.md)
executes 13 fixed cases and 208 raw-counter samples under single-CPU QEMU;
[PR #63](https://github.com/AG187-Lab/tessryn/pull/63) records its implementation
and source-bound review evidence. Physical latency and inference performance remain unqualified.

The [two-CPU bootstrap](k03-smp-bootstrap.md) supplies original INIT/SIPI and
private AP supervisor state. The separate [two-CPU CPL3 profile](k03-smp-user.md)
now adds immutable private address spaces and user contexts, protected peer IPI
stops and fault containment. Its [clean evidence](../evidence/k03-smp-user/README.md)
records three accepted boots, nine twin artifacts, 755 Python tests, 26 parser
checks and all 57 earlier-profile commands. All memory stays retained.

The [two-CPU budget profile](k03-smp-budget.md) adds local timer stops and
serialized shared-domain reservations. Its [clean packet](../evidence/k03-smp-budget/README.md)
records six CPL3 timer traps, both contexts resuming, two clipped grants in the
normal case and full late charges with peer ownership retained until
reconciliation. A separate [fault case](https://github.com/AG187-Lab/tessryn/pull/75) preserves peer execution after the other CPU retires its fault and reconciles each reservation from its own receipt. The [block and wake case #88](https://github.com/AG187-Lab/tessryn/pull/88) preserves the saved context and consumed budget while redispatch is denied. A coordinator then wakes the task. Independent dispatch, general event-driven wakeup, multicore deadline admission, safe reuse and physical clocks remain open.

The [native scheduled-admission experiment](k03-native-arrivals.md) uses the
BSP as a policy coordinator and one AP as a CPL3 worker. It pairs the same
three scheduled workloads at quanta 4 and 16 with a separate cancellation
and completion test. Its replay preserves offer delay, ready-queue wait,
timer handling and exact retirement charges in QEMU virtual time. UEFI media can now select the workload at boot. The [physical comparison guide](physical-percpu-comparison.md) describes the seven media selections, 13 planned slots and offline intake for each attempt. The [collection audit](physical-percpu-comparison.md#audit-the-collected-campaign) checks declared attempts. The [phase ledger](percpu-phase-ledger.md) requires verified QEMU packets. Keep both reports outside the input directories. Physical progress remains 0/13 boots.

Storage work has progressed from [PCI discovery](io01-pci-discovery.md) through [allowed and denied DMA](io02-nvme-dma-test.md) to [mapping revocation after a completed NVMe transfer](io02-nvme-dma-revocation.md). The separate [namespace discovery profile](io02-nvme-namespace.md), merged in [PR #84](https://github.com/AG187-Lab/tessryn/pull/84), verifies one read-only 8 MiB namespace with 512-byte blocks and a zero-filled absent response. Its Linux twin-build/capture/replay evidence has a reviewed 60-file allowlist. The [checkpoint timeout](io02-nvme-dma-timeout.md) exercises controller cleanup after a completed Identify. The [read tests](io02-nvme-block-read.md) check single-block and four-block commands in separate QEMU boots, including rejection when only the last requested block lies outside the namespace. Writes, persistence, recovery and installation remain open. The [current roadmap](roadmap.md#current-progress) retains the distinct failed runtime/setup/overload attempts and the physical boot count. Successful retries do not establish their causes.

The [RAM-backed service exercise](k04-registered-channel.md#single-cpu-service-exercise)
recorded 23 traps on one emulated CPU. The kernel refused to reuse a cancelled
request’s buffer until the operation drained. After a service fault, a fresh
domain answered two queued requests in reverse order. The client observed
them in order. Teardown left all three domains with zero
user mappings and zero page charges.

[Physical hardware requirements](hardware-intake.md) are ready through
[PR #64](https://github.com/AG187-Lab/tessryn/pull/64). No server has been rented or
qualified by that work; a machine, confirmed boot/console/recovery access and a
separate spending decision are still required before a physical trial.

The [planned first-use target](roadmap.md#planned-single-node-first-use) is one model running locally on one EC2 NVIDIA GPU instance. It has no ETA and no qualified cloud GPU, native inference runtime or public SDK yet. Durable storage, checkpoints and authenticated remote APIs remain separate goals. Exact profile/access, native driver/firmware and recovery, model/tokenizer/numerical and benchmark gates remain open. AWS trials and spending remain on hold. The four-device product proof is unchanged.

Coordinate with the existing owner before overlapping kernel or evidence paths.
Independent preparation does not complete native implementation dependencies.
The [roadmap](roadmap.md) distinguishes landed foundations, observed execution and
remaining gates. The [inference performance plan](inference-performance.md)
records proposed downstream research and experiments; optimization claims require
the [benchmark contract](benchmarks.md).

Take ownership in the issue and agree on its acceptance evidence. G01's scope is
exact inventories, access/artifact constraints and engineering-target selection.
Native initialization, supported physical platforms and measured inference
require subsequent implementation evidence.

## Track execution

Every planned issue has a stable logical ID in its title and managed body, a milestone, workstream labels, priority, horizon, deliverable, acceptance checkboxes and required evidence. Native GitHub blocked-by relationships record prerequisites. Review both the relationships and the acceptance evidence before treating an issue as ready.

Use **Todo**, **In Progress** and **Done** for execution state; **P0**, **P1** and **P2** for priority; **Now**, **Next** and **Later** for planning horizon. Horizon is a planning choice and must be updated when work becomes ready. The [Project configuration](../planning/project.json) defines four views:

| View | Purpose |
| --- | --- |
| Development board | Track execution by status across all planned work |
| Ready to start | Open items labeled `phase:Now`; inspect live issue state and native dependencies, and maintain the label as work becomes ready |
| First product | Initial-product work, excluding `phase:Later` programs |
| Roadmap | Unscheduled planning view; dates follow credible qualification evidence |

Keep changes focused. Reference the issue from the pull request, attach its requested evidence and update affected design/decision records. A milestone closes when its exit gate is demonstrated, not when a calendar date arrives. No delivery dates are assigned before hardware and bring-up evidence support them.

## Reconcile planning safely

The authenticated `gh` CLI provisions and reconciles Issues, labels, milestones and native dependencies from the backlog:

```sh
python3 tools/validate_design.py
python3 tools/sync_github.py
```

The second command is a read-only dry-run. Review its planned changes before using `--apply`. The synchronizer preserves issue state, assignees, additional human labels and notes outside its managed boundaries. It does not close, reopen or delete resources. Keep human discussion outside the generated blocks and reconcile live scope/dependency changes into the backlog before merging.

See [Contributing](../CONTRIBUTING.md) for review expectations and [Governance](../GOVERNANCE.md) for decision authority.
