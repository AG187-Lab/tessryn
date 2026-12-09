# Tessryn implementation roadmap

Tessryn is an original kernel and operating system for agent execution and distributed inference. The [K01 implementation and evidence](first-kernel.md), recorded in [PR #53](https://github.com/AG187-Lab/tessryn/pull/53), cover original-kernel CPU bring-up with emulator and bounded native AWS execution evidence. The remaining gates include complete native isolation and services, physical hardware, device drivers, accelerator execution, inference and measured performance.

The implementation backlog is [planning/backlog.json](../planning/backlog.json). Logical issue keys become GitHub issue links when published. Milestones have no due dates until hardware qualification and the first accelerator bring-up establish a credible critical path.

## Milestone gates

| Key | Milestone | Exit evidence |
| --- | --- | --- |
| M0 | Platform qualification and contracts | Exact candidate hardware profiles, versioned interfaces, protocol choices and reproducible evaluation rules |
| M1 | Original kernel and native services | Own x86-64 kernel boot, isolated domains, scheduling, registered buffers and native service execution |
| M2 | Native devices and installation | Native PCI/DMA, storage, networking and installation on the selected stable nodes and notebook |
| M3 | Native CUDA execution and inference | Exact-target cubins execute on the original OS; the required CUDA Driver API subset and one inference architecture pass correctness gates |
| M4 | Native transport and cluster control | Qualified Homa, authenticated enrollment, three-node control quorum, profiling, admission and native client/task APIs |
| M5 | Four-device distributed inference product | Three stable nodes and one native-OS notebook execute resident shards; independent prefill/decode handoff, failure behavior, isolation and measured service results |
| M6 | Cloud and geographic operation | Named cloud profiles separately qualify boot, transport and accelerator execution; regional placement has measured end-to-end evidence |
| M7 | Bounded recursive software improvement | Candidate generation and promotion operate under independent evaluation and recovery authority |
| M8 | AArch64 and native Apple M5 | Original core and platform bring-up, independent Apple GPU execution and qualified inference/transport |
| M9 | Additional backend and compatibility programs | Individually qualified direct peer DMA, broader CUDA compatibility and an optional AMD GPU backend |

## Current progress

December 8, 2026. The latest implementation on the main branch is [PR #80](https://github.com/AG187-Lab/tessryn/pull/80), merged December 2. The table records the evidence available at that revision.

| Work | What has run | Remaining gate |
| --- | --- | --- |
| G01 / G02 | Inventory tooling, recovery requirements and portable interface conformance are merged. [Hardware intake](hardware-intake.md) · [Conformance evidence](../evidence/g02-conformance/README.md) | Record the exact server and notebook, firmware, access and recovery options. Select the first engineering profiles and finish the wider interface contracts. [G01](https://github.com/AG187-Lab/tessryn/issues/1) · [G02](https://github.com/AG187-Lab/tessryn/issues/3) |
| G03 / K01 | Reproducible tooling and original x86-64 UEFI CPU bring-up met their bounded acceptance criteria. QEMU covers exceptions, panic and reset. A separate AWS trial recorded two original-kernel CPU boots around independent Linux recovery. [G03 closure](https://github.com/AG187-Lab/tessryn/issues/2) · [K01 closure](https://github.com/AG187-Lab/tessryn/issues/4) · [AWS evidence](aws-boot-and-recovery.md#observed-cpu-qualification) | The physical server and notebook still need their own boot and device qualification. |
| K02 | Ten single-CPU protection cases passed. Two resumable programs also exercised read-only sharing, revocation and erased-page reuse in three boots. [Isolation matrix](../evidence/k02-native-matrix/README.md) · [Region service](../evidence/k02-region-service/README.md) | Arbitrary program loading, production service isolation and safe cross-core and device quiescence remain open. [K02](https://github.com/AG187-Lab/tessryn/issues/5) |
| K03 | Two emulated CPUs ran isolated user contexts with local timer preemption under one shared budget. Separately, a coordinator and one user-mode worker passed 13 QEMU boots. The 12 comparison boots handled 200 offers and 32 scheduled cancellations. [Shared budget](k03-smp-budget.md) · [Workload results](k03-native-arrivals.md#verified-qemu-comparison) | Independent dispatch, general blocking and wakeup, reusable cross-core quiescence and physical clock qualification. [K03](https://github.com/AG187-Lab/tessryn/issues/6) |
| IO01 / IO02 | The kernel discovers the emulated PCI controller, reads NVMe registers and sets up admin queues. With VT-d active it submits Identify Controller and verifies both an authorized DMA response and a denied write with an unchanged page and matching fault. [PCI discovery](io01-pci-discovery.md) · [Admin queues](io02-nvme-admin-queues.md) · [DMA experiment](io02-nvme-dma-test.md) | The merged profile has no namespace. Block I/O, persistence and recovery, installation, and physical device qualification are open. [IO01](https://github.com/AG187-Lab/tessryn/issues/9) · [IO02](https://github.com/AG187-Lab/tessryn/issues/10) |
| Performance | The kernel benchmark recorded 208 raw counter samples across 13 fixed cases. Later captures measured timer handling and two-CPU contention under QEMU. [Guest benchmarks](native-kernel-benchmarks.md) · [Runtime observations](../evidence/runtime-benchmarks/README.md) | A physical latency or inference claim requires a qualified clock and machine, a registered workload and reproducible measurements. [Measurement contract](inference-performance.md) |

### Work in review and physical readiness

The pending scheduler change accounts for a faulting task while its peer retains its reservation. A separate runtime change records safe failure metadata for both repeated captures while keeping raw diagnostics private. The first runtime observation attempt on the December 2 main revision failed and a retry passed. The cause of the original failure remains unresolved. [Fault accounting #75](https://github.com/AG187-Lab/tessryn/pull/75) · [Capture diagnostics #81](https://github.com/AG187-Lab/tessryn/pull/81)

The storage follow-up tests revoking a DMA mapping after a completed transfer, with a retained mapping as the control. In-flight cancellation and safe page reuse remain separate gates. [Revocation #82](https://github.com/AG187-Lab/tessryn/pull/82)

For the physical scheduler comparison, one draft selects the workload from UEFI media and the next assigns seven media selections to 13 ordered boots. The workload has run under QEMU. **Physical boots completed: 0/13.** The blockers are an identified machine with boot-media, console and recovery access, a working physical runtime and capture path, and clock calibration. The physical campaign remains separate from the earlier AWS boot proof. [UEFI selection #78](https://github.com/AG187-Lab/tessryn/pull/78) · [Campaign #79](https://github.com/AG187-Lab/tessryn/pull/79) · [Hardware intake](hardware-intake.md)

Two changes now in review advance that work before hardware access. The storage draft identifies one read-only, 8 MiB emulated namespace with 512-byte logical blocks and checks the response when the namespace is absent. Both cases passed local QEMU capture and replay. Data reads and writes are still open. The campaign draft adds offline intake that binds console output and the operator's outcome to the assigned ISO and boot slot. The physical boot count stays at zero. [Namespace discovery #84](https://github.com/AG187-Lab/tessryn/pull/84) · [Campaign capture #79](https://github.com/AG187-Lab/tessryn/pull/79)

## First work and critical path

G01 establishes exact physical inventories, access/artifact prerequisites and initial engineering profiles. Its tooling foundation landed in [PR #52](https://github.com/AG187-Lab/tessryn/pull/52), while the qualification issue remains open. G03's [reproducible build and evaluation tooling](build-and-evaluation.md) is complete for its fixture profile. G02's provisional host conformance foundation has landed; wider target/interface decisions still depend on G01. The bounded [K01 CPU bring-up profile](first-kernel.md), recorded under [ADR 0010](decisions/0010-first-uefi-kernel.md), and independent K02/K03 policy preparation do not close those platform or contract gates. Current readiness follows live issue state, dependencies and acceptance evidence.

The [G01 qualification packet](platform-qualification.md) records conditional laboratory candidates, a bounded rental plan and reference inventory tooling. The later K01 AWS result qualifies only its observed CPU boot/recovery sequence; physical stable nodes and the notebook remain unqualified, and G02's platform dependency stays open. G01 can select evidence-backed engineering targets while native device execution and sustained-performance qualification remain later gates; it must not depend on those downstream implementations to complete.

The first product path is original kernel, native physical devices, native NVIDIA execution, native model serving, measured transport, authenticated cluster control and four-participant sharding. Work on kernel interfaces, native networking and accelerator bring-up can proceed in parallel once their dependencies are satisfied.

G01 must identify one exact wired, mains-powered notebook and record its PCIe,
ACPI, firmware, power and access prerequisites. Later advertised support and
the positive product demonstration require Tessryn to initialize that
platform and accelerator. An application running on an existing deployment
OS is reference evidence. Native device power sequencing and sustained
thermal behavior need their own implementation evidence, even when desktop
and notebook GPUs share an architecture.

## Positive product demonstration

All four participants boot Tessryn and execute resident shards of the jointly served model. Three stable nodes maintain control quorum; the notebook contributes to inference rather than serving only auxiliary work.

The chosen model's complete admitted memory demand exceeds every worker's local capacity under realistic reserves, while fitting the group with headroom. Account for weights, quantization metadata, per-layer KV or recurrent state, workspace, transfer buffers, firmware reservations and the OS. Publish physical capacity and all admission limits; arbitrary caps must not be used to imply a hardware capacity breakthrough.

Pipeline stages keep their own per-layer state during normal execution. Measure pipeline, tensor and feasible hybrid placements. Capacity enablement, single-request latency and concurrent goodput are separate outcomes.

Demonstrate prefill/decode separation with independently feasible placements. When the large model consumes the four-device pool, use a smaller checkpoint of the same supported architecture or add qualified capacity. Every destination shard must be reserved; the same memory cannot be counted twice.

## Evidence required for release

- Native boot, GPU execution and complete inference on every advertised profile.
- Four active shards, actual Homa traffic traces and complete per-node memory accounting.
- Operator tolerances, teacher-forced logit/probability checks and held-out task quality. Exact token replay is required only for matching deterministic conditions.
- Numeric service targets registered before measurement, with workload mixes, offered load, context/output limits, cache state, sample counts and sustained thermal conditions.
- Separate transport and placement comparisons on equal hardware, model precision and encryption conditions.
- Planned drain, abrupt worker loss, link degradation, cancellation and coordinator failover.
- Fencing of stale placement output and explicit client outcomes. Resume is conditional on available state and surviving or replacement capacity.
- Verified signed updates, interrupted-update behavior and recovery to a known-good image.

A correctly refused notebook placement passes a negative admission test. It does not complete the positive notebook-shard milestone. A cloud image that boots does not establish cloud accelerator support. Apple M5 and full stock CUDA ecosystem compatibility remain separate qualification programs.

## Scope and measurement discipline

The first release requires one model architecture and precision contract, one qualified NVIDIA family with exact device profiles, and selected native NIC and storage profiles. These components must execute the distributed inference path end to end.

CPU inference is internal bring-up tooling. The product demonstration requires native accelerator execution. Direct GPU/NIC DMA is an optional measured optimization; the first path can reuse pinned host buffers with explicit copies and ordering.

There is no universal one-prefill-chunk bound for end-to-end p99 latency. Admission uses measured complete paths. Additional hardware, transport and partition combinations enter the support matrix only after their gates pass.

## Related specifications

- [Native ABI](native-abi.md)
- [Distributed inference](distributed-inference.md)
- [Inference performance plan](inference-performance.md)
- [Original kernel decision](decisions/0001-original-kernel.md)
- [Language and toolchain proposal](decisions/0002-language-and-toolchain.md)
- [Worker eligibility decision](decisions/0006-worker-eligibility-and-first-demo.md)
- [Evidence and improvement decision](decisions/0008-evaluation-and-recursive-improvement.md)

