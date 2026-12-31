# Tessryn

An original operating system for AI agents and distributed inference.

Tessryn is designed to let servers and qualified laptops form a cluster, execute models through native accelerator drivers, and serve models larger than any individual worker can hold. Its kernel, execution interfaces and distributed services are being designed together around memory ownership, asynchronous work and measured resource budgets.

**Status as of December 30, 2026.** The original x86-64 UEFI kernel boots in QEMU/OVMF, runs isolated user programs, and enforces a shared CPU budget across two emulated CPUs. A separate AWS CPU trial recorded two kernel boots around an independent Linux recovery, with cleanup verified. [First kernel](design/first-kernel.md) · [AWS CPU evidence](design/aws-boot-and-recovery.md#observed-cpu-qualification)

In a [single-CPU QEMU test](design/k04-registered-channel.md#single-cpu-service-exercise), a fixed client and a RAM-backed service ran in separate domains. After a deliberate fault, the kernel restarted the service in a fresh domain. The replacement service answered two outstanding requests in reverse order. The client received both results in submission order.

Tessryn can revoke a controller's DMA access to a page after a completed NVMe Identify command. In QEMU, a second command writes its response when the kernel retains the mapping. Removing the mapping and invalidating the IOMMU's translation cache leaves the page unchanged and produces the expected write fault. The kernel keeps the pages reserved through shutdown. [DMA revocation experiment](design/io02-nvme-dma-revocation.md)

A [timeout test](design/io02-nvme-dma-timeout.md) withholds a control signal after Identify completes and checks controller shutdown without issuing a second command.

A separate discovery profile identifies one read-only 8 MiB emulated namespace with 512-byte logical blocks. The absent control requires a successful Identify completion with all 4096 response bytes zero. Linux CI and a 60-file evidence audit cover both cases. [Namespace discovery](design/io02-nvme-namespace.md)

The kernel can [read one or four 512-byte blocks](design/io02-nvme-block-read.md) in QEMU. It checks the final four sectors in order. A request starting or ending beyond the namespace leaves the entire response buffer untouched. Writes, persistence, installation and physical storage qualification remain open.

On two emulated CPUs, the kernel charges a faulting task for its execution and preserves the running peer's reservation until the peer stops. A [block and wake test](design/k03-smp-budget.md) resumes a task without refilling its budget. A separate one-worker workload passed 13 QEMU boots covering scheduled arrivals and cancellation. Repeated runtime captures now retain safe failure metadata. The roadmap preserves earlier failures. Physical timing and inference performance still require qualified hardware. [Fault accounting](https://github.com/AG187-Lab/tessryn/pull/75) · [Scheduled workload results](design/k03-native-arrivals.md#verified-qemu-comparison)

The UEFI selector passed eight optical-media controls in QEMU. The [campaign tool](design/physical-percpu-comparison.md#offline-capture-intake) binds console captures to their assigned ISO and boot slot. The [offline audit](design/physical-percpu-comparison.md#audit-the-collected-campaign) checks the declared boot order and retries. The [phase ledger](design/percpu-phase-ledger.md) accounts for each worker interval once in verified QEMU traces. The comparison of scheduling quanta 4 and 16 has completed **0 of 13 physical boots**. It requires an identified machine, confirmed boot and recovery access, a working physical runtime, console capture and calibrated clocks. Further AWS trials remain on hold. [Current evidence and outstanding work](design/roadmap.md#current-progress)

## Planned single-node first use

The next first-use target is one model running locally on **one EC2 NVIDIA GPU instance** through Tessryn's own runtime and drivers. The instance profile, GPU access, firmware and recovery route, native driver/API path and model remain unqualified. Durable services and remote APIs remain open. There is no ETA. AWS trials and spending remain on hold. [Prerequisites and measurement gates](design/roadmap.md#planned-single-node-first-use)

## The first product milestone

Four small machines boot Tessryn, including a wired, mains-powered laptop. Every machine executes a resident shard of one model whose admitted memory requirement exceeds every individual worker's capacity. Three stable nodes maintain control quorum. The demonstration reports capacity, single-request latency, concurrent goodput, numerical quality and failure behavior separately.

The first accelerator qualification targets x86-64 and one exact NVIDIA hardware family. Apple M5, cloud accelerator support and additional backends have separate qualification gates. A laptop doing only auxiliary work does not complete the sharding milestone.

## Start here

- [Design index](design/README.md) and [product scope](design/overview.md)
- [Architecture](design/architecture.md), [native interfaces](design/native-abi.md) and [networking](design/networking.md)
- [Native CUDA](design/native-cuda.md), [distributed inference](design/distributed-inference.md) and [memory and serving](design/memory-and-serving.md)
- [Research](design/research.md), [review findings](design/review.md) and [decisions](design/decisions/)
- [Roadmap](design/roadmap.md), [hardware qualification](design/platforms.md) and [benchmark contract](design/benchmarks.md)
- [Inference performance plan](design/inference-performance.md): proposed experiments grounded in current research, with numerical quality and measured goodput gates
- [Development board](https://github.com/orgs/AG187-Lab/projects/1), [open implementation work](https://github.com/AG187-Lab/tessryn/issues), [milestones](https://github.com/AG187-Lab/tessryn/milestones) and [development coordination](design/development.md)
- [Build and emulator fixture workflow](design/build-and-evaluation.md) and [evaluation evidence formats](design/evaluation-evidence.md)
- [First UEFI kernel, boot media and GPU Mart test path](design/first-kernel.md)
- [Headless AWS CPU boot and independent recovery](design/aws-boot-and-recovery.md)

## Contribute

Pick an unblocked issue, agree on its acceptance criteria and open a focused pull request. Architecture changes include a decision record; performance claims include reproducible measurements. [CONTRIBUTING.md](CONTRIBUTING.md) explains the workflow.

Run the repository checks with Python 3.12 or newer (tested with 3.14.6):

```sh
python3 tools/validate_design.py
python3 -m unittest discover -s tests -v
```

The machine-readable [backlog](planning/backlog.json) records scope and dependencies. GitHub Issues is the live execution tracker; changes to either must be reconciled before merging.

## Name and license

Tessryn is pronounced **TESS-rin**. The name suggests independent devices tessellating into a coherent inference system. The project landing page is live at [tessryn.si](https://tessryn.si/). [Naming and dated domain evidence](design/name.md).

New project code and documentation are licensed under [Apache-2.0](LICENSE). Third-party components, firmware, model weights and proprietary libraries retain their own terms; see [provenance policy](design/provenance.md).
