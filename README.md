# Tessryn

An original operating system for AI agents and distributed inference.

Tessryn is designed to let servers and qualified laptops form a cluster, execute models through native accelerator drivers, and serve models larger than any individual worker can hold. Its kernel, execution interfaces and distributed services are being designed together around memory ownership, asynchronous work and measured resource budgets.

**Status as of December 8, 2026.** The original x86-64 UEFI kernel boots in QEMU/OVMF, runs isolated user programs, and enforces a shared CPU budget across two emulated CPUs. A separate AWS CPU trial recorded two kernel boots around an independent Linux recovery, with cleanup verified. [First kernel](design/first-kernel.md) · [AWS CPU evidence](design/aws-boot-and-recovery.md#observed-cpu-qualification)

The latest storage work exercises a real command in the emulated NVMe controller. With VT-d active, the controller writes its Identify response into an authorized page. In the denied case the page stays unchanged and the IOMMU records the matching fault. The test uses a controller with no namespace attached. Block reads and writes, persistence and physical storage qualification remain open. [DMA experiment and reproduction](design/io02-nvme-dma-test.md)

On the scheduling side, both user contexts can resume after timer preemption under one shared budget. A separate one-worker workload passed 13 QEMU boots covering scheduled arrivals and cancellation. Physical timing and inference performance still require qualified hardware. [Two-CPU budget evidence](evidence/k03-smp-budget/README.md) · [Scheduled workload results](design/k03-native-arrivals.md#verified-qemu-comparison)

The proposed physical comparison of scheduling quanta 4 and 16 has completed **0 of 13 physical boots**. The next steps are to identify the machine, confirm console and recovery access, and establish a working physical runtime, capture path and calibrated clock. The [roadmap](design/roadmap.md#current-progress) tracks these gates alongside storage, runtime and boot-media work in review.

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
