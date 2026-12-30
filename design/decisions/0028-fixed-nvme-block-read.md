# ADR 0028. Read one fixed block from an emulated NVMe namespace

Date. 2026-12-08.
The original single-block profile landed in [#90](https://github.com/AG187-Lab/tessryn/pull/90).

## Decision

Extend fixed namespace discovery with one NVM Read through one two-entry I/O
queue pair. Pin the namespace identity, 8 MiB capacity, 512-byte format,
nonzero LBA and deterministic read-only media. Preserve the entire Identify
response and all admin commands/completions in dedicated retained pages.
Use a manifest-bound out-of-range LBA case as the actual negative control.

Map exactly six distinct image-owned DMA pages with queue/data directions.
Reuse reviewed bounded controller shutdown. Report operation and cleanup
outcomes separately while reserving all DMA pages, tables and the live domain
through VM exit. Validate exact raw queues, identity, geometry, data/canary,
faults and disabled registers using the same paused guest and offline replay.

## December 30, 2026 extension

Add two separately compiled [four-block cases](../io02-nvme-block-read.md#fixed-command-and-media-contract)
under the same six DMA mappings. The first reads the final four sectors with
one command. The second starts one sector later and must reject the entire
transfer. Varying the sector patterns checks order. Four sectors also leave
half the response page untouched as a transfer-length control. The original
single-sector cases retain their own media and evidence. No additional DMA
page, second pointer or runtime choice of range is needed.

## Consequences

This supplies one bounded native Read per boot on the pinned QEMU profile.
It adds no write, persistence, journal, installation or generalized storage
service. In-flight cancellation and safe memory reuse remain separate gates;
post-completion revocation does not establish either. It establishes no
physical/cloud or performance qualification. Ordinary installation authority
and candidate experiment authority remain separate.

The [reproduction contract](../io02-nvme-block-read.md) defines the cases and
retained evidence. Shared roadmap, backlog and tracking issues remain with
the coordinating chat.
