# 0031: Compare single and batch JWE performance under bounded interference

Status: Accepted

## Context

Single-token and batch decryption pay different coordination costs.
Absolute latency varies between machines, so the comparison needs both
latency limits and paired measurements under comparable load.

## Decision

Compare 1.0.0 with the current implementation on two compact JWE workloads.
A page contains 100 tokens of 1,299 bytes with 579-byte JSON objects. The
single-token workload opens a 299-byte token to a 32-byte binary. Each side
uses the same input recipe. The page compares ordered independent opens with
one `decrypt_many/2` call. The single workload compares one open on each side.

Use 24 paired A/B/A/B/A/B rounds. Each sample set uses 30 warmups and a
median of 15 pages or 2,000 single opens. For each round, divide the median
of its current sample sets by the median of its baseline sample sets.

Admit a round only when each sample set passes its host interference limits.
Subtract the measured BEAM process tree's CPU from host user, nice, system,
IRQ and softirq ticks, counting guest CPU once. With C logical CPUs and K
elapsed host ticks, allow e = 100 × 4 × C / K percentage points for counter
resolution. Require steal at most 5 + e percent and foreign CPU between
−e and 10 + e percent. A zero-tick span is unmeasured.

The admitted absolute medians must be at most 4,200 microseconds per page
and 140 microseconds per single open, each over at least five rounds. Median
paired ratios must be at most 1.00 per page and 3.2 per single open, each
over at least 20 complete rounds. Insufficient measurements fail the gate.

## Consequences

The absolute limits bound common workloads. The pairs reduce the influence of
machine speed on the change measurement. Local custody uses one serial
holder per handle. Additional holders multiply resident key copies, so the
design uses indexed batch delivery to amortize custody calls.

[ADR 0033](0033-jwe-guard-and-heir-notices.md) defines the separate near-cap
teardown bound. [ADR 0044](0044-qualify-hex-release-archives.md) defines the
archive qualification boundary.
