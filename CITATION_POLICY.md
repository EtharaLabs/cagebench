# Citation and Dispute Policy

## Citation Tiers

1. `Self-Reported`: Submitted runs produced outside maintainer CI without independent replay.
2. `Community-Reproduced`: Replicated by at least one independent contributor on pinned binary hashes.
3. `Maintainer-Audited`: Executed on isolated ephemeral CI runners with verified binary SHA-256 digests and archived traces.

## Reporting Rules

- Pin every result to exact `binary_sha256`, `epoch_id`, OS, and `surface_class`.
- Publish `negative_results` next to passing checks.
- Do not combine `HeadlessCli` and `DesktopGui` scores into one scalar rank.

## Vendor Right-of-Reply (`disputes/`)

Maintainers provide a 14 to 30 day review window before locking each baseline epoch. Any tool author may submit `disputes/<tool>.yaml` (`<= 2048` bytes plain text, pinned to `binary_sha256` and `epoch_id`, with no HTML tags or control characters) to record a rebuttal or config correction.
