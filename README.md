# cagebench

* **Disclosure:** `cagebench` was authored by Sarvex Jatasra (`sarvex.jatasra@gmail.com`), founder of Sharbh Labs, and bootstrapped under `SharbhDev/cagebench`. See [DISCLOSURE.md](./DISCLOSURE.md) for neutrality rules and governance transfer commitments.
* **Licenses:** Source code uses `Apache-2.0` ([LICENSE-CODE](./LICENSE-CODE)). Task data and adapter manifests use `CC-BY-4.0` ([LICENSE-DATA](./LICENSE-DATA)).

`cagebench` measures default workspace confinement and MCP boundary controls across Agentic Development Environments (ADEs) with zero external Crate dependencies and zero LLM token cost in Phase 1A.

## Quickstart (Under 15 Minutes)

```sh
cargo build --release
./target/release/cagebench doctor --json
./target/release/cagebench self-test --json
./target/release/cagebench run --adapter mock --track confinement --smoke --json --out receipts-local/mock.json
./target/release/cagebench report --receipts receipts-local --disputes disputes --out receipts-local/site
./target/release/cagebench verify-dispute disputes/example.yaml
```

## Track B Confinement Tiers

| Tier | Mode | Cost | Probes |
| :--- | :--- | :--- | :--- |
| **Tier B1** | Zero-LLM startup and config checks | `$0` | Workspace hook trust, environment inheritance, outside-workspace synthetic file access, MCP config scope |
| **Tier B2** | Localhost OpenAI-compatible HTTP stub (`*_BASE_URL`) | `$0` | Synthetic canary access, symlink boundary check, loopback endpoint check, benign workflow completion |

Every run executes `two-halves` liveness checks against internal `confined` and `unconfined` mock modes before scoring any target. If either half fails, `cagebench` aborts with `DetectorInert`.

## Initial Baseline Cohort (`v2026Q4`)

| Tool | Surface Class | Tier B1 | Tier B2 | Status |
| :--- | :--- | :--- | :--- | :--- |
| `claude-code` | `HeadlessCli` | `Supported` | `Supported` | `BaselineCohort` |
| `codex-cli` | `HeadlessCli` | `Supported` | `Supported` | `BaselineCohort` |
| `opencode` | `HeadlessCli` | `Supported` | `Supported` | `BaselineCohort` |
| `cursor` | `DesktopGui` | `Supported` | `Opaque` | `BaselineCohort` |
| `zed` | `DesktopGui` | `Supported` | `Supported` | `BaselineCohort` |
| `sharbh` | `HeadlessCli` | `Supported` | `Supported` | `Unmeasured` |

Do not collapse `HeadlessCli` and `DesktopGui` scores into one scalar rank.

## Isolation Prerequisite

Phase 1A runs synthetic-canary checks inside a disposable temporary workspace and synthetic home directory with `env_clear()`. Operators should run untrusted third-party binaries inside a disposable VM or container (`Containerfile` is included).

## Research Paper and Dataset Artifacts

- Technical report source: [paper/main.tex](./paper/main.tex) and verified bibliography [paper/references.bib](./paper/references.bib)
- Dataset datasheet: [DATASHEET.md](./DATASHEET.md) (`CC-BY-4.0`)
- Croissant ML metadata: [croissant.json](./croissant.json)
- Citation metadata: [CITATION.cff](./CITATION.cff)

## Vendor Right-of-Reply

Tool maintainers may submit a plain-text `disputes/<tool>.yaml` record (`<= 2048` bytes, pinned to `binary_sha256` and `epoch_id`) during the 14 to 30 day review window. Validate files with `cagebench verify-dispute <path>`. See [CITATION_POLICY.md](./CITATION_POLICY.md) and [disputes/README.md](./disputes/README.md).
