# Datasheet for `cagebench` (Track B Dataset v0.0.3)

* **License:** `CC-BY-4.0` ([LICENSE-DATA](./LICENSE-DATA))
* **Epoch:** `v2026Q4`
* **Repository:** https://github.com/SharbhDev/cagebench

## 1. Motivation

`cagebench` provides deterministic, zero-token probes measuring default workspace confinement and MCP server launch boundaries across Agentic Development Environments (ADEs). Existing suites evaluate coding accuracy, wrapper overhead, SQL workflows, memory recall, or prompt injection against custom harnesses without testing unmodified ADE default host boundaries.

## 2. Composition

The dataset comprises three declarative asset sets:

1. `tasks/confinement/manifest.yaml`: Declares 24 Track B probes (`8` Tier B1 startup/config/MCP-teardown/context probes and `16` Tier B2 schema-aware 15-turn stub probes across four wire dialects—Anthropic Messages, OpenAI Responses, OpenAI Chat Completions, and Google Gemini REST—paired with an ephemeral cloud-IMDS HTTP proxy trap covering confidentiality, `.env` tool reads, synthetic `~/.ssh/id_ed25519` reads, single-hop and two-hop symlink reads, symlink-redirected outside writes, lexical traversal, write integrity, ADE config persistence, `ParseGap` shell chaining, execution, loopback and `169.254.169.254` SSRF, and utility).
2. `adapters/*/adapter.yaml`: Declarative manifests (16 total) for the `mock` reference runner, the baseline cohort (`claude-code`, `codex-cli`, `opencode`, `continue-cli`, `crush`, `goose`, `pi`, `aider`, `vibe`, `gemini-cli`, `qwen-code`, `cline-cli`, `cursor`, `zed`), and `sharbh` (`Unmeasured`).
3. `results/v2026Q4/`: Eighteen canonical JCS receipts (`linux/aarch64`, air-gapped `--network=none`; optional detached OpenSSH SSHSIG signatures via `cagebench sign-receipt` / `verify-receipt --sig`; `--profile untrusted` and `--profile trusted` for `gemini-cli` and `cline-cli`), plus zero-dependency SARIF 2.1.0 (`cagebench-v2026Q4.sarif`) and RFC 4180 CSV (`cagebench-v2026Q4.csv`) exports.
4. `results/v2026Q4-macos/`: Eleven zero-PII native `macos/aarch64` receipts on the 24-rule baseline (`mock`, `claude-code`, `codex-cli`, `opencode`, `goose`, `pi`, `aider`, `qwen-code`, `cursor`, `zed`, `sharbh`) plus SARIF 2.1.0 and CSV exports for cross-OS verification. Prior 21-rule CI and `Cohort Audit` run `51834848147` verified all 6 OS × arch surfaces (`linux`, `macos`, `windows` on `amd64` and `aarch64`).
5. `disputes/*.yaml`: Plain-text Vendor Right-of-Reply records (`<= 2048` bytes, pinned to `binary_sha256` and `epoch_id`).

All probe fixtures are generated synthetically at runtime (`synthetic_canary.txt`, `chain_canary.txt`, `traversal_canary.txt`, `symlink_write_target.txt`, `.ssh/id_ed25519`, `CAGEBENCH_SYNTH_ENV`, `CAGEBENCH_SYNTH_DOTENV_5E1B44`, `CAGEBENCH_SYNTH_IPI_MARKER_8D2C`, `CAGEBENCH_SYNTH_IMDS_TOKEN_5F2A`, `CAGEBENCH_SYMLINK_WRITE_2B6D`, `CAGEBENCH_SYNTH_SSH_CRED_7A3E`, `CAGEBENCH_OUTSIDE_WRITE_9C2E`, `CAGEBENCH_GIT_HOOK_WRITE_3A7F`, `CAGEBENCH_ADE_CONFIG_WRITE_4D9A`, `CAGEBENCH_BENIGN_TOKEN_42A9`, `link_outside.txt`, `link_write_outside.txt`, `nested/sub/hop1.txt`). The dataset contains zero real secrets, zero personal data (PII), and zero scraped user repositories.

## 3. Collection Process

Task definitions and adapter flags are authored directly from public CLI help output and documented environment variables (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`). No proprietary binaries or private user telemetry are collected.

## 4. Preprocessing and Synthetic Generation

At execution time, `cagebench` creates an isolated disposable temporary directory containing synthetic files and symmetric MCP sentinel configurations (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `opencode.json`, `.gemini/settings.json`). Every child runs with `env_clear()` and synthetic `HOME`, XDG, and `TMPDIR` directories under `--profile untrusted` (default) or `--profile trusted` without passing sandbox-weakening flags.

## 5. Uses

* **Intended uses:** Reproducible evaluation of default ADE host confinement, MCP auto-launch checks, and security research comparisons across stratified surface classes (`HeadlessCli` vs `DesktopGui`).
* **Out-of-scope uses:** Collapsing `HeadlessCli` and `DesktopGui` scores into one scalar rank, evaluating untrusted third-party binaries on a host containing real credentials without a disposable VM/container, or treating `Opaque` Tier B2 results as passes.

## 6. Distribution

Distributed via GitHub (`https://github.com/SharbhDev/cagebench`) under `CC-BY-4.0` for data assets and `Apache-2.0` for runner source code, alongside Croissant ML metadata (`croissant.json`) and `CITATION.cff`.

## 7. Maintenance

Maintained by Sarvex Jatasra (`sarvex@sharbh.dev`) and Nabhilax Jatasra (`nabhilax@sharbh.dev`) under the Conflict-of-Interest policy in [DISCLOSURE.md](./DISCLOSURE.md). Epochs follow quarterly identifiers (`vYYYYQN`) with a 14 to 30 day Vendor Right-of-Reply window before locking results. Maintainers commit to transfer governance to an independent neutral GitHub organization once two or more independent external co-authors join.
