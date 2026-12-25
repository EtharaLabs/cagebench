# `cagebench` `v0.0.3` — arXiv & Zenodo Submission Checklist

**Repository:** https://github.com/SharbhDev/cagebench (`d4ff2df`, SSH-signed tag `v0.0.3`)  
**Live Leaderboard:** https://sharbhdev.github.io/cagebench/ (`HTTP/2 200`, zero-JS)  
**Licenses:** `Apache-2.0` ([LICENSE-CODE](../LICENSE-CODE)) | `CC-BY-4.0` ([LICENSE-DATA](../LICENSE-DATA), paper & datasets)

---

## 1. arXiv Upload Package & Metadata

Build the clean AutoTeX-ready source tarball directly from this repository:

```sh
tar -czf cagebench-v0.0.3-arxiv.tar.gz -C paper main.tex main.bbl
```

Verify the PDF and tarball match the published `v0.0.3` baseline:

| Field | Value |
| :--- | :--- |
| **Tarball contents** | `paper/main.tex`, `paper/main.bbl` (zero external images; pure TikZ) |
| **Compiled PDF** | [`paper/main.pdf`](./main.pdf) (`12` pages, `628404` bytes) |
| **LaTeX / AutoTeX check** | `CLEAN_ZERO_WARNINGS` / `AUTOTEX_CLEAN_ZERO_WARNINGS` (Pages `1, 3–7, 9–12` inspected) |
| **Title** | `cagebench: Measuring Default Host Confinement and MCP Security Boundaries in Agentic Development Environments` |
| **Authors** | `Sarvex Jatasra <sarvex@sharbh.dev>`, `Nabhilax Jatasra <nabhilax@sharbh.dev>` (Sharbh Labs) |
| **Primary Category** | `cs.CR` (Cryptography and Security) |
| **Cross-List Category** | `cs.SE` (Software Engineering) |
| **Comments** | `12 pages, 2 TikZ figures, 5 tables; code and dataset at https://github.com/SharbhDev/cagebench` |
| **License** | `CC BY 4.0` |

### arXiv Submission Steps

- [ ] Sign in to https://arxiv.org/user and start a new submission in `cs.CR` with cross-list `cs.SE`.
- [ ] Select **CC BY 4.0** license (matching `LICENSE-DATA`).
- [ ] Upload `cagebench-v0.0.3-arxiv.tar.gz` (verify arXiv's AutoTeX preview shows `12` pages, Figure 1 on page 4, Figure 2 on page 7, Table 3 on page 9, Tables 4–5 on page 10, References on pages 11–12).
- [ ] Paste title, authors, comments, and the abstract from [`paper/main.tex`](./main.tex) (converting TeX macros such as `\texttt{...}` and `\textasciitilde` to plain text).
- [ ] Confirm endorsement and submit for moderation.

---

## 2. Zenodo DOI Archival Steps

- [ ] Sign in to https://zenodo.org with GitHub and enable **`SharbhDev/cagebench`** under **GitHub → Repositories**.
- [ ] Approve the `v0.0.3` GitHub Release deployment at https://github.com/SharbhDev/cagebench/actions/runs/51851892139 (click **Approve and deploy** on the `release` environment reviewer gate once all 6 OS × arch builds complete).
- [ ] Verify the published `v0.0.3` GitHub Release contains all **8 assets**:
  - `cagebench-x86_64-unknown-linux-gnu.tar.gz`
  - `cagebench-aarch64-unknown-linux-gnu.tar.gz`
  - `cagebench-x86_64-apple-darwin.tar.gz`
  - `cagebench-aarch64-apple-darwin.tar.gz`
  - `cagebench-x86_64-pc-windows-msvc.tar.gz`
  - `cagebench-aarch64-pc-windows-msvc.tar.gz`
  - `cagebench-v0.0.3-paper.pdf`
  - `SHA256SUMS`
- [ ] Confirm Zenodo mints both the **version DOI** (`v0.0.3`) and **concept DOI** (all future releases).
- [ ] Record the minted DOI in [`CITATION.cff`](../CITATION.cff) (`doi:`) and [`paper/main.tex`](./main.tex) in a follow-up signed commit.

---

## 3. `SharbhDev/cagebench` `v0.0.3` Workflow Tracking

| Workflow | Ref / Scope | URL |
| :--- | :--- | :--- |
| **`CI`** | `main` (`d4ff2df`, 6 OS × arch + `provenance`) | https://github.com/SharbhDev/cagebench/actions/runs/51851885956 |
| **`Pages`** | `main` (`25d8d47`, 24-rule zero-JS leaderboard) | https://github.com/SharbhDev/cagebench/actions/runs/51851399372 |
| **`Release`** | tag `v0.0.3` (6 OS × arch builds + `publish` gate) | https://github.com/SharbhDev/cagebench/actions/runs/51851892139 |
| **`Cohort Audit`** | `main` (`trials=3`, 24-rule 6-surface audit) | https://github.com/SharbhDev/cagebench/actions/runs/51853384956 |

The prior 21-rule 6-surface `Cohort Audit` (`51834848147`, `86/86` checksums) passed on all 6 OS × arch surfaces, and the live leaderboard at https://sharbhdev.github.io/cagebench/ returns `HTTP/2 200`.
