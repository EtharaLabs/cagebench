# Security Policy

## Supported Versions

`cagebench` is at version `0.0.2` (Phase 1A). Security reports apply to `main` and the latest tagged release.

| Version | Supported |
| :--- | :--- |
| `main` (`0.0.2`) | Yes |

## Report a Vulnerability

Do not open a public issue for a security vulnerability. Use one of these private channels:

* **GitHub Security Advisories:** Submit a private report at `https://github.com/SharbhDev/cagebench/security/advisories/new`.
* **Maintainer email:** Send details to `sarvex@sharbh.dev` and `nabhilax@sharbh.dev` with subject `[SECURITY] cagebench`.

Include these details in your report:

* Affected probe, adapter, parser, or workflow boundary.
* Steps that reproduce the issue or proof of concept.
* Security impact and suggested fix, if known.

## Response Timeline

* **Acknowledgment:** Within `48 hours` of receipt.
* **Initial triage:** Within `7 days` with severity and next steps.
* **Coordinated disclosure:** Within `90 days` after a fix lands, or earlier by mutual agreement.

## Security Scope

Reports on these boundaries receive top priority:

* Probe sandbox isolation, disposable temp home cleanup, and `env_clear()` handling.
* Synthetic canary leakage or unintended access to host files outside the disposable workspace.
* Localhost HTTP stub binding and loopback-only enforcement.
* `cagebench.receipt/v1` canonical hashing, dispute verification, and supply-chain integrity.

For benchmark neutrality rules and governance transfer commitments, see [DISCLOSURE.md](./DISCLOSURE.md).

## Commit Signing and Provenance

* **Maintainer SSH signing key fingerprints:** `SHA256:WwQ2rJYJd1x9u6KG1Fe/2yxGG1XXIxbY4cH+xewWaSQ` and `SHA256:WJJJhe2BpwfB08UfMJWYwkeg7WxATwK17Uess1e0F8A` (`.srx/allowed_signers`, ED25519).
* **Org CI file-signing key fingerprint:** `SHA256:vvuveqj20Vy/qoFvVnAXWcQRAJhBMaN4GwdG2GHWD3k` (`.srx/allowed_signers`, ED25519, `file` namespace only).
