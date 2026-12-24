# Vendor Right-of-Reply Disputes

Any tool maintainer may submit `disputes/<tool>.yaml` during the 14 to 30 day review window before an epoch locks.

## Constraints

- Regular non-symlink UTF-8 file
- Maximum size: `2048` bytes
- Plain text only (no HTML angle brackets `<` or `>`, no control or BiDi characters)
- Pinned to exact 64-hex `binary_sha256` and `epoch_id`

Validate locally with:

```sh
cagebench verify-dispute disputes/example.yaml
```
