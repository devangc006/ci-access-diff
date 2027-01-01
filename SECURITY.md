# Security Policy

## Reporting a vulnerability

If you discover a security issue in CI Access Diff, please do **not** open a public GitHub issue.

Instead, email the maintainers at **security@example.com** *(replace with your real support/security email before public launch)* with:
- A description of the issue and its impact
- Reproduction steps or a minimal proof-of-concept workflow YAML
- Any relevant commit SHA or version

We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.

## Security model

- CI Access Diff **never executes** repository code.
- CI Access Diff **never reads** secret values — only secret *names* referenced in workflow and action YAML.
- Configuration (`.github/ci-access-diff.yml`) is always read from the **base** branch so a PR cannot silence its own warnings.
- Untrusted YAML inputs are bounded by file size, nesting depth, node count, and alias-expansion limits.
- Cached private repository blobs are strictly scoped by installation ID and deleted on app uninstall.
