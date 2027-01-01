# CI Access Diff: Implementation Plan

Companion to `CI-Access-Diff.md` (the design). This file says how to build it. Where the two differ, follow this one.

## 1. Goal and targets

Show, on each pull request, what new access CI would gain after merge.

These are targets to measure against, not results.

| Measure | Target |
|---|---|
| Webhook response, p95 | under 500 ms |
| Check result, warm cache, p95 | under 3 s |
| Check result, cold cache, p95 | under 10 s |
| Core analysis of 50 workflows, no network | under 100 ms |
| Known-vulnerable test cases detected | all in the supported rule set |
| False High findings on safe test cases | zero |

Accuracy comes before speed.

## 2. Architecture

One Go binary on an always-on host, with SQLite on persistent disk.

```mermaid
flowchart TD
    GH[GitHub webhook] --> W[Receiver: verify, filter]
    W --> Q[(SQLite job table)]
    Q --> P[Worker pool]
    P --> F[Fetcher]
    F <--> C[(Blob cache)]
    F --> R[Parser and resolver]
    R --> A[Grant builder]
    A --> D[Rules and diff]
    D --> O[Reporter]
    O --> GH2[Check run and PR comment]
```

The analysis core (parser to diff) does no network calls of its own. It reads files through an interface, so the CLI, tests and server share it.

```go
type Source interface {
    ReadFile(ctx context.Context, repo, sha, path string) ([]byte, error)
    ListDir(ctx context.Context, repo, sha, path string) ([]string, error)
}

type Rule interface {
    ID() string
    Evaluate(before, after []Grant) []Finding
}
```

## 3. How one pull request is processed

1. **Receive.** Verify the signature, check the event and action (`opened`, `synchronize`, `reopened`).
2. **Store.** Save the job, keyed by delivery ID to drop duplicates, then reply `202`.
3. **Coalesce.** A newer push to the same PR cancels the older job.
4. **Pick commits.** Compare the **merge base** with the PR head, so changes already on the main branch are not blamed on the PR.
5. **Filter.** If no workflow, action or configuration file used by CI changed, publish a passing check and stop. Still publish it, or a required check would stay pending.
6. **Fetch.** Read files at both commits in parallel.
7. **Resolve.** Follow local actions, remote actions and reusable workflows. Detect cycles and limit depth.
8. **Build grants** for both sides.
9. **Diff and rank.**
10. **Report.** Publish the check run and create or update one comment.

## 4. Analysis engine

### 4.1 Grant identity

Compare grants on `(actor, code, capability)` within a matched job. Match jobs by workflow path and job ID first, then by content similarity to catch renames. Keep line numbers and paths as evidence, outside the identity.

### 4.2 Taint tracking inside a job

Walk steps in order and carry a state:

- `clean`: only trusted code has run.
- `untrusted`: PR code, PR artifacts or event text has entered the workspace or a command.
- After that point, flag secrets and write tokens that later steps can reach.

The job token can be available to actions even when a step does not pass it in `env`. Secrets are reachable mainly where they are referenced, but earlier untrusted code can tamper with later steps in the same job.

### 4.3 Current GitHub protections to model

Verify each one in official documentation before coding it.

| Change | Effect on the analyser |
|---|---|
| `actions/checkout` v7, with backports to supported major tags, refuses common fork PR checkouts under `pull_request_target` and PR-triggered `workflow_run` | Check the resolved checkout version and `allow-unsafe-pr-checkout` |
| Older or SHA-pinned checkout versions may lack the block | Treat as exposed only after checking that commit |
| `git fetch` and `gh pr checkout` in `run:` are not blocked | Detect them as ways PR code enters |
| `issue_comment` is not covered by the block | Keep as a separate path |
| Event policies can block `pull_request_target` in public repositories | If the tool cannot read the policy, mark the path "possible" |

### 4.4 Rules

| ID | Detects | Severity |
|---|---|---|
| R1 | Untrusted code runs under `pull_request_target` with a secret or write access | High |
| R2 | The same through `workflow_run` (including artifacts) or `issue_comment` | High |
| R3 | Event text expanded inside `run:` or a script action | High with secrets or write access, else Medium |
| R4 | New write scope or `id-token: write` | Medium |
| R5 | `secrets: inherit` added | Medium |
| R6 | New unpinned third-party action in a privileged job | Medium |
| R7 | Fork-triggered job on a self-hosted runner | High |

Every finding carries evidence (file, line, path) and certainty: **confirmed** (follows from the files), **possible** (depends on a condition or setting) or **unknown**. Only confirmed High findings fail the check by default.

## 5. Performance design

- Worker pool sized by configuration, with a per-installation limit so one user cannot take every worker.
- `errgroup` with a concurrency limit for file fetches.
- Cache file contents by blob SHA and resolved actions by commit SHA. These never change.
- Resolve tags such as `v7` to a commit each time, with only a short cache.
- Use `singleflight` so identical fetches happen once.
- Respect GitHub rate-limit headers and retry with backoff and jitter.
- Set a timeout on every job and HTTP call.
- Never serve cached private repository content to another installation.
- Profile with `pprof` and benchmarks before optimising anything else.

## 6. Data storage

| Table | Holds |
|---|---|
| `jobs` | delivery ID, installation, repo, PR, head SHA, status, attempts |
| `blobs` | installation, blob SHA, content, last used |
| `runs` | PR, head SHA, finding counts, duration, comment ID |

Expire old blobs, and delete an installation's data when the app is uninstalled (subscribe to the installation event).

## 7. Security

| Threat | Control |
|---|---|
| Forged webhook | Verify HMAC-SHA256 on the raw body |
| Replayed delivery | Unique delivery ID |
| Oversized or crafted YAML | Size, depth and alias limits, fuzzing, `recover` in workers |
| Path tricks in `uses:` | Normalise paths, never write repository files to disk |
| Markdown or mention injection in comments | Escape all repository text |
| Leaked key | Secret manager, rotation, never logged |
| PR silencing itself | Read configuration from the base branch |

The app never executes repository code.

## 8. Report format

- One line saying how many new risks were found.
- For each: severity, what became reachable, who can reach it, the path, a suggested fix.
- Removed access listed briefly.
- Anything skipped or unresolved listed openly. A partial analysis must never look like a clean one.

## 9. Testing and quality

- Table-driven tests with `testdata/<rule>/<case>/before` and `after`.
- Each rule needs vulnerable, safe and look-alike cases.
- Golden files for report output.
- Fuzz tests for the parser and `uses:` handling.
- Integration tests against a fake GitHub server.
- End-to-end test from a fork using a dummy secret.
- CI on your repo: `go test -race`, `go vet`, `govulncheck`, CodeQL, pinned actions, read-only default token.

## 10. Observability and deployment

- Structured logs with `log/slog`, tagged by delivery ID. No file contents or tokens.
- Metrics: job duration, queue depth, cache hit rate, API limit remaining, failures.
- `/healthz` endpoint and graceful shutdown.
- Multi-stage Docker build, non-root minimal image.
- Back up the database. Check GitHub's delivery log after outages and redeliver missed events.

## 11. Build phases

Move on only when the exit test passes.

| Phase | Build | Exit test |
|---|---|---|
| 0 | Learn Go basics, run existing tools on sample cases | You can state what they miss |
| 1 | CLI, parser, grant model, R1 | Before and after cases pass |
| 2 | R4, diff engine, Markdown report | Renames and moved lines cause no false findings |
| 3 | GitHub App, job table, check run | A fork PR gets a correct comment |
| 4 | Resolver, R2, R3, R5 | Multi-file paths are shown |
| 5 | R6, R7, configuration, caching, benchmarks | Targets in section 1 are measured and met |
| 6 | Trial with outside maintainers, then Marketplace | Feedback is fixed and docs are complete |

If phase 0 shows an existing tool already does this well, narrow the idea before writing more code.

## 12. Definition of done for version 1

- [ ] R1 to R7 pass all cases
- [ ] No false High findings on the safe set
- [ ] Partial results are clearly marked
- [ ] README covers install, permissions, privacy and limits
- [ ] Apache-2.0 `LICENSE`, `SECURITY.md` and support email
