# CI Access Diff

> See what new access a pull request gives your CI before you merge it.

**Status:** Design draft. Nothing described here is built yet.

## 1. Problem

A few lines of workflow YAML can change who is able to run code in CI and what that code can reach. In a normal diff, reviewers see the changed lines, not the effect:

- A new trigger lets outsiders start a privileged workflow.
- A `permissions:` change gives `GITHUB_TOKEN` write access.
- A new step runs fork code in a job that holds secrets.
- `secrets: inherit` passes every available secret to a called workflow.

## 2. What it does

CI Access Diff is a GitHub App. On each pull request that touches CI files, it:

1. Works out what CI can access **before** the change (base commit).
2. Works out what CI could access **after merge** (head commit).
3. Reports only the difference, with the path that causes it.

### Example report

> ### CI Access Diff: 1 high-risk change
>
> **HIGH: Code from a fork can now reach `NPM_TOKEN`**
>
> Path: `ci.yml` → `pull_request_target` → job `test` → checks out PR head → `npm install` with `NPM_TOKEN` in `env`
>
> **Why:** install scripts in the PR can read the token.
>
> **Fix:** run tests under `pull_request`, or remove the secret from this job.

### Non-goals

- It is not a general YAML linter.
- It does not scan for leaked secret values.
- It never runs code from the repository.
- It never reads secret values, only the names referenced in YAML.

## 3. Core idea: the access graph

Each workflow is turned into a set of **grants**:

```
(who can trigger) -> (which code runs) -> (what it can reach)
```

| Part | Values |
|---|---|
| Actor | Anyone with a fork, anyone who can comment, collaborator with write access, schedule or system |
| Code | Base branch code, PR head code, third-party action, text from the event |
| Capability | Named secret, token write scope, OIDC token (`id-token: write`), self-hosted runner, environment |

The result is `new = grants(head) - grants(base)`. Removed grants are listed separately as improvements.

## 4. Architecture

```mermaid
flowchart TD
    A[GitHub pull_request webhook] --> B[Webhook receiver<br>verify signature]
    B --> C[Job queue]
    C --> D[Fetcher<br>base and head files]
    D --> E[Parser]
    E --> F[Resolver<br>reusable workflows and actions]
    F --> G[Graph builder]
    G --> H[Rule engine]
    H --> I[Diff engine]
    I --> J[Reporter<br>check run and PR comment]
```

| Component | Job |
|---|---|
| Webhook receiver | Checks `X-Hub-Signature-256`, accepts `opened`, `synchronize`, `reopened`, replies quickly |
| Job queue | Keeps slow analysis out of the webhook request |
| Fetcher | Reads `.github/workflows/*` and local actions at both commits through the API |
| Parser | Converts YAML into typed objects and keeps line numbers |
| Resolver | Follows `uses:` to reusable workflows and composite actions, with a depth limit and cache |
| Graph builder | Produces grants for each job |
| Rule engine | Adds risk labels and severity |
| Diff engine | Compares the two grant sets |
| Reporter | Creates a check run and one comment that is updated on each push |

## 5. Rules for the first releases

| ID | Detects | Severity |
|---|---|---|
| R1 | PR head code checked out and run under `pull_request_target` with secrets or a write token | High |
| R2 | The same pattern through `workflow_run` or `issue_comment` | High |
| R3 | Event text such as a PR title placed directly inside `run:` | High if the job holds secrets or write access |
| R4 | New token write scope or `id-token: write` | Medium |
| R5 | `secrets: inherit` added | Medium |
| R6 | New third-party action, not pinned to a commit SHA, in a job with secrets | Medium |
| R7 | Self-hosted runner reachable from fork PRs | High |

### Behaviour the analyser must model

- A `pull_request` run from a fork normally gets a read-only token and no repository secrets. Repository settings can change this.
- `pull_request_target` and `workflow_run` can run with secrets and write access.
- Job-level `permissions` replace workflow-level ones.
- If no `permissions` key exists, the default depends on repository or organisation settings. Report it as **unknown** instead of guessing.
- `if:` conditions can block a path. When the tool cannot evaluate one, it says "possible path".

Check each of these against current GitHub documentation while building, because the defaults change.

## 6. GitHub App setup

| Permission | Level | Reason |
|---|---|---|
| Metadata | Read | Required for all apps |
| Contents | Read | Read workflow and action files |
| Pull requests | Write | Post the comment |
| Checks | Write | Publish pass or fail |

Subscribe to the **Pull request** event only.

## 7. Data model

```go
type Grant struct {
    Actor      string // "fork", "commenter", "writer", "system"
    Code       string // "base", "pr_head", "third_party", "event_text"
    Capability string // "secret:NPM_TOKEN", "token:contents:write"
    Workflow   string
    Job        string
    Certainty  string // "confirmed", "possible", "unknown"
}
```

Line numbers and the path are stored beside each grant, not inside it. Moving a line then does not look like new access. Renaming a job or workflow should also be matched, so it is not reported as new.

## 8. Tech stack

| Layer | Choice |
|---|---|
| Language | Go |
| Web server | `net/http` (standard library) |
| GitHub API | `google/go-github` |
| App authentication | `bradleyfalzon/ghinstallation` |
| Workflow parsing | `rhysd/actionlint` |
| Action metadata (`action.yml`) | `go.yaml.in/yaml/v3` |
| Queue | Buffered channel for local development, a durable task queue in production |
| Storage | SQLite on persistent disk for cache and installation data |
| Testing | `go test`, including fuzz tests for the parser |
| Security checks | `govulncheck`, CodeQL, Dependabot |
| Deployment | Minimal non-root Docker image |

If the host can stop or throttle containers between requests, as serverless platforms can, use an external task queue and database.

### Repository layout

One rule per file:

```
ci-access-diff/
  cmd/
    server/main.go       # GitHub App
    cli/main.go          # compare two folders
  internal/
    webhook/
    githubclient/
    parser/
    resolver/
    graph/
    diff/
    report/
    rules/
      r1_pr_target_checkout.go
      r2_chained_triggers.go
      r3_script_injection.go
      r4_token_scopes.go
      r5_inherited_secrets.go
      r6_unpinned_actions.go
      r7_self_hosted.go
  testdata/              # before and after workflow pairs
  go.mod
  Dockerfile
  README.md
```

## 9. Configuration

Optional file `.github/ci-access-diff.yml`, always read from the **base** commit so a PR cannot silence its own warning:

```yaml
fail_on: high
ignore:
  - rule: R4
    workflow: release.yml
    reason: "Needs contents: write to publish releases"
```

## 10. Security of the app itself

- Treat every file from a PR as hostile input.
- Limit file size, nesting and alias expansion before parsing, and recover from parser crashes.
- Never check out or execute repository code.
- Keep the private key and webhook secret outside the source code.
- Use short-lived installation tokens.
- Escape repository text before putting it in comments.
- Store no file contents after analysis, except cached public actions.

## 11. Testing

- A pair of workflow files (before and after) for every rule, with the expected grants.
- Safe look-alikes, to measure false positives.
- Replays of publicly documented vulnerable workflow changes.
- A trial on your own test repository using a second account's fork and a dummy secret.

## 12. Roadmap

| Stage | Scope | Done when |
|---|---|---|
| 1 | Command-line tool comparing two folders, R1 and R4 | Fixtures pass |
| 2 | GitHub App with check run and comment | Works on a test repository |
| 3 | Reusable workflows and composite actions, R2, R3, R5 | Paths across files are shown |
| 4 | R6, R7, configuration file | A few outside maintainers have tried it |
| 5 | Marketplace listing | Documentation and support contact are ready |

## 13. Limitations

- Static analysis cannot see what a script or compiled action does at run time.
- Branch protection, environment reviewers and approval settings may block a path the tool reports.
- A clean report does not mean the workflow is safe.

## 14. Existing tools

Workflow linters and scanners such as zizmor, actionlint and OpenSSF Scorecard already check workflows for problems. PatchScope flags risky workflow changes in PR diffs. The intended difference is comparing **effective access before and after**, across files. Try these tools first and confirm the gap is real.

## 15. GitHub Developer Program checklist

- [ ] Integration in development or production using the GitHub API
- [ ] Support email address that users can contact
