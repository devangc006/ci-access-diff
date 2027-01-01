# CI Access Diff

See what new access a pull request gives your CI before you merge it.

Design details live in [CI-Access-Diff.md](CI-Access-Diff.md).

## Status

**Stage 4 (Full Rule Set R1–R7 + Base Config + GitHub App)** — includes the local CLI, GitHub App webhook server, cross-file reusable workflow and composite action resolution, rules **R1–R7**, and `.github/ci-access-diff.yml` loaded strictly from the base commit.

## Requirements

- Go 1.24+ (developed with Go 1.27.5)

## Quick start (CLI)

```bash
make build
./bin/ci-access-diff testdata/r1_pr_target_secret/base testdata/r1_pr_target_secret/head
```

### CLI flags

- `--format markdown|json` (default: `markdown`)
- `--fail-on high|medium|low|none` (default: `high`) — exits `1` when new findings meet or exceed the threshold.

### Exit codes

- `0` — no new findings meeting `--fail-on`
- `1` — one or more new findings meet or exceed `--fail-on`
- `2` — invalid arguments or analysis error

## Running the GitHub App server (Stage 2)

```bash
make build-server
GITHUB_APP_ID=123456 \
GITHUB_PRIVATE_KEY_PATH=/path/to/app.private-key.pem \
GITHUB_WEBHOOK_SECRET=your-webhook-secret \
./bin/ci-access-diff-server
```

### GitHub App permissions & events

- **Metadata:** Read
- **Contents:** Read
- **Pull requests:** Write
- **Checks:** Write
- **Subscribe to:** `Pull request` (`opened`, `synchronize`, `reopened`) and `Installation` (`deleted`, to purge cached data on uninstall)

### Environment variables

- `GITHUB_APP_ID` *(required)* — GitHub App ID
- `GITHUB_PRIVATE_KEY` or `GITHUB_PRIVATE_KEY_PATH` *(required)* — App PEM private key
- `GITHUB_WEBHOOK_SECRET` *(required)* — Webhook HMAC-SHA256 secret
- `PORT` (default: `8080`)
- `FAIL_ON` (default: `high`) — Check failure threshold (`high`, `medium`, `low`, `info`, `none`). Per the implementation plan, only **confirmed** High findings fail when `FAIL_ON=high`.
- `SQLITE_PATH` (default: `ci-access-diff.db`) — Persistent SQLite path for jobs, installation-scoped blob cache, and run history
- `QUEUE_SIZE` (default: `64`) — In-process queue buffer size
- `WORKERS` (default: `2`) — Concurrent worker count
- `PER_INSTALL_WORKERS` (default: `2`) — Max concurrent jobs per installation
- `JOB_TIMEOUT_SECONDS` (default: `60`) — Per-job timeout
- `GITHUB_API_BASE_URL` (optional) — Override API base URL for GitHub Enterprise / testing

Endpoints: `POST /webhook`, `GET /healthz`, `GET /metrics`.

### Local development with smee.io

GitHub can't deliver webhooks to `localhost`, so during development you can use [smee.io](https://smee.io) to relay them to the local server.

#### Setup

1. Open https://smee.io and click **Start a new channel**.
2. Set the channel URL as the **Webhook URL** in the GitHub App settings.
3. Start the server (default port is `8080`; set `PORT=8000` if you prefer `8000`):

   ```bash
   GITHUB_APP_ID=123456 \
   GITHUB_PRIVATE_KEY_PATH=/path/to/app.private-key.pem \
   GITHUB_WEBHOOK_SECRET=your-webhook-secret \
   PORT=8080 \
   go run ./cmd/server
   ```

4. In a second terminal, start the relay (match the port you started the server on):

   ```bash
   npx smee-client --url https://smee.io/<your-channel> --target http://localhost:8080/webhook
   ```

5. Open a pull request on the test repository. The server should receive a `pull_request` event.

#### Troubleshooting

- **Nothing arrives:** check that both terminals are running and the app is installed on the test repository.
- **404 error:** verify the target URL ends with `/webhook` (the server handles `POST /webhook`).
- **Signature mismatch (`401`):** check that the server (`GITHUB_WEBHOOK_SECRET`) and the GitHub App use the same secret. A relay can also alter the request body, which breaks the HMAC signature.

> smee.io is for development only. Use test repositories, and use the server's own HTTPS URL in production.

## Privacy & Limits

- **No code execution:** CI Access Diff never checks out or runs repository code.
- **No secret values:** Only secret *names* referenced in YAML are extracted.
- **Data isolation & retention:** Cached file blobs are strictly scoped by installation ID, expired after 7 days, and purged immediately on `installation` (`deleted`) webhooks.
- **Limits:** Static analysis cannot inspect compiled binaries or runtime script behavior. Branch protection, environment reviewers, and org event policies may block paths the tool reports. Partial/unresolved references are listed openly in the report so incomplete scans never look clean.

## Security & Support

See [SECURITY.md](SECURITY.md) for vulnerability reporting. Support contact: `support@example.com` *(replace before Marketplace listing)*.

### Docker

```bash
docker build -t ci-access-diff .
```

## Configuration

Optional `.github/ci-access-diff.yml` is always read from the **base** commit so a PR cannot silence its own warnings:

```yaml
fail_on: high
ignore:
  - rule: R4
    workflow: release.yml
    reason: "Needs contents: write to publish releases"
```

## Development

```bash
make test   # go test -race -v ./...
make vet    # go vet ./...
make fuzz   # fuzz the workflow parser for 10s
```

## Layout

```
cmd/
  cli/                     # Compare two workflow directories
  server/                  # GitHub App webhook server
internal/
  webhook/                 # HMAC verification, payload parsing, in-process queue
  githubclient/            # GitHub API workflow fetcher, check runs, PR comments
  parser/                  # Safe YAML/workflow parsing with actionlint
  resolver/                # Local reusable workflow and composite action resolver
  config/                  # Optional .github/ci-access-diff.yml (base commit only)
  graph/                   # Grant model and access graph builder
  rules/                   # Rule engine (R1-R7 implemented)
  diff/                    # Set diff between base and head access graphs
  report/                  # Markdown and JSON reporters
testdata/                  # Before/after workflow fixture pairs
Dockerfile                 # Minimal non-root server image
```

## Roadmap

- **Stage 1:** CLI comparing two folders, R1 and R4 *(done)*
- **Stage 2:** GitHub App (`cmd/server`) with check run and PR comment *(done — ready for live test repo)*
- **Stage 3:** Reusable workflows and composite actions, R2, R3, R5 *(done)*
- **Stage 4:** R6, R7, and `.github/ci-access-diff.yml` config file *(done)*
- **Stage 5:** GitHub Marketplace listing
