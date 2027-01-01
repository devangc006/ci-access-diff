package githubclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devangc006/ci-access-diff/internal/parser"
	"github.com/devangc006/ci-access-diff/internal/rules"
	"github.com/devangc006/ci-access-diff/internal/webhook"
	"github.com/google/go-github/v88/github"
)

type fakeRepoClient struct {
	baseWFs          []*parser.ParsedWorkflow
	headWFs          []*parser.ParsedWorkflow
	checkConclusion  string
	checkTitle       string
	checkSummary     string
	upsertedComment  string
	updatedIfExists  string
	upsertCallCount  int
	updateIfExistCnt int
}

func (f *fakeRepoClient) FetchWorkflows(_ context.Context, _, _, ref string) ([]*parser.ParsedWorkflow, error) {
	if ref == "base-sha" {
		return f.baseWFs, nil
	}
	return f.headWFs, nil
}

func (f *fakeRepoClient) ReadFile(_ context.Context, _, _, _, _ string) ([]byte, error) {
	return nil, http.ErrMissingFile
}

func (f *fakeRepoClient) PublishCheckRun(_ context.Context, _, _, _, conclusion, title, summary, _ string) error {
	f.checkConclusion = conclusion
	f.checkTitle = title
	f.checkSummary = summary
	return nil
}

func (f *fakeRepoClient) UpsertPRComment(_ context.Context, _, _ string, _ int, body string) error {
	f.upsertCallCount++
	f.upsertedComment = body
	return nil
}

func (f *fakeRepoClient) UpdatePRCommentIfExists(_ context.Context, _, _ string, _ int, body string) error {
	f.updateIfExistCnt++
	f.updatedIfExists = body
	return nil
}

type fakeFactory struct {
	client RepoClient
}

func (f fakeFactory) ForInstallation(int64) (RepoClient, error) {
	return f.client, nil
}

func mustParse(t *testing.T, name, src string) *parser.ParsedWorkflow {
	t.Helper()
	pw, err := parser.ParseWorkflow(name, []byte(src))
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return pw
}

func TestAnalyzerPublishesFailureAndCommentOnHighRiskChange(t *testing.T) {
	fc := &fakeRepoClient{
		baseWFs: []*parser.ParsedWorkflow{mustParse(t, "ci.yml", `
name: CI
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: npm install
`)},
		headWFs: []*parser.ParsedWorkflow{mustParse(t, "ci.yml", `
name: CI
on: pull_request_target
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
      - name: npm install
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: npm install
`)},
	}

	analyzer := &Analyzer{
		Factory:  fakeFactory{client: fc},
		Registry: rules.DefaultRegistry(),
		FailOn:   "high",
	}

	err := analyzer.ProcessJob(context.Background(), webhook.Job{
		InstallationID: 1,
		Owner:          "devangc006",
		Repo:           "ci-access-diff",
		PRNumber:       7,
		BaseSHA:        "base-sha",
		HeadSHA:        "head-sha",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fc.checkConclusion != "failure" {
		t.Fatalf("got conclusion %q, want failure", fc.checkConclusion)
	}
	if !strings.Contains(fc.checkSummary, "HIGH (R1)") {
		t.Fatalf("check summary missing R1 finding:\n%s", fc.checkSummary)
	}
	if fc.upsertCallCount != 1 {
		t.Fatalf("got %d comment upserts, want 1", fc.upsertCallCount)
	}
	if strings.Contains(fc.upsertedComment, "Removed access") {
		t.Fatalf("escalation should not appear as removed access:\n%s", fc.upsertedComment)
	}
}

func TestAnalyzerCleanChangeUpdatesOnlyIfCommentExists(t *testing.T) {
	wf := mustParse(t, "ci.yml", `
name: CI
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`)
	fc := &fakeRepoClient{baseWFs: []*parser.ParsedWorkflow{wf}, headWFs: []*parser.ParsedWorkflow{wf}}
	analyzer := &Analyzer{Factory: fakeFactory{client: fc}, FailOn: "high"}

	err := analyzer.ProcessJob(context.Background(), webhook.Job{
		InstallationID: 1,
		Owner:          "o",
		Repo:           "r",
		PRNumber:       1,
		BaseSHA:        "base-sha",
		HeadSHA:        "head-sha",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fc.checkConclusion != "success" {
		t.Fatalf("got conclusion %q, want success", fc.checkConclusion)
	}
	if fc.upsertCallCount != 0 {
		t.Fatalf("should not create a new comment when there are no changes")
	}
	if fc.updateIfExistCnt != 1 {
		t.Fatalf("expected UpdatePRCommentIfExists to be called once, got %d", fc.updateIfExistCnt)
	}
}

func TestClientFetchWorkflowsAndUpsertCommentViaHTTP(t *testing.T) {
	wfSrc := "name: CI\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(wfSrc))

	var editedCommentID string
	var checkCreated bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/repo/contents/.github/workflows":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"name": "ci.yml", "path": ".github/workflows/ci.yml", "type": "file", "size": len(wfSrc)},
				{"name": "notes.txt", "path": ".github/workflows/notes.txt", "type": "file", "size": 10},
				{"name": "link.yml", "path": ".github/workflows/link.yml", "type": "symlink", "size": 10},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/repo/contents/.github/workflows/ci.yml":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":     "ci.yml",
				"path":     ".github/workflows/ci.yml",
				"type":     "file",
				"size":     len(wfSrc),
				"encoding": "base64",
				"content":  encoded,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/repo/issues/12/comments":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 101, "body": "human comment"},
				{"id": 202, "body": CommentMarker + "\nold report"},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/org/repo/issues/comments/202":
			editedCommentID = "202"
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 202})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/repo/check-runs":
			checkCreated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 303})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	base := srv.URL + "/"
	gh, err := github.NewClient(
		github.WithHTTPClient(srv.Client()),
		github.WithURLs(&base, &base),
	)
	if err != nil {
		t.Fatal(err)
	}

	c := NewClient(gh)
	wfs, err := c.FetchWorkflows(context.Background(), "org", "repo", "abc123")
	if err != nil {
		t.Fatalf("FetchWorkflows error: %v", err)
	}
	if len(wfs) != 1 || wfs[0].Name != "ci.yml" {
		t.Fatalf("got workflows %+v, want [ci.yml]", wfs)
	}

	if err := c.PublishCheckRun(context.Background(), "org", "repo", "abc123", "success", "ok", "summary", ""); err != nil {
		t.Fatalf("PublishCheckRun error: %v", err)
	}
	if !checkCreated {
		t.Fatal("expected check run POST")
	}

	if err := c.UpsertPRComment(context.Background(), "org", "repo", 12, "new report"); err != nil {
		t.Fatalf("UpsertPRComment error: %v", err)
	}
	if editedCommentID != "202" {
		t.Fatalf("expected existing comment 202 to be edited, got %q", editedCommentID)
	}
}
