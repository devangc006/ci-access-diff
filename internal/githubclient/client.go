package githubclient

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/devangc006/ci-access-diff/internal/config"
	"github.com/devangc006/ci-access-diff/internal/diff"
	"github.com/devangc006/ci-access-diff/internal/graph"
	"github.com/devangc006/ci-access-diff/internal/metrics"
	"github.com/devangc006/ci-access-diff/internal/parser"
	"github.com/devangc006/ci-access-diff/internal/report"
	"github.com/devangc006/ci-access-diff/internal/resolver"
	"github.com/devangc006/ci-access-diff/internal/rules"
	"github.com/devangc006/ci-access-diff/internal/store"
	"github.com/devangc006/ci-access-diff/internal/webhook"
	"github.com/google/go-github/v88/github"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

const (
	// CheckRunName is the name published to GitHub Checks.
	CheckRunName = "CI Access Diff"
	// CommentMarker identifies the single PR comment updated on each push.
	CommentMarker = "<!-- ci-access-diff-comment -->"

	workflowsDirPath = ".github/workflows"
	maxCommentPages  = 10
	maxFetchWorkers  = 6
)

// RepoClient defines the GitHub operations needed to analyze and report on a PR.
type RepoClient interface {
	FetchWorkflows(ctx context.Context, owner, repo, ref string) ([]*parser.ParsedWorkflow, error)
	ReadFile(ctx context.Context, owner, repo, ref, relPath string) ([]byte, error)
	PublishCheckRun(ctx context.Context, owner, repo, headSHA, conclusion, title, summary, text string) error
	UpsertPRComment(ctx context.Context, owner, repo string, prNumber int, body string) error
	UpdatePRCommentIfExists(ctx context.Context, owner, repo string, prNumber int, body string) error
}

// CompareResult holds the merge-base commit and list of changed file paths for a PR.
type CompareResult struct {
	MergeBaseSHA string
	ChangedFiles []string
}

// Comparator is an optional interface implemented by RepoClient to compute the
// merge base and changed files so irrelevant PRs skip full analysis cleanly.
type Comparator interface {
	CompareCommits(ctx context.Context, owner, repo, baseSHA, headSHA string) (CompareResult, error)
}

// ClientFactory creates a short-lived, installation-scoped RepoClient.
type ClientFactory interface {
	ForInstallation(installationID int64) (RepoClient, error)
}

// AppClientFactory uses ghinstallation to authenticate as a GitHub App installation.
type AppClientFactory struct {
	appID      int64
	privateKey []byte
	baseTR     http.RoundTripper
	apiBaseURL string
	store      *store.Store
	metrics    *metrics.Metrics
}

// NewAppClientFactory creates a factory backed by GitHub App private key authentication.
func NewAppClientFactory(appID int64, privateKey []byte, baseTR http.RoundTripper, apiBaseURL string) *AppClientFactory {
	if baseTR == nil {
		baseTR = http.DefaultTransport
	}
	cp := make([]byte, len(privateKey))
	copy(cp, privateKey)
	return &AppClientFactory{
		appID:      appID,
		privateKey: cp,
		baseTR:     baseTR,
		apiBaseURL: strings.TrimSpace(apiBaseURL),
	}
}

// SetStore attaches an installation-scoped SQLite blob cache.
func (f *AppClientFactory) SetStore(s *store.Store) { f.store = s }

// SetMetrics attaches operational metrics counters.
func (f *AppClientFactory) SetMetrics(m *metrics.Metrics) { f.metrics = m }

// ForInstallation returns a RepoClient authenticated with short-lived installation tokens.
func (f *AppClientFactory) ForInstallation(installationID int64) (RepoClient, error) {
	itr, err := ghinstallation.New(f.baseTR, f.appID, installationID, f.privateKey)
	if err != nil {
		return nil, fmt.Errorf("create installation transport: %w", err)
	}
	if f.apiBaseURL != "" {
		itr.BaseURL = f.apiBaseURL
	}

	httpClient := &http.Client{
		Transport: itr,
		Timeout:   30 * time.Second,
	}
	opts := []github.ClientOptionsFunc{
		github.WithHTTPClient(httpClient),
		github.WithUserAgent("ci-access-diff"),
	}
	if f.apiBaseURL != "" {
		base := ensureTrailingSlash(f.apiBaseURL)
		opts = append(opts, github.WithURLs(&base, &base))
	}
	ghClient, err := github.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("create GitHub client: %w", err)
	}
	return &Client{
		gh:             ghClient,
		installationID: installationID,
		store:          f.store,
		metrics:        f.metrics,
	}, nil
}

// Client wraps a go-github client for workflow fetching, blob caching, check runs, and PR comments.
type Client struct {
	gh             *github.Client
	installationID int64
	store          *store.Store
	metrics        *metrics.Metrics
	sf             singleflight.Group
}

// NewClient wraps an existing *github.Client.
func NewClient(gh *github.Client) *Client {
	return &Client{gh: gh}
}

// CompareCommits returns the merge base SHA and changed file paths between baseSHA and headSHA.
func (c *Client) CompareCommits(ctx context.Context, owner, repo, baseSHA, headSHA string) (CompareResult, error) {
	comp, resp, err := c.gh.Repositories.CompareCommits(ctx, owner, repo, baseSHA, headSHA, &github.ListOptions{PerPage: 250})
	c.recordRate(resp)
	if err != nil {
		return CompareResult{}, fmt.Errorf("compare %s...%s: %w", baseSHA, headSHA, err)
	}
	out := CompareResult{
		MergeBaseSHA: comp.GetMergeBaseCommit().GetSHA(),
	}
	for _, f := range comp.Files {
		if f == nil {
			continue
		}
		if fn := f.GetFilename(); fn != "" {
			out.ChangedFiles = append(out.ChangedFiles, fn)
		}
		if prev := f.GetPreviousFilename(); prev != "" {
			out.ChangedFiles = append(out.ChangedFiles, prev)
		}
	}
	return out, nil
}

// FetchWorkflows reads and safely parses all .github/workflows/*.{yml,yaml} files at ref
// concurrently (bounded via errgroup) and caches immutable blobs by SHA.
// If the directory does not exist (404), it returns an empty slice and no error.
func (c *Client) FetchWorkflows(ctx context.Context, owner, repo, ref string) ([]*parser.ParsedWorkflow, error) {
	opts := &github.RepositoryContentGetOptions{Ref: ref}
	_, dirEntries, resp, err := c.gh.Repositories.GetContents(ctx, owner, repo, workflowsDirPath, opts)
	c.recordRate(resp)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("list %s at %s: %w", workflowsDirPath, ref, err)
	}

	var files []*github.RepositoryContent
	for _, entry := range dirEntries {
		if entry == nil || entry.GetType() != "file" {
			continue
		}
		name := entry.GetName()
		if !isYAMLFile(name) {
			continue
		}
		if entry.GetSize() > parser.MaxFileBytes {
			return nil, fmt.Errorf("%s: file exceeds max size of %d bytes", name, parser.MaxFileBytes)
		}
		files = append(files, entry)
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].GetName() < files[j].GetName()
	})

	workflows := make([]*parser.ParsedWorkflow, len(files))
	eg, gctx := errgroup.WithContext(ctx)
	eg.SetLimit(maxFetchWorkers)

	for idx, entry := range files {
		idx, entry := idx, entry
		eg.Go(func() error {
			raw, err := c.fetchBlobCached(gctx, owner, repo, ref, entry.GetPath(), entry.GetSHA())
			if err != nil {
				return err
			}
			pw, err := parser.ParseWorkflow(entry.GetName(), raw)
			if err != nil {
				return fmt.Errorf("parse %s at %s: %w", entry.GetPath(), ref, err)
			}
			pw.Path = entry.GetPath()
			workflows[idx] = pw
			return nil
		})
	}
	if err := eg.Wait(); err != nil {
		return nil, err
	}
	return workflows, nil
}

// ReadFile fetches a single regular file at ref, enforcing size and type checks.
func (c *Client) ReadFile(ctx context.Context, owner, repo, ref, relPath string) ([]byte, error) {
	return c.fetchBlobCached(ctx, owner, repo, ref, relPath, "")
}

func (c *Client) fetchBlobCached(ctx context.Context, owner, repo, ref, relPath, blobSHA string) ([]byte, error) {
	if c.store != nil && blobSHA != "" && c.installationID > 0 {
		if cached, ok, err := c.store.GetBlob(ctx, c.installationID, blobSHA); err == nil && ok {
			if c.metrics != nil {
				c.metrics.CacheHits.Add(1)
			}
			return cached, nil
		}
		if c.metrics != nil {
			c.metrics.CacheMisses.Add(1)
		}
	}

	sfKey := fmt.Sprintf("%d:%s/%s@%s:%s", c.installationID, owner, repo, ref, relPath)
	if blobSHA != "" {
		sfKey = fmt.Sprintf("%d:blob:%s", c.installationID, blobSHA)
	}

	val, err, _ := c.sf.Do(sfKey, func() (any, error) {
		var lastErr error
		for attempt := 0; attempt < 3; attempt++ {
			opts := &github.RepositoryContentGetOptions{Ref: ref}
			fileContent, _, resp, err := c.gh.Repositories.GetContents(ctx, owner, repo, relPath, opts)
			c.recordRate(resp)
			if err != nil {
				if isRetryable(resp) && attempt < 2 {
					lastErr = err
					sleepBackoff(ctx, attempt)
					continue
				}
				return nil, err
			}
			if fileContent == nil || fileContent.GetType() != "file" {
				return nil, fmt.Errorf("%s is not a regular file", relPath)
			}
			if fileContent.GetSize() > parser.MaxFileBytes {
				return nil, fmt.Errorf("%s: file exceeds max size of %d bytes", relPath, parser.MaxFileBytes)
			}
			raw, err := fileContent.GetContent()
			if err != nil {
				return nil, fmt.Errorf("decode %s at %s: %w", relPath, ref, err)
			}
			bytes := []byte(raw)
			if sha := fileContent.GetSHA(); c.store != nil && sha != "" && c.installationID > 0 {
				_ = c.store.PutBlob(ctx, c.installationID, sha, bytes)
			}
			return bytes, nil
		}
		return nil, lastErr
	})
	if err != nil {
		return nil, err
	}
	return val.([]byte), nil
}

func (c *Client) recordRate(resp *github.Response) {
	if c.metrics == nil || resp == nil {
		return
	}
	if resp.Rate.Limit > 0 {
		c.metrics.RateLimitRemaining.Store(int64(resp.Rate.Remaining))
	}
}

func isRetryable(resp *github.Response) bool {
	if resp == nil {
		return false
	}
	return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
}

func sleepBackoff(ctx context.Context, attempt int) {
	base := time.Duration(1<<uint(attempt)) * 250 * time.Millisecond
	jitter := time.Duration(rand.Intn(150)) * time.Millisecond
	t := time.NewTimer(base + jitter)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

type repoRefReader struct {
	client RepoClient
	owner  string
	repo   string
	ref    string
}

func (r repoRefReader) ReadFile(ctx context.Context, relPath string) ([]byte, error) {
	return r.client.ReadFile(ctx, r.owner, r.repo, r.ref, relPath)
}

// PublishCheckRun creates a completed check run on headSHA.
func (c *Client) PublishCheckRun(ctx context.Context, owner, repo, headSHA, conclusion, title, summary, text string) error {
	now := github.Timestamp{Time: time.Now().UTC()}
	opts := github.CreateCheckRunOptions{
		Name:        CheckRunName,
		HeadSHA:     headSHA,
		Status:      github.Ptr("completed"),
		Conclusion:  github.Ptr(conclusion),
		CompletedAt: &now,
		Output: &github.CheckRunOutput{
			Title:   github.Ptr(title),
			Summary: github.Ptr(summary),
			Text:    github.Ptr(text),
		},
	}
	_, resp, err := c.gh.Checks.CreateCheckRun(ctx, owner, repo, opts)
	c.recordRate(resp)
	if err != nil {
		return fmt.Errorf("create check run: %w", err)
	}
	return nil
}

// UpsertPRComment updates the existing CI Access Diff comment if present, or creates one.
func (c *Client) UpsertPRComment(ctx context.Context, owner, repo string, prNumber int, body string) error {
	markedBody := CommentMarker + "\n" + body
	existingID, err := c.findExistingCommentID(ctx, owner, repo, prNumber)
	if err != nil {
		return err
	}

	comment := &github.IssueComment{Body: github.Ptr(markedBody)}
	if existingID != 0 {
		_, resp, err := c.gh.Issues.EditComment(ctx, owner, repo, existingID, comment)
		c.recordRate(resp)
		if err != nil {
			return fmt.Errorf("update PR comment %d: %w", existingID, err)
		}
		return nil
	}
	_, resp, err := c.gh.Issues.CreateComment(ctx, owner, repo, prNumber, comment)
	c.recordRate(resp)
	if err != nil {
		return fmt.Errorf("create PR comment: %w", err)
	}
	return nil
}

// UpdatePRCommentIfExists updates an existing CI Access Diff comment without
// creating a new one when no comment has been posted yet.
func (c *Client) UpdatePRCommentIfExists(ctx context.Context, owner, repo string, prNumber int, body string) error {
	existingID, err := c.findExistingCommentID(ctx, owner, repo, prNumber)
	if err != nil {
		return err
	}
	if existingID == 0 {
		return nil
	}
	comment := &github.IssueComment{Body: github.Ptr(CommentMarker + "\n" + body)}
	_, resp, err := c.gh.Issues.EditComment(ctx, owner, repo, existingID, comment)
	c.recordRate(resp)
	if err != nil {
		return fmt.Errorf("update PR comment %d: %w", existingID, err)
	}
	return nil
}

func (c *Client) findExistingCommentID(ctx context.Context, owner, repo string, prNumber int) (int64, error) {
	opts := &github.IssueListCommentsOptions{
		ListOptions: github.ListOptions{PerPage: 100, Page: 1},
	}
	for page := 0; page < maxCommentPages; page++ {
		comments, resp, err := c.gh.Issues.ListComments(ctx, owner, repo, prNumber, opts)
		c.recordRate(resp)
		if err != nil {
			return 0, fmt.Errorf("list PR comments: %w", err)
		}
		for _, cm := range comments {
			if cm != nil && strings.Contains(cm.GetBody(), CommentMarker) {
				return cm.GetID(), nil
			}
		}
		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}
	return 0, nil
}

// Analyzer fetches base (merge base when available) and head workflows for a PR job,
// runs the access diff, and publishes a check run and updated PR comment.
type Analyzer struct {
	Factory  ClientFactory
	Registry *rules.Registry
	FailOn   string
	Store    *store.Store
}

// ProcessJob analyzes a webhook.Job end to end.
func (a *Analyzer) ProcessJob(ctx context.Context, job webhook.Job) error {
	start := time.Now()
	client, err := a.Factory.ForInstallation(job.InstallationID)
	if err != nil {
		return err
	}

	compareBaseSHA := job.BaseSHA
	var compareWarning string
	if cmp, ok := client.(Comparator); ok {
		cr, err := cmp.CompareCommits(ctx, job.Owner, job.Repo, job.BaseSHA, job.HeadSHA)
		if err != nil {
			compareWarning = fmt.Sprintf("Could not compute merge base; fell back to base SHA %s", shortSHA(job.BaseSHA))
		} else {
			if cr.MergeBaseSHA != "" {
				compareBaseSHA = cr.MergeBaseSHA
			}
			// Filter: if no CI, action, or config file changed, publish a passing check so
			// required status checks never stay pending.
			if len(cr.ChangedFiles) > 0 && !touchesCIFiles(cr.ChangedFiles) {
				summary := "No workflow, action, or CI Access Diff configuration files changed in this pull request."
				if err := client.PublishCheckRun(ctx, job.Owner, job.Repo, job.HeadSHA, "success", "No CI files changed", summary, ""); err != nil {
					return err
				}
				return client.UpdatePRCommentIfExists(ctx, job.Owner, job.Repo, job.PRNumber, "### CI Access Diff: no CI files changed\n")
			}
		}
	}

	// Fetch base and head workflows in parallel.
	var baseWFs, headWFs []*parser.ParsedWorkflow
	eg, gctx := errgroup.WithContext(ctx)
	eg.Go(func() error {
		var ferr error
		baseWFs, ferr = client.FetchWorkflows(gctx, job.Owner, job.Repo, compareBaseSHA)
		return ferr
	})
	eg.Go(func() error {
		var ferr error
		headWFs, ferr = client.FetchWorkflows(gctx, job.Owner, job.Repo, job.HeadSHA)
		return ferr
	})
	if err := eg.Wait(); err != nil {
		_ = client.PublishCheckRun(ctx, job.Owner, job.Repo, job.HeadSHA, "failure",
			"Analysis failed", "Could not fetch or parse workflow files.", "")
		return fmt.Errorf("fetch workflows: %w", err)
	}

	baseReader := repoRefReader{client: client, owner: job.Owner, repo: job.Repo, ref: compareBaseSHA}
	headReader := repoRefReader{client: client, owner: job.Owner, repo: job.Repo, ref: job.HeadSHA}

	// Always load optional config strictly from the base commit so a PR cannot
	// silence its own warnings.
	cfg, err := config.LoadFromReader(ctx, baseReader)
	if err != nil {
		_ = client.PublishCheckRun(ctx, job.Owner, job.Repo, job.HeadSHA, "failure",
			"Invalid config", "Could not parse .github/ci-access-diff.yml on the base branch.", "")
		return fmt.Errorf("load base config: %w", err)
	}

	baseRes := resolver.New(baseReader)
	headRes := resolver.New(headReader)

	baseGraph := graph.BuildWithResolver(ctx, baseWFs, baseRes)
	headGraph := graph.BuildWithResolver(ctx, headWFs, headRes)
	if compareWarning != "" {
		baseGraph.AddUnresolved(compareWarning)
	}

	reg := a.Registry
	if reg == nil {
		reg = rules.DefaultRegistry()
	}
	reg.Evaluate(baseGraph)
	reg.Evaluate(headGraph)

	res := cfg.Apply(diff.Compare(baseGraph, headGraph))
	markdown := report.FormatMarkdown(res)

	failOn := a.FailOn
	if cfg.FailOn != "" {
		failOn = cfg.FailOn
	}

	conclusion := "success"
	title := "No blocking access changes"
	if res.ExceedsThreshold(failOn) {
		conclusion = "failure"
		title = fmt.Sprintf("New %s-risk CI access detected", res.MaxAddedSeverity())
	} else if len(res.AddedFindings) > 0 {
		title = fmt.Sprintf("%d non-blocking access change(s)", len(res.AddedFindings))
	} else if res.Partial {
		title = "Partial analysis completed"
	} else if len(res.RemovedFindings) > 0 || len(res.RemovedGrants) > 0 {
		title = "CI access reduced"
	}

	if err := client.PublishCheckRun(ctx, job.Owner, job.Repo, job.HeadSHA, conclusion, title, markdown, ""); err != nil {
		return err
	}

	if len(res.AddedFindings) > 0 || len(res.RemovedFindings) > 0 || len(res.AddedGrants) > 0 || len(res.RemovedGrants) > 0 || res.Partial {
		if err := client.UpsertPRComment(ctx, job.Owner, job.Repo, job.PRNumber, markdown); err != nil {
			return err
		}
	} else {
		if err := client.UpdatePRCommentIfExists(ctx, job.Owner, job.Repo, job.PRNumber, markdown); err != nil {
			return err
		}
	}

	if a.Store != nil {
		high, med, low := countSeverities(res.AddedFindings)
		_ = a.Store.RecordRun(ctx, store.RunRecord{
			InstallationID: job.InstallationID,
			Repo:           job.Owner + "/" + job.Repo,
			PRNumber:       job.PRNumber,
			HeadSHA:        job.HeadSHA,
			HighCount:      high,
			MediumCount:    med,
			LowCount:       low,
			DurationMs:     time.Since(start).Milliseconds(),
		})
	}
	return nil
}

func touchesCIFiles(files []string) bool {
	for _, f := range files {
		lower := strings.ToLower(strings.TrimPrefix(f, "./"))
		if strings.HasPrefix(lower, ".github/workflows/") ||
			strings.HasPrefix(lower, ".github/actions/") ||
			lower == config.FilePath ||
			strings.HasSuffix(lower, "/action.yml") ||
			strings.HasSuffix(lower, "/action.yaml") ||
			lower == "action.yml" ||
			lower == "action.yaml" {
			return true
		}
	}
	return false
}

func countSeverities(findings []graph.Finding) (high, med, low int) {
	for _, f := range findings {
		switch strings.ToLower(f.Severity) {
		case graph.SeverityHigh:
			high++
		case graph.SeverityMedium:
			med++
		case graph.SeverityLow:
			low++
		}
	}
	return high, med, low
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func isYAMLFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

func ensureTrailingSlash(raw string) string {
	if !strings.HasSuffix(raw, "/") {
		return raw + "/"
	}
	return raw
}
