package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/devangc006/ci-access-diff/internal/diff"
	"github.com/devangc006/ci-access-diff/internal/graph"
)

func TestFormatMarkdownEscapesRepoText(t *testing.T) {
	res := diff.Result{
		AddedFindings: []graph.Finding{
			{
				RuleID:   "R1",
				Severity: graph.SeverityHigh,
				Title:    "Code from a fork can now reach NPM_TOKEN",
				Why:      "Untrusted code runs <script>alert(1)</script>",
				Fix:      "Use pull_request",
				Grant: graph.Grant{
					Certainty: graph.CertaintyPossible,
				},
				Evidence: graph.Evidence{
					Path: []string{"ci.yml", "pull_request_target", "job `test`"},
				},
			},
		},
	}

	out := FormatMarkdown(res)
	if !strings.Contains(out, "1 high-risk change") {
		t.Fatalf("missing summary in output:\n%s", out)
	}
	if !strings.Contains(out, "[possible path]") {
		t.Fatalf("missing certainty badge in output:\n%s", out)
	}
	if strings.Contains(out, "<script>") {
		t.Fatalf("expected HTML to be escaped in output:\n%s", out)
	}
	if strings.Contains(out, "`job `test``") {
		t.Fatalf("expected backticks inside code span to be sanitized:\n%s", out)
	}
}

func TestFormatMarkdownNeutralizesMentionsAndShowsPartial(t *testing.T) {
	res := diff.Result{
		Unresolved: []string{"caller.yml: failed to resolve ./.github/workflows/missing.yml"},
		Partial:    true,
		AddedFindings: []graph.Finding{
			{
				RuleID:   "R3",
				Severity: graph.SeverityHigh,
				Title:    "Ping @everyone via PR title",
				Why:      "Runs @admin command",
				Fix:      "Use env var",
				Grant:    graph.Grant{Certainty: graph.CertaintyConfirmed},
				Evidence: graph.Evidence{Path: []string{"ci.yml", "job @bot"}},
			},
		},
	}

	out := FormatMarkdown(res)
	if strings.Contains(out, "@everyone") || strings.Contains(out, "@admin") || strings.Contains(out, "@bot") {
		t.Fatalf("expected @mentions to be neutralized:\n%s", out)
	}
	if !strings.Contains(out, "Incomplete analysis") || !strings.Contains(out, "missing.yml") {
		t.Fatalf("expected partial analysis warning in report:\n%s", out)
	}
}

func TestFormatJSONValid(t *testing.T) {
	res := diff.Result{}
	out, err := FormatJSON(res)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
}
