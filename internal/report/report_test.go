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
