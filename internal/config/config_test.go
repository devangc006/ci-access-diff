package config

import (
	"testing"

	"github.com/devangc006/ci-access-diff/internal/diff"
	"github.com/devangc006/ci-access-diff/internal/graph"
)

func TestParseAndApplyConfig(t *testing.T) {
	cfg, err := Parse([]byte(`
fail_on: medium
ignore:
  - rule: R4
    workflow: release.yml
    reason: "Needs contents: write to publish releases"
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.FailOn != "medium" {
		t.Fatalf("got fail_on %q, want medium", cfg.FailOn)
	}

	res := diff.Result{
		AddedFindings: []graph.Finding{
			{RuleID: "R4", Severity: graph.SeverityMedium, Grant: graph.Grant{Workflow: "release.yml", Job: "publish"}},
			{RuleID: "R4", Severity: graph.SeverityMedium, Grant: graph.Grant{Workflow: "ci.yml", Job: "test"}},
			{RuleID: "R1", Severity: graph.SeverityHigh, Grant: graph.Grant{Workflow: "release.yml", Job: "publish"}},
		},
	}

	applied := cfg.Apply(res)
	if len(applied.IgnoredFindings) != 1 || applied.IgnoredFindings[0].Grant.Workflow != "release.yml" || applied.IgnoredFindings[0].RuleID != "R4" {
		t.Fatalf("unexpected ignored findings: %+v", applied.IgnoredFindings)
	}
	if len(applied.AddedFindings) != 2 {
		t.Fatalf("expected 2 remaining findings, got %+v", applied.AddedFindings)
	}
}

func TestParseRejectsInvalidFailOnAndMissingRule(t *testing.T) {
	if _, err := Parse([]byte(`fail_on: critical`)); err == nil {
		t.Fatal("expected error for invalid fail_on")
	}
	if _, err := Parse([]byte("ignore:\n  - workflow: ci.yml\n")); err == nil {
		t.Fatal("expected error for ignore entry missing rule")
	}
}
