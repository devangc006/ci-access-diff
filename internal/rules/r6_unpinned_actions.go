package rules

import (
	"fmt"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

// R6UnpinnedActions detects new third-party actions not pinned to a full commit
// SHA in jobs that hold secrets.
type R6UnpinnedActions struct{}

func (R6UnpinnedActions) ID() string { return "R6" }

func (R6UnpinnedActions) Evaluate(ag *graph.AccessGraph) []graph.Finding {
	var findings []graph.Finding
	for _, rec := range ag.Grants {
		g := rec.Grant
		ev := rec.Evidence

		if !g.IsUnpinnedAction() {
			continue
		}

		ref := g.ActionRef()
		findings = append(findings, graph.Finding{
			RuleID:   "R6",
			Severity: graph.SeverityMedium,
			Title:    fmt.Sprintf("Unpinned third-party action %s in job with secrets", ref),
			Why:      "Tags and branch refs are mutable. If the upstream action is compromised or repointed, attacker code can run with access to this job's secrets.",
			Fix:      "Pin the action to a full 40-character commit SHA (e.g. owner/repo@COMMIT_SHA # v4).",
			Grant:    g,
			Evidence: ev,
		})
	}
	return findings
}
