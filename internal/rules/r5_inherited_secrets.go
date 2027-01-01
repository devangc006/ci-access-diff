package rules

import "github.com/devangc006/ci-access-diff/internal/graph"

// R5InheritedSecrets detects `secrets: inherit` added to a reusable workflow call.
type R5InheritedSecrets struct{}

func (R5InheritedSecrets) ID() string { return "R5" }

func (R5InheritedSecrets) Evaluate(ag *graph.AccessGraph) []graph.Finding {
	var findings []graph.Finding
	for _, rec := range ag.Grants {
		g := rec.Grant
		ev := rec.Evidence

		if g.Capability != graph.CapabilitySecretsInherit {
			continue
		}

		findings = append(findings, graph.Finding{
			RuleID:   "R5",
			Severity: graph.SeverityMedium,
			Title:    "Reusable workflow call uses secrets: inherit",
			Why:      "Every repository and environment secret available to the caller is passed to the called workflow, expanding the blast radius.",
			Fix:      "Pass only the specific secrets the called workflow needs via an explicit secrets: mapping.",
			Grant:    g,
			Evidence: ev,
		})
	}
	return findings
}
