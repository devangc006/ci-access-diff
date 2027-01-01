package rules

import (
	"fmt"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

// R1PRTargetCheckout detects pull_request_target jobs that check out and run
// PR head code with access to secrets or a write GITHUB_TOKEN (or unknown
// default token permissions).
type R1PRTargetCheckout struct{}

func (R1PRTargetCheckout) ID() string { return "R1" }

func (R1PRTargetCheckout) Evaluate(ag *graph.AccessGraph) []graph.Finding {
	var findings []graph.Finding
	for _, rec := range ag.Grants {
		g := rec.Grant
		ev := rec.Evidence

		if ev.Trigger != "pull_request_target" {
			continue
		}
		if g.Actor != graph.ActorFork || g.Code != graph.CodePRHead {
			continue
		}

		switch {
		case g.IsSecret():
			secret := g.SecretName()
			findings = append(findings, graph.Finding{
				RuleID:   "R1",
				Severity: graph.SeverityHigh,
				Title:    fmt.Sprintf("Code from a fork can now reach %s", secret),
				Why:      "Untrusted code from the pull request runs under pull_request_target and can read this secret.",
				Fix:      "Run tests under pull_request, or remove the secret from this job.",
				Grant:    g,
				Evidence: ev,
			})
		case g.IsWriteToken():
			scope := g.TokenScope()
			capDesc := fmt.Sprintf("GITHUB_TOKEN (%s: write)", scope)
			if scope == "all" {
				capDesc = "GITHUB_TOKEN (write-all)"
			}
			findings = append(findings, graph.Finding{
				RuleID:   "R1",
				Severity: graph.SeverityHigh,
				Title:    fmt.Sprintf("Code from a fork can now reach %s", capDesc),
				Why:      "Untrusted code from the pull request runs under pull_request_target with a write-scoped token.",
				Fix:      "Run untrusted code under pull_request, or restrict permissions to read-only.",
				Grant:    g,
				Evidence: ev,
			})
		case g.Capability == graph.CapabilityTokenDefault && g.Certainty == graph.CertaintyUnknown:
			findings = append(findings, graph.Finding{
				RuleID:   "R1",
				Severity: graph.SeverityHigh,
				Title:    "Code from a fork runs under pull_request_target with unknown default token permissions",
				Why:      "No permissions block is set, so GITHUB_TOKEN may have write access depending on repository or organization defaults.",
				Fix:      "Run untrusted code under pull_request, or add an explicit minimal permissions block.",
				Grant:    g,
				Evidence: ev,
			})
		}
	}
	return findings
}
