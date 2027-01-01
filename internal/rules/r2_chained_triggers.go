package rules

import (
	"fmt"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

// R2ChainedTriggers detects workflow_run and issue_comment jobs that check out
// and run PR head code with secrets, write tokens, or unknown default permissions.
type R2ChainedTriggers struct{}

func (R2ChainedTriggers) ID() string { return "R2" }

func (R2ChainedTriggers) Evaluate(ag *graph.AccessGraph) []graph.Finding {
	var findings []graph.Finding
	for _, rec := range ag.Grants {
		g := rec.Grant
		ev := rec.Evidence

		if ev.Trigger != "workflow_run" && ev.Trigger != "issue_comment" {
			continue
		}
		if g.Code != graph.CodePRHead {
			continue
		}

		actorLabel := "a fork"
		if g.Actor == graph.ActorCommenter {
			actorLabel = "a commenter"
		}

		switch {
		case g.IsSecret():
			secret := g.SecretName()
			findings = append(findings, graph.Finding{
				RuleID:   "R2",
				Severity: graph.SeverityHigh,
				Title:    fmt.Sprintf("Code triggered by %s via %s can reach %s", actorLabel, ev.Trigger, secret),
				Why:      fmt.Sprintf("Untrusted PR code runs under %s with access to %s.", ev.Trigger, secret),
				Fix:      fmt.Sprintf("Avoid checking out untrusted PR head code inside %s jobs that hold secrets, or isolate execution in an unprivileged workflow.", ev.Trigger),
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
				RuleID:   "R2",
				Severity: graph.SeverityHigh,
				Title:    fmt.Sprintf("Code triggered by %s via %s can reach %s", actorLabel, ev.Trigger, capDesc),
				Why:      fmt.Sprintf("Untrusted PR code runs under %s with a write-scoped token.", ev.Trigger),
				Fix:      fmt.Sprintf("Restrict permissions to read-only or avoid executing untrusted PR code in %s.", ev.Trigger),
				Grant:    g,
				Evidence: ev,
			})
		case g.Capability == graph.CapabilityTokenDefault && g.Certainty == graph.CertaintyUnknown:
			findings = append(findings, graph.Finding{
				RuleID:   "R2",
				Severity: graph.SeverityHigh,
				Title:    fmt.Sprintf("Code triggered by %s via %s runs with unknown default token permissions", actorLabel, ev.Trigger),
				Why:      "No permissions block is set, so GITHUB_TOKEN may have write access depending on repository or organization defaults.",
				Fix:      "Add an explicit minimal permissions block and avoid executing untrusted PR code in privileged workflows.",
				Grant:    g,
				Evidence: ev,
			})
		}
	}
	return findings
}
