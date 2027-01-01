package rules

import (
	"fmt"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

// R7SelfHosted detects self-hosted runners reachable from fork pull requests.
type R7SelfHosted struct{}

func (R7SelfHosted) ID() string { return "R7" }

func (R7SelfHosted) Evaluate(ag *graph.AccessGraph) []graph.Finding {
	var findings []graph.Finding
	for _, rec := range ag.Grants {
		g := rec.Grant
		ev := rec.Evidence

		if g.Capability != graph.CapabilityRunnerSelfHosted {
			continue
		}
		if g.Actor != graph.ActorFork {
			continue
		}

		findings = append(findings, graph.Finding{
			RuleID:   "R7",
			Severity: graph.SeverityHigh,
			Title:    fmt.Sprintf("Self-hosted runner reachable from fork PR via %s", ev.Trigger),
			Why:      "External contributors can run arbitrary code on your self-hosted runner, risking persistent compromise, lateral movement, or theft of host credentials.",
			Fix:      "Use GitHub-hosted ephemeral runners for fork pull requests, or restrict self-hosted runners to private repositories and trusted triggers.",
			Grant:    g,
			Evidence: ev,
		})
	}
	return findings
}
