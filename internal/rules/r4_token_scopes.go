package rules

import (
	"fmt"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

// R4TokenScopes detects new GITHUB_TOKEN write scopes or id-token: write.
type R4TokenScopes struct{}

func (R4TokenScopes) ID() string { return "R4" }

func (R4TokenScopes) Evaluate(ag *graph.AccessGraph) []graph.Finding {
	var findings []graph.Finding
	for _, rec := range ag.Grants {
		g := rec.Grant
		ev := rec.Evidence

		if !g.IsWriteToken() {
			continue
		}

		scope := g.TokenScope()
		var title, why, fix string
		switch scope {
		case "id-token":
			title = "Job grants OIDC token minting (id-token: write)"
			why = "This job can request OIDC JWTs to authenticate to external cloud providers or services."
			fix = "Scope id-token: write only to the specific job that needs OIDC federation, and prefer explicit least-privilege permissions."
		case "all":
			title = "Job grants all token write scopes (permissions: write-all)"
			why = "write-all gives GITHUB_TOKEN write access to every supported repository permission scope."
			fix = "Replace write-all with explicit least-privilege permissions for only the scopes this job requires."
		default:
			title = fmt.Sprintf("Job grants GITHUB_TOKEN %s: write", scope)
			why = fmt.Sprintf("Code running in this job can modify repository resources covered by the %s scope.", scope)
			fix = fmt.Sprintf("Set %s: read unless this job needs to write to it.", scope)
		}

		findings = append(findings, graph.Finding{
			RuleID:   "R4",
			Severity: graph.SeverityMedium,
			Title:    title,
			Why:      why,
			Fix:      fix,
			Grant:    g,
			Evidence: ev,
		})
	}
	return findings
}
