package rules

import (
	"fmt"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

// R3ScriptInjection detects untrusted event text (e.g. PR title, body, comment body)
// interpolated directly into shell commands inside `run:`.
type R3ScriptInjection struct{}

func (R3ScriptInjection) ID() string { return "R3" }

func (R3ScriptInjection) Evaluate(ag *graph.AccessGraph) []graph.Finding {
	var findings []graph.Finding
	for _, rec := range ag.Grants {
		g := rec.Grant
		ev := rec.Evidence

		if !g.IsScriptInjection() {
			continue
		}

		expr := g.InjectedExpr()
		sev := graph.SeverityMedium
		why := fmt.Sprintf("Event text (%s) is interpolated directly into a shell command before execution, allowing arbitrary shell injection.", expr)
		if g.IsPrivilegedInjection() {
			sev = graph.SeverityHigh
			why = fmt.Sprintf("Event text (%s) is interpolated directly into a shell command in a job holding secrets or write permissions, allowing arbitrary code execution with privileged access.", expr)
		}

		findings = append(findings, graph.Finding{
			RuleID:   "R3",
			Severity: sev,
			Title:    fmt.Sprintf("Untrusted event text (%s) interpolated directly inside run:", expr),
			Why:      why,
			Fix:      "Pass the expression through a step env: variable and reference it as a quoted shell variable (e.g. \"$VAR\").",
			Grant:    g,
			Evidence: ev,
		})
	}
	return findings
}
