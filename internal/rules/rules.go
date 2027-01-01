package rules

import "github.com/devangc006/ci-access-diff/internal/graph"

// Rule inspects grants in an AccessGraph and emits risk findings.
type Rule interface {
	ID() string
	Evaluate(ag *graph.AccessGraph) []graph.Finding
}

// Registry runs a set of rules against an AccessGraph.
type Registry struct {
	rules []Rule
}

// NewRegistry creates a Registry with the given rules.
func NewRegistry(rules ...Rule) *Registry {
	return &Registry{rules: rules}
}

// DefaultRegistry returns all Stage 1-4 rules (R1-R7).
func DefaultRegistry() *Registry {
	return NewRegistry(
		R1PRTargetCheckout{},
		R2ChainedTriggers{},
		R3ScriptInjection{},
		R4TokenScopes{},
		R5InheritedSecrets{},
		R6UnpinnedActions{},
		R7SelfHosted{},
	)
}

// Evaluate runs all registered rules and attaches resulting findings to ag.Findings.
func (r *Registry) Evaluate(ag *graph.AccessGraph) {
	if ag == nil {
		return
	}
	for _, rule := range r.rules {
		for _, f := range rule.Evaluate(ag) {
			ag.Findings[f.Key()] = f
		}
	}
	dropCoveredTokenFindings(ag)
}

// dropCoveredTokenFindings removes R4 findings for grants already reported by R1 or R2.
func dropCoveredTokenFindings(ag *graph.AccessGraph) {
	for key := range ag.Findings {
		if key.RuleID != "R4" {
			continue
		}
		_, r1 := ag.Findings[graph.FindingKey{RuleID: "R1", Grant: key.Grant}]
		_, r2 := ag.Findings[graph.FindingKey{RuleID: "R2", Grant: key.Grant}]
		if r1 || r2 {
			delete(ag.Findings, key)
		}
	}
}
