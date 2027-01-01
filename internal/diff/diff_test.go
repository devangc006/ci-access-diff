package diff

import (
	"testing"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

func TestCompareLineMoveInvariant(t *testing.T) {
	g := graph.Grant{
		Actor:      graph.ActorFork,
		Code:       graph.CodePRHead,
		Capability: "secret:NPM_TOKEN",
		Workflow:   "ci.yml",
		Job:        "test",
		Certainty:  graph.CertaintyConfirmed,
	}
	base := graph.NewAccessGraph()
	base.AddGrant(graph.GrantRecord{Grant: g, Evidence: graph.Evidence{Line: 10, Trigger: "pull_request_target"}})
	base.Findings[graph.FindingKey{RuleID: "R1", Grant: g}] = graph.Finding{
		RuleID: "R1", Severity: graph.SeverityHigh, Grant: g, Evidence: graph.Evidence{Line: 10},
	}

	head := graph.NewAccessGraph()
	head.AddGrant(graph.GrantRecord{Grant: g, Evidence: graph.Evidence{Line: 42, Trigger: "pull_request_target"}})
	head.Findings[graph.FindingKey{RuleID: "R1", Grant: g}] = graph.Finding{
		RuleID: "R1", Severity: graph.SeverityHigh, Grant: g, Evidence: graph.Evidence{Line: 42},
	}

	res := Compare(base, head)
	if len(res.AddedGrants) != 0 || len(res.RemovedGrants) != 0 || len(res.AddedFindings) != 0 || len(res.RemovedFindings) != 0 {
		t.Fatalf("expected empty diff on line move, got %+v", res)
	}
}

func TestCompareAddedRemovedAndThreshold(t *testing.T) {
	oldG := graph.Grant{Actor: graph.ActorWriter, Code: graph.CodeBase, Capability: "token:issues:write", Workflow: "ci.yml", Job: "a", Certainty: graph.CertaintyConfirmed}
	newG := graph.Grant{Actor: graph.ActorWriter, Code: graph.CodeBase, Capability: "token:contents:write", Workflow: "ci.yml", Job: "a", Certainty: graph.CertaintyConfirmed}

	base := graph.NewAccessGraph()
	base.AddGrant(graph.GrantRecord{Grant: oldG})
	base.Findings[graph.FindingKey{RuleID: "R4", Grant: oldG}] = graph.Finding{RuleID: "R4", Severity: graph.SeverityMedium, Grant: oldG}

	head := graph.NewAccessGraph()
	head.AddGrant(graph.GrantRecord{Grant: newG})
	head.Findings[graph.FindingKey{RuleID: "R4", Grant: newG}] = graph.Finding{RuleID: "R4", Severity: graph.SeverityMedium, Grant: newG}

	res := Compare(base, head)
	if len(res.AddedFindings) != 1 || len(res.RemovedFindings) != 1 {
		t.Fatalf("expected 1 added and 1 removed finding, got %+v", res)
	}
	if res.ExceedsThreshold("high") {
		t.Fatal("medium finding should not exceed high threshold")
	}
	if !res.ExceedsThreshold("medium") {
		t.Fatal("medium finding should meet medium threshold")
	}
	if res.ExceedsThreshold("none") {
		t.Fatal("threshold none should never fail")
	}
}

func TestCompareEscalationNotReportedAsRemoved(t *testing.T) {
	narrow := graph.Grant{Actor: graph.ActorWriter, Code: graph.CodeBase, Capability: "secret:NPM_TOKEN", Workflow: "ci.yml", Job: "test", Certainty: graph.CertaintyConfirmed}
	wide := graph.Grant{Actor: graph.ActorFork, Code: graph.CodePRHead, Capability: "secret:NPM_TOKEN", Workflow: "ci.yml", Job: "test", Certainty: graph.CertaintyConfirmed}

	base := graph.NewAccessGraph()
	base.AddGrant(graph.GrantRecord{Grant: narrow})
	head := graph.NewAccessGraph()
	head.AddGrant(graph.GrantRecord{Grant: wide})

	res := Compare(base, head)
	if len(res.AddedGrants) != 1 || res.AddedGrants[0].Grant != wide {
		t.Fatalf("expected widened grant %+v in AddedGrants, got %+v", wide, res.AddedGrants)
	}
	if len(res.RemovedGrants) != 0 {
		t.Fatalf("expected escalation not to be reported as RemovedGrants, got %+v", res.RemovedGrants)
	}

	// Narrowing in the reverse direction SHOULD be reported as RemovedGrants.
	rev := Compare(head, base)
	if len(rev.RemovedGrants) != 1 || rev.RemovedGrants[0].Grant != wide {
		t.Fatalf("expected narrowing to report old wide grant as removed, got %+v", rev.RemovedGrants)
	}
}

func TestCompareJobRenameDoesNotReportNewAccess(t *testing.T) {
	base := graph.NewAccessGraph()
	base.AddGrant(graph.GrantRecord{Grant: graph.Grant{
		Actor: graph.ActorWriter, Code: graph.CodeBase, Capability: "secret:NPM_TOKEN",
		Workflow: "ci.yml", Job: "build_old", Certainty: graph.CertaintyConfirmed,
	}})
	base.AddGrant(graph.GrantRecord{Grant: graph.Grant{
		Actor: graph.ActorWriter, Code: graph.CodeBase, Capability: "token:contents:write",
		Workflow: "ci.yml", Job: "build_old", Certainty: graph.CertaintyConfirmed,
	}})

	head := graph.NewAccessGraph()
	head.AddGrant(graph.GrantRecord{Grant: graph.Grant{
		Actor: graph.ActorWriter, Code: graph.CodeBase, Capability: "secret:NPM_TOKEN",
		Workflow: "ci.yml", Job: "build_new", Certainty: graph.CertaintyConfirmed,
	}})
	head.AddGrant(graph.GrantRecord{Grant: graph.Grant{
		Actor: graph.ActorWriter, Code: graph.CodeBase, Capability: "token:contents:write",
		Workflow: "ci.yml", Job: "build_new", Certainty: graph.CertaintyConfirmed,
	}})

	res := Compare(base, head)
	if len(res.AddedGrants) != 0 || len(res.RemovedGrants) != 0 {
		t.Fatalf("expected renamed job to match without new/removed grants, got %+v", res)
	}
}

func TestExceedsThresholdHighRequiresConfirmed(t *testing.T) {
	possibleHigh := Result{
		AddedFindings: []graph.Finding{
			{RuleID: "R1", Severity: graph.SeverityHigh, Grant: graph.Grant{Certainty: graph.CertaintyPossible}},
		},
	}
	if possibleHigh.ExceedsThreshold("high") {
		t.Fatal("possible High finding should not fail default high threshold")
	}

	unknownHigh := Result{
		AddedFindings: []graph.Finding{
			{RuleID: "R1", Severity: graph.SeverityHigh, Grant: graph.Grant{Certainty: graph.CertaintyUnknown}},
		},
	}
	if unknownHigh.ExceedsThreshold("high") {
		t.Fatal("unknown High finding should not fail default high threshold")
	}

	confirmedHigh := Result{
		AddedFindings: []graph.Finding{
			{RuleID: "R1", Severity: graph.SeverityHigh, Grant: graph.Grant{Certainty: graph.CertaintyConfirmed}},
		},
	}
	if !confirmedHigh.ExceedsThreshold("high") {
		t.Fatal("confirmed High finding must fail default high threshold")
	}
}
