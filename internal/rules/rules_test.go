package rules

import (
	"testing"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

func TestR1DetectsPRTargetSecretAndWriteToken(t *testing.T) {
	ag := graph.NewAccessGraph()
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor:      graph.ActorFork,
			Code:       graph.CodePRHead,
			Capability: "secret:NPM_TOKEN",
			Workflow:   "ci.yml",
			Job:        "test",
			Certainty:  graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "pull_request_target"},
	})
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor:      graph.ActorFork,
			Code:       graph.CodePRHead,
			Capability: "token:contents:write",
			Workflow:   "ci.yml",
			Job:        "test",
			Certainty:  graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "pull_request_target"},
	})
	// Non-R1 trigger (workflow_run belongs to R2).
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor:      graph.ActorFork,
			Code:       graph.CodePRHead,
			Capability: "secret:OTHER",
			Workflow:   "other.yml",
			Job:        "job",
			Certainty:  graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "workflow_run"},
	})

	findings := (R1PRTargetCheckout{}).Evaluate(ag)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "R1" || f.Severity != graph.SeverityHigh {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
}

func TestR4DetectsWriteScopesAndIDToken(t *testing.T) {
	ag := graph.NewAccessGraph()
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor:      graph.ActorWriter,
			Code:       graph.CodeBase,
			Capability: "token:contents:write",
			Workflow:   "release.yml",
			Job:        "publish",
			Certainty:  graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "push"},
	})
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor:      graph.ActorWriter,
			Code:       graph.CodeBase,
			Capability: "token:id-token:write",
			Workflow:   "deploy.yml",
			Job:        "deploy",
			Certainty:  graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "push"},
	})
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor:      graph.ActorWriter,
			Code:       graph.CodeBase,
			Capability: "secret:API_KEY",
			Workflow:   "deploy.yml",
			Job:        "deploy",
			Certainty:  graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "push"},
	})

	findings := (R4TokenScopes{}).Evaluate(ag)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "R4" || f.Severity != graph.SeverityMedium {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
}

func TestR2DetectsWorkflowRunAndIssueComment(t *testing.T) {
	ag := graph.NewAccessGraph()
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorFork, Code: graph.CodePRHead, Capability: "secret:NPM_TOKEN",
			Workflow: "ci.yml", Job: "process", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "workflow_run"},
	})
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorCommenter, Code: graph.CodePRHead, Capability: "token:contents:write",
			Workflow: "bot.yml", Job: "reply", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "issue_comment"},
	})
	// pull_request_target belongs to R1, not R2.
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorFork, Code: graph.CodePRHead, Capability: "secret:OTHER",
			Workflow: "pr.yml", Job: "test", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "pull_request_target"},
	})

	findings := (R2ChainedTriggers{}).Evaluate(ag)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "R2" || f.Severity != graph.SeverityHigh {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
}

func TestR3SeverityDependsOnPrivilege(t *testing.T) {
	ag := graph.NewAccessGraph()
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorFork, Code: graph.CodeEventText,
			Capability: graph.CapabilityInjectionPrivPrefix + "github.event.pull_request.title",
			Workflow:   "ci.yml", Job: "priv", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "pull_request_target", PrivilegedAccess: true},
	})
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorWriter, Code: graph.CodeEventText,
			Capability: graph.CapabilityInjectionPrefix + "github.event.pull_request.title",
			Workflow:   "ci.yml", Job: "unpriv", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "pull_request"},
	})

	findings := (R3ScriptInjection{}).Evaluate(ag)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	got := make(map[string]string)
	for _, f := range findings {
		got[f.Grant.Job] = f.Severity
	}
	if got["priv"] != graph.SeverityHigh || got["unpriv"] != graph.SeverityMedium {
		t.Fatalf("unexpected severities: %+v", got)
	}
}

func TestR5DetectsSecretsInherit(t *testing.T) {
	ag := graph.NewAccessGraph()
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorWriter, Code: graph.CodeBase,
			Capability: graph.CapabilitySecretsInherit,
			Workflow:   "caller.yml", Job: "call", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "push"},
	})

	findings := (R5InheritedSecrets{}).Evaluate(ag)
	if len(findings) != 1 || findings[0].RuleID != "R5" || findings[0].Severity != graph.SeverityMedium {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestR6DetectsUnpinnedActions(t *testing.T) {
	ag := graph.NewAccessGraph()
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorWriter, Code: graph.CodeThirdPart,
			Capability: graph.CapabilityActionPrefix + "thirdparty/action@v2",
			Workflow:   "ci.yml", Job: "deploy", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "push"},
	})

	findings := (R6UnpinnedActions{}).Evaluate(ag)
	if len(findings) != 1 || findings[0].RuleID != "R6" || findings[0].Severity != graph.SeverityMedium {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestR7DetectsSelfHostedOnlyForForkActor(t *testing.T) {
	ag := graph.NewAccessGraph()
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorFork, Code: graph.CodePRHead,
			Capability: graph.CapabilityRunnerSelfHosted,
			Workflow:   "ci.yml", Job: "test", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "pull_request"},
	})
	ag.AddGrant(graph.GrantRecord{
		Grant: graph.Grant{
			Actor: graph.ActorWriter, Code: graph.CodeBase,
			Capability: graph.CapabilityRunnerSelfHosted,
			Workflow:   "deploy.yml", Job: "deploy", Certainty: graph.CertaintyConfirmed,
		},
		Evidence: graph.Evidence{Trigger: "push"},
	})

	findings := (R7SelfHosted{}).Evaluate(ag)
	if len(findings) != 1 || findings[0].RuleID != "R7" || findings[0].Severity != graph.SeverityHigh {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
