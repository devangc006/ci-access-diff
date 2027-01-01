package graph

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/devangc006/ci-access-diff/internal/parser"
	"github.com/devangc006/ci-access-diff/internal/resolver"
	"github.com/rhysd/actionlint"
)

var (
	exprBlockRE      = regexp.MustCompile(`\$\{\{([^}]*)\}\}`)
	secretDotRE      = regexp.MustCompile(`\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)`)
	secretBracketRE  = regexp.MustCompile(`\bsecrets\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\]`)
	ghPRCheckoutRE   = regexp.MustCompile(`(?i)\bgh\s+pr\s+checkout\b`)
	gitPRHeadFetchRE = regexp.MustCompile(`(?i)\bgit\s+fetch\b.*refs/pull/`)
	untrustedExprRE  = regexp.MustCompile(`(?i)\b(github\.event\.pull_request\.title|github\.event\.pull_request\.body|github\.event\.pull_request\.head\.ref|github\.event\.pull_request\.head\.label|github\.event\.issue\.title|github\.event\.issue\.body|github\.event\.comment\.body|github\.event\.review\.body|github\.event\.review_comment\.body|github\.event\.discussion\.title|github\.event\.discussion\.body|github\.event\.pages\.[0-9*]+\.page_name|github\.event\.head_commit\.message|github\.event\.head_commit\.author\.name|github\.event\.head_commit\.author\.email|github\.event\.commits\.[0-9*]+\.message|github\.event\.commits\.[0-9*]+\.author\.name|github\.event\.commits\.[0-9*]+\.author\.email|github\.head_ref)\b`)
	fullCommitSHARE  = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

type triggerModel struct {
	eventName    string
	actor        string
	privilegedPR bool // true for pull_request_target / workflow_run / issue_comment
	allowsFork   bool
}

type secretRef struct {
	name      string
	location  string // "env", "with", "run"
	stepName  string
	stepLine  int
	condition string
	pathExtra []string
}

type injectionRef struct {
	expr      string
	stepName  string
	stepLine  int
	condition string
	pathExtra []string
}

type checkoutInfo struct {
	isPRHead      bool
	line          int
	stepName      string
	condition     string
	desc          string
	checkoutRef   string // e.g. "v7", "v4", or SHA
	allowUnsafePR bool
	viaRunScript  bool
	isArtifactDL  bool
	pathExtra     []string
}

type execInfo struct {
	stepName  string
	line      int
	condition string
	pathExtra []string
}

type flatStep struct {
	label     string
	line      int
	condition string
	uses      string
	with      map[string]string
	env       map[string]string
	run       string
	isAction  bool
	isRun     bool
	pathExtra []string
}

// Build constructs an AccessGraph without following reusable workflows or composite actions.
func Build(workflows []*parser.ParsedWorkflow) *AccessGraph {
	return BuildWithResolver(context.Background(), workflows, nil)
}

// BuildWithResolver constructs an AccessGraph, optionally resolving local reusable
// workflows and composite actions via res.
func BuildWithResolver(ctx context.Context, workflows []*parser.ParsedWorkflow, res *resolver.Resolver) *AccessGraph {
	ag := NewAccessGraph()
	for _, wf := range workflows {
		if wf == nil || wf.AST == nil {
			continue
		}
		buildWorkflow(ctx, ag, wf, res)
	}
	return ag
}

func buildWorkflow(ctx context.Context, ag *AccessGraph, wf *parser.ParsedWorkflow, res *resolver.Resolver) {
	triggers := extractTriggers(wf.AST.On)
	if len(triggers) == 0 {
		return
	}

	wfSecrets := collectEnvSecrets(wf.AST.Env, "env", "", 0, "")

	jobIDs := make([]string, 0, len(wf.AST.Jobs))
	for id := range wf.AST.Jobs {
		jobIDs = append(jobIDs, id)
	}
	sort.Strings(jobIDs)

	for _, jobID := range jobIDs {
		job := wf.AST.Jobs[jobID]
		if job == nil {
			continue
		}
		displayJobID := jobDisplayID(jobID, job)
		jobCond := conditionString(job.If)

		for _, trig := range triggers {
			basePrefix := []string{wf.Name, trig.eventName, fmt.Sprintf("job %s", displayJobID)}
			visited := map[string]bool{
				wf.Name:                        true,
				".github/workflows/" + wf.Name: true,
			}
			if wf.Path != "" {
				visited[wf.Path] = true
			}

			// Under standard pull_request, fork PRs receive a read-only token and no
			// secrets by default, so skip privileged grants — EXCEPT self-hosted
			// runners (R7), which execute fork code directly on the runner host.
			if trig.eventName == "pull_request" && trig.actor == ActorFork {
				if isSelfHostedRunner(job.RunsOn) {
					emitSelfHostedGrant(ag, wf.Name, displayJobID, job, trig, basePrefix, jobCond, CodePRHead)
				}
				continue
			}

			emitJobGrants(ctx, ag, wf.Name, displayJobID, wf.AST.Permissions, wfSecrets, job, trig, basePrefix, jobCond, res, visited, 0, true, nil)
		}
	}
}

func emitJobGrants(
	ctx context.Context,
	ag *AccessGraph,
	ownerWF string,
	ownerJob string,
	wfPerms *actionlint.Permissions,
	wfSecrets []secretRef,
	job *actionlint.Job,
	trig triggerModel,
	pathPrefix []string,
	inheritedCond string,
	res *resolver.Resolver,
	visited map[string]bool,
	depth int,
	allowAllSecrets bool,
	allowedSecrets map[string]bool,
) {
	jobCond := joinConditions(inheritedCond, conditionString(job.If))
	perms, permLine, permsDeclared := effectivePermissions(wfPerms, job.Permissions)

	// Handle reusable workflow calls (jobs.<id>.uses).
	if job.WorkflowCall != nil {
		uses := ""
		if job.WorkflowCall.Uses != nil {
			uses = job.WorkflowCall.Uses.Value
		}
		callPath := appendPath(pathPrefix, fmt.Sprintf("uses %s", uses))

		// R5: secrets: inherit passes all repository secrets to the called workflow.
		if job.WorkflowCall.InheritSecrets {
			certainty := CertaintyConfirmed
			if !isTrivialAlwaysTrue(jobCond) {
				certainty = CertaintyPossible
			}
			ag.AddGrant(GrantRecord{
				Grant: Grant{
					Actor:      trig.actor,
					Code:       CodeBase,
					Capability: CapabilitySecretsInherit,
					Workflow:   ownerWF,
					Job:        ownerJob,
					Certainty:  certainty,
				},
				Evidence: Evidence{
					Line:             jobLine(job),
					Trigger:          trig.eventName,
					Path:             appendPath(callPath, "secrets: inherit"),
					Condition:        jobCond,
					PrivilegedPR:     trig.privilegedPR,
					PrivilegedAccess: true,
				},
			})
		}

		// Record any caller-declared write permissions on the calling job.
		if permsDeclared {
			for _, scope := range perms {
				certainty := CertaintyConfirmed
				if !isTrivialAlwaysTrue(jobCond) {
					certainty = CertaintyPossible
				}
				ag.AddGrant(GrantRecord{
					Grant: Grant{
						Actor:      trig.actor,
						Code:       CodeBase,
						Capability: scope,
						Workflow:   ownerWF,
						Job:        ownerJob,
						Certainty:  certainty,
					},
					Evidence: Evidence{
						Line:             permLine,
						Trigger:          trig.eventName,
						Path:             appendPath(callPath, scope),
						Condition:        jobCond,
						PrivilegedPR:     trig.privilegedPR,
						PrivilegedAccess: true,
					},
				})
			}
		}

		// Resolve local reusable workflows recursively with depth and cycle guards.
		if resolver.IsLocalRef(uses) {
			if res == nil {
				ag.AddUnresolved(fmt.Sprintf("%s: reusable workflow %s not resolved (no resolver)", ownerWF, uses))
			} else if depth >= resolver.MaxDepth {
				ag.AddUnresolved(fmt.Sprintf("%s: reusable workflow %s exceeded max depth (%d)", ownerWF, uses, resolver.MaxDepth))
			} else {
				calledWF, err := res.ResolveWorkflow(ctx, uses)
				if err != nil {
					ag.AddUnresolved(fmt.Sprintf("%s: failed to resolve reusable workflow %s: %v", ownerWF, uses, err))
				} else if calledWF != nil && calledWF.AST != nil && visited[calledWF.Path] {
					ag.AddUnresolved(fmt.Sprintf("%s: cycle detected calling reusable workflow %s", ownerWF, uses))
				} else if calledWF != nil && calledWF.AST != nil {
					nextVisited := copyVisited(visited, calledWF.Path)
					childAllowAll := job.WorkflowCall.InheritSecrets
					var childAllowed map[string]bool
					if !childAllowAll && len(job.WorkflowCall.Secrets) > 0 {
						childAllowed = make(map[string]bool, len(job.WorkflowCall.Secrets))
						for k, s := range job.WorkflowCall.Secrets {
							childAllowed[strings.ToLower(k)] = true
							if s != nil && s.Value != nil {
								for _, n := range extractSecretNames(s.Value.Value) {
									childAllowed[strings.ToLower(n)] = true
								}
							}
						}
					}
					// Intersect with parent allowed set when nested inside an explicit-secrets caller.
					if !allowAllSecrets {
						childAllowAll = false
						if childAllowed == nil {
							childAllowed = make(map[string]bool)
						} else {
							filtered := make(map[string]bool)
							for k := range childAllowed {
								if allowedSecrets[k] {
									filtered[k] = true
								}
							}
							childAllowed = filtered
						}
					}

					calledWFSecrets := collectEnvSecrets(calledWF.AST.Env, "env", "", 0, "")
					calleeJobIDs := make([]string, 0, len(calledWF.AST.Jobs))
					for cid := range calledWF.AST.Jobs {
						calleeJobIDs = append(calleeJobIDs, cid)
					}
					sort.Strings(calleeJobIDs)
					for _, cid := range calleeJobIDs {
						cjob := calledWF.AST.Jobs[cid]
						if cjob == nil {
							continue
						}
						cDisplay := jobDisplayID(cid, cjob)
						cPrefix := appendPath(callPath, fmt.Sprintf("job %s", cDisplay))
						emitJobGrants(ctx, ag, ownerWF, ownerJob, calledWF.AST.Permissions, calledWFSecrets, cjob, trig, cPrefix, jobCond, res, nextVisited, depth+1, childAllowAll, childAllowed)
					}
				}
			}
		}
		return
	}

	steps := flattenSteps(ctx, ag, ownerWF, job.Steps, res, nil, copyVisited(visited, ""), depth)
	checkout, execAfter := inspectFlatSteps(trig.eventName, steps)
	jobSecrets := collectFlatJobSecrets(wfSecrets, job, steps)
	if !allowAllSecrets {
		var filtered []secretRef
		for _, s := range jobSecrets {
			if allowedSecrets[strings.ToLower(s.name)] {
				filtered = append(filtered, s)
			}
		}
		jobSecrets = filtered
	}

	injections := collectInjections(steps)

	code := CodeBase
	if checkout.isPRHead && execAfter != nil {
		code = CodePRHead
	}

	// R7: Self-hosted runner reachable from fork PRs (pull_request_target, workflow_run, etc.).
	if trig.actor == ActorFork && isSelfHostedRunner(job.RunsOn) {
		emitSelfHostedGrant(ag, ownerWF, ownerJob, job, trig, pathPrefix, jobCond, code)
	}

	hasSecrets := len(jobSecrets) > 0 || (!allowAllSecrets && len(allowedSecrets) > 0)
	hasPrivilegedAccess := len(perms) > 0 || hasSecrets

	checkoutNote := ""
	blockedByCheckout := checkout.isPRHead && !checkout.viaRunScript && !checkout.isArtifactDL &&
		(trig.eventName == "pull_request_target" || trig.eventName == "workflow_run") &&
		checkoutBlocksForkPR(checkout.checkoutRef) && !checkout.allowUnsafePR
	if blockedByCheckout {
		checkoutNote = "this actions/checkout version blocks common fork PR checkouts unless allow-unsafe-pr-checkout: true"
	}

	// Emit permission grants (or unknown default sentinel when omitted).
	if permsDeclared {
		for _, scope := range perms {
			certainty := baseCertainty(jobCond, checkout, execAfter, "")
			if blockedByCheckout && certainty == CertaintyConfirmed {
				certainty = CertaintyPossible
			}
			path := buildTokenPath(pathPrefix, checkout, execAfter, scope)
			line := permLine
			if checkout.isPRHead && execAfter != nil {
				line = execAfter.line
			}
			ag.AddGrant(GrantRecord{
				Grant: Grant{
					Actor:      trig.actor,
					Code:       code,
					Capability: scope,
					Workflow:   ownerWF,
					Job:        ownerJob,
					Certainty:  certainty,
				},
				Evidence: Evidence{
					Line:             line,
					Trigger:          trig.eventName,
					Path:             path,
					CheckoutLine:     checkout.line,
					ExecStep:         execStepLabel(execAfter),
					ExecLine:         execStepLine(execAfter),
					Condition:        joinConditions(jobCond, checkout.condition, execStepCondition(execAfter)),
					CheckoutNote:     checkoutNote,
					PrivilegedPR:     trig.privilegedPR,
					PrivilegedAccess: true,
				},
			})
		}
	} else {
		line := jobLine(job)
		path := buildTokenPath(pathPrefix, checkout, execAfter, CapabilityTokenDefault)
		ag.AddGrant(GrantRecord{
			Grant: Grant{
				Actor:      trig.actor,
				Code:       code,
				Capability: CapabilityTokenDefault,
				Workflow:   ownerWF,
				Job:        ownerJob,
				Certainty:  CertaintyUnknown,
			},
			Evidence: Evidence{
				Line:         line,
				Trigger:      trig.eventName,
				Path:         path,
				CheckoutLine: checkout.line,
				ExecStep:     execStepLabel(execAfter),
				ExecLine:     execStepLine(execAfter),
				Condition:    joinConditions(jobCond, checkout.condition, execStepCondition(execAfter)),
				CheckoutNote: checkoutNote,
				PrivilegedPR: trig.privilegedPR,
			},
		})
	}

	// Emit secret grants for every named secret referenced by the job (or its composite actions).
	for _, sec := range jobSecrets {
		certainty := baseCertainty(jobCond, checkout, execAfter, sec.condition)
		if blockedByCheckout && certainty == CertaintyConfirmed {
			certainty = CertaintyPossible
		}
		line := sec.stepLine
		if line == 0 {
			line = jobLine(job)
		}
		path := buildSecretPath(pathPrefix, checkout, execAfter, sec)
		ag.AddGrant(GrantRecord{
			Grant: Grant{
				Actor:      trig.actor,
				Code:       code,
				Capability: CapabilitySecretPrefix + sec.name,
				Workflow:   ownerWF,
				Job:        ownerJob,
				Certainty:  certainty,
			},
			Evidence: Evidence{
				Line:             line,
				Trigger:          trig.eventName,
				Path:             path,
				CheckoutLine:     checkout.line,
				ExecStep:         execStepLabel(execAfter),
				ExecLine:         execStepLine(execAfter),
				SecretLocation:   sec.location,
				Condition:        joinConditions(jobCond, checkout.condition, execStepCondition(execAfter), sec.condition),
				CheckoutNote:     checkoutNote,
				PrivilegedPR:     trig.privilegedPR,
				PrivilegedAccess: true,
			},
		})
	}

	// R3: Emit script injection grants when untrusted event text is placed directly in run:.
	for _, inj := range injections {
		certainty := CertaintyConfirmed
		if !isTrivialAlwaysTrue(joinConditions(jobCond, inj.condition)) {
			certainty = CertaintyPossible
		}
		capPrefix := CapabilityInjectionPrefix
		if hasPrivilegedAccess {
			capPrefix = CapabilityInjectionPrivPrefix
		}
		path := appendPath(pathPrefix, inj.pathExtra...)
		path = appendPath(path, fmt.Sprintf("%s interpolates %s in run", inj.stepName, inj.expr))
		ag.AddGrant(GrantRecord{
			Grant: Grant{
				Actor:      trig.actor,
				Code:       CodeEventText,
				Capability: capPrefix + inj.expr,
				Workflow:   ownerWF,
				Job:        ownerJob,
				Certainty:  certainty,
			},
			Evidence: Evidence{
				Line:             inj.stepLine,
				Trigger:          trig.eventName,
				Path:             path,
				Condition:        joinConditions(jobCond, inj.condition),
				EventExpr:        inj.expr,
				PrivilegedPR:     trig.privilegedPR,
				PrivilegedAccess: hasPrivilegedAccess,
			},
		})
	}

	// R6: Emit grants for unpinned third-party actions in jobs that hold secrets.
	if hasSecrets {
		seenActions := make(map[string]bool)
		for _, step := range steps {
			if !step.isAction || !isUnpinnedThirdPartyAction(step.uses) {
				continue
			}
			if seenActions[step.uses] {
				continue
			}
			seenActions[step.uses] = true
			certainty := CertaintyConfirmed
			if !isTrivialAlwaysTrue(joinConditions(jobCond, step.condition)) {
				certainty = CertaintyPossible
			}
			path := appendPath(pathPrefix, step.pathExtra...)
			path = appendPath(path, fmt.Sprintf("uses %s (unpinned ref)", step.uses))
			ag.AddGrant(GrantRecord{
				Grant: Grant{
					Actor:      trig.actor,
					Code:       CodeThirdPart,
					Capability: CapabilityActionPrefix + step.uses,
					Workflow:   ownerWF,
					Job:        ownerJob,
					Certainty:  certainty,
				},
				Evidence: Evidence{
					Line:             step.line,
					Trigger:          trig.eventName,
					Path:             path,
					Condition:        joinConditions(jobCond, step.condition),
					PrivilegedPR:     trig.privilegedPR,
					PrivilegedAccess: true,
				},
			})
		}
	}
}

func emitSelfHostedGrant(ag *AccessGraph, ownerWF, ownerJob string, job *actionlint.Job, trig triggerModel, pathPrefix []string, jobCond, code string) {
	certainty := CertaintyConfirmed
	if !isTrivialAlwaysTrue(jobCond) {
		certainty = CertaintyPossible
	}
	ag.AddGrant(GrantRecord{
		Grant: Grant{
			Actor:      trig.actor,
			Code:       code,
			Capability: CapabilityRunnerSelfHosted,
			Workflow:   ownerWF,
			Job:        ownerJob,
			Certainty:  certainty,
		},
		Evidence: Evidence{
			Line:         jobLine(job),
			Trigger:      trig.eventName,
			Path:         appendPath(pathPrefix, "runs-on: self-hosted"),
			Condition:    jobCond,
			PrivilegedPR: trig.privilegedPR,
		},
	})
}

func isSelfHostedRunner(r *actionlint.Runner) bool {
	if r == nil {
		return false
	}
	for _, lbl := range r.Labels {
		if lbl != nil && strings.EqualFold(strings.TrimSpace(lbl.Value), "self-hosted") {
			return true
		}
	}
	return false
}

func isUnpinnedThirdPartyAction(uses string) bool {
	trimmed := strings.TrimSpace(uses)
	if trimmed == "" || resolver.IsLocalRef(trimmed) || strings.HasPrefix(strings.ToLower(trimmed), "docker://") {
		return false
	}
	at := strings.LastIndexByte(trimmed, '@')
	if at <= 0 || at == len(trimmed)-1 {
		return false
	}
	owner, _, _ := strings.Cut(strings.ToLower(trimmed), "/")
	if owner == "actions" || owner == "github" {
		return false
	}
	ref := trimmed[at+1:]
	return !fullCommitSHARE.MatchString(ref)
}

func flattenSteps(ctx context.Context, ag *AccessGraph, ownerWF string, steps []*actionlint.Step, res *resolver.Resolver, pathExtra []string, visited map[string]bool, depth int) []flatStep {
	var out []flatStep
	for _, step := range steps {
		if step == nil {
			continue
		}
		fs := flatStep{
			label:     stepLabel(step),
			line:      0,
			condition: conditionString(step.If),
			with:      make(map[string]string),
			env:       make(map[string]string),
			pathExtra: pathExtra,
		}
		if step.Pos != nil {
			fs.line = step.Pos.Line
		}
		if step.Env != nil {
			for k, ev := range step.Env.Vars {
				if ev != nil && ev.Value != nil {
					fs.env[k] = ev.Value.Value
				}
			}
			if step.Env.Expression != nil {
				fs.env["__expr__"] = step.Env.Expression.Value
			}
		}

		switch e := step.Exec.(type) {
		case *actionlint.ExecAction:
			fs.isAction = true
			if e.Uses != nil {
				fs.uses = e.Uses.Value
			}
			for k, inp := range e.Inputs {
				if inp != nil && inp.Value != nil {
					fs.with[strings.ToLower(k)] = inp.Value.Value
				}
			}
			out = append(out, fs)

			// Expand local composite actions inline so their steps participate in checkout,
			// secret, and script-injection analysis with cross-file path evidence.
			if resolver.IsLocalRef(fs.uses) {
				if res == nil {
					ag.AddUnresolved(fmt.Sprintf("%s: local action %s not resolved (no resolver)", ownerWF, fs.uses))
				} else if depth >= resolver.MaxDepth {
					ag.AddUnresolved(fmt.Sprintf("%s: local action %s exceeded max depth (%d)", ownerWF, fs.uses, resolver.MaxDepth))
				} else {
					meta, err := res.ResolveAction(ctx, fs.uses)
					if err != nil {
						ag.AddUnresolved(fmt.Sprintf("%s: failed to resolve local action %s: %v", ownerWF, fs.uses, err))
					} else if meta.IsComposite() && visited[meta.Path] {
						ag.AddUnresolved(fmt.Sprintf("%s: cycle detected in local action %s", ownerWF, fs.uses))
					} else if meta.IsComposite() {
						nextVisited := copyVisited(visited, meta.Path)
						nextPath := appendPath(pathExtra, fmt.Sprintf("uses %s", fs.uses))
						out = append(out, flattenActionSteps(ctx, ag, ownerWF, meta.Runs.Steps, res, fs.condition, nextPath, nextVisited, depth+1)...)
					}
				}
			}
		case *actionlint.ExecRun:
			fs.isRun = true
			if e.Run != nil {
				fs.run = e.Run.Value
			}
			out = append(out, fs)
		}
	}
	return out
}

func flattenActionSteps(ctx context.Context, ag *AccessGraph, ownerWF string, steps []resolver.ActionStep, res *resolver.Resolver, parentCond string, pathExtra []string, visited map[string]bool, depth int) []flatStep {
	var out []flatStep
	for _, s := range steps {
		label := strings.TrimSpace(s.Name)
		if label == "" {
			if s.Uses != "" {
				label = s.Uses
			} else if s.Run != "" {
				first := strings.TrimSpace(strings.Split(s.Run, "\n")[0])
				if len(first) > 60 {
					first = first[:57] + "..."
				}
				label = first
			} else {
				label = "step"
			}
		}

		fs := flatStep{
			label:     label,
			line:      s.Line,
			condition: joinConditions(parentCond, s.If),
			uses:      s.Uses,
			with:      s.With,
			env:       s.Env,
			run:       s.Run,
			isAction:  s.Uses != "",
			isRun:     s.Run != "",
			pathExtra: pathExtra,
		}
		out = append(out, fs)

		if fs.isAction && resolver.IsLocalRef(fs.uses) {
			if res == nil {
				continue
			}
			if depth >= resolver.MaxDepth {
				ag.AddUnresolved(fmt.Sprintf("%s: nested action %s exceeded max depth (%d)", ownerWF, fs.uses, resolver.MaxDepth))
				continue
			}
			meta, err := res.ResolveAction(ctx, fs.uses)
			if err != nil {
				ag.AddUnresolved(fmt.Sprintf("%s: failed to resolve nested action %s: %v", ownerWF, fs.uses, err))
			} else if meta.IsComposite() && visited[meta.Path] {
				ag.AddUnresolved(fmt.Sprintf("%s: cycle detected in nested action %s", ownerWF, fs.uses))
			} else if meta.IsComposite() {
				nextVisited := copyVisited(visited, meta.Path)
				nextPath := appendPath(pathExtra, fmt.Sprintf("uses %s", fs.uses))
				out = append(out, flattenActionSteps(ctx, ag, ownerWF, meta.Runs.Steps, res, fs.condition, nextPath, nextVisited, depth+1)...)
			}
		}
	}
	return out
}

func extractTriggers(events []actionlint.Event) []triggerModel {
	var models []triggerModel
	seen := make(map[string]bool)
	add := func(m triggerModel) {
		key := m.eventName + ":" + m.actor
		if seen[key] {
			return
		}
		seen[key] = true
		models = append(models, m)
	}

	for _, ev := range events {
		name := ev.EventName()
		switch name {
		case "pull_request_target":
			add(triggerModel{eventName: name, actor: ActorFork, privilegedPR: true, allowsFork: true})
		case "pull_request":
			add(triggerModel{eventName: name, actor: ActorFork, privilegedPR: false, allowsFork: true})
			add(triggerModel{eventName: name, actor: ActorWriter, privilegedPR: false, allowsFork: false})
		case "workflow_run":
			add(triggerModel{eventName: name, actor: ActorFork, privilegedPR: true, allowsFork: true})
		case "issue_comment":
			add(triggerModel{eventName: name, actor: ActorCommenter, privilegedPR: true, allowsFork: false})
		case "schedule":
			add(triggerModel{eventName: name, actor: ActorSystem, privilegedPR: false, allowsFork: false})
		case "workflow_call":
			continue
		default:
			add(triggerModel{eventName: name, actor: ActorWriter, privilegedPR: false, allowsFork: false})
		}
	}
	return models
}

func effectivePermissions(wfPerms, jobPerms *actionlint.Permissions) (writeCaps []string, line int, declared bool) {
	p := jobPerms
	if p == nil {
		p = wfPerms
	}
	if p == nil {
		return nil, 0, false
	}
	if p.Pos != nil {
		line = p.Pos.Line
	}

	if p.All != nil {
		if strings.EqualFold(p.All.Value, "write-all") {
			return []string{CapabilityTokenAllW}, line, true
		}
		return nil, line, true
	}

	scopeNames := make([]string, 0, len(p.Scopes))
	for k := range p.Scopes {
		scopeNames = append(scopeNames, k)
	}
	sort.Strings(scopeNames)

	for _, name := range scopeNames {
		scope := p.Scopes[name]
		if scope == nil || scope.Value == nil {
			continue
		}
		if strings.EqualFold(scope.Value.Value, "write") {
			scopeKey := name
			if scope.Name != nil && scope.Name.Value != "" {
				scopeKey = strings.ToLower(scope.Name.Value)
			}
			writeCaps = append(writeCaps, CapabilityTokenPrefix+scopeKey+":write")
		}
	}
	return writeCaps, line, true
}

func inspectFlatSteps(eventName string, steps []flatStep) (checkoutInfo, *execInfo) {
	var checkout checkoutInfo
	var execAfter *execInfo

	for _, step := range steps {
		if step.isAction {
			if !checkout.isPRHead && isPRHeadCheckoutFlatAction(step) {
				checkout = checkoutInfo{
					isPRHead:      true,
					line:          step.line,
					stepName:      step.label,
					condition:     step.condition,
					desc:          "checks out PR head",
					checkoutRef:   actionRef(step.uses),
					allowUnsafePR: strings.EqualFold(strings.TrimSpace(step.with["allow-unsafe-pr-checkout"]), "true"),
					pathExtra:     step.pathExtra,
				}
				continue
			}
			// In workflow_run, downloading a PR artifact also introduces untrusted data/code.
			if !checkout.isPRHead && eventName == "workflow_run" && isDownloadArtifactAction(step) {
				checkout = checkoutInfo{
					isPRHead:     true,
					line:         step.line,
					stepName:     step.label,
					condition:    step.condition,
					desc:         "downloads untrusted workflow_run artifact",
					isArtifactDL: true,
					pathExtra:    step.pathExtra,
				}
				continue
			}
			if checkout.isPRHead && execAfter == nil && !resolver.IsLocalRef(step.uses) {
				execAfter = &execInfo{
					stepName:  step.label,
					line:      step.line,
					condition: step.condition,
					pathExtra: step.pathExtra,
				}
			}
			continue
		}
		if step.isRun {
			if !checkout.isPRHead && isPRHeadCheckoutRun(step.run) {
				checkout = checkoutInfo{
					isPRHead:     true,
					line:         step.line,
					stepName:     step.label,
					condition:    step.condition,
					desc:         runCheckoutDesc(step.run),
					viaRunScript: true,
					pathExtra:    step.pathExtra,
				}
				continue
			}
			if checkout.isPRHead && execAfter == nil {
				execAfter = &execInfo{
					stepName:  step.label,
					line:      step.line,
					condition: step.condition,
					pathExtra: step.pathExtra,
				}
			}
		}
	}
	return checkout, execAfter
}

// runCheckoutDesc names the command that brought PR code into the workspace.
func runCheckoutDesc(script string) string {
	if ghPRCheckoutRE.MatchString(script) {
		return "runs gh pr checkout"
	}
	return "fetches the PR ref with git"
}

func actionRef(uses string) string {
	idx := strings.LastIndexByte(uses, '@')
	if idx < 0 || idx == len(uses)-1 {
		return ""
	}
	return strings.TrimSpace(uses[idx+1:])
}

var checkoutVersionRE = regexp.MustCompile(`^v?(\d+)(?:\.(\d+)(?:\.(\d+))?)?$`)

// checkoutBlocksForkPR reports whether this actions/checkout ref refuses common
// fork PR checkouts. v7+ has the block; v2-v6 received it as a backport
// (2.8.0, 3.7.0, 4.4.0, 5.1.0, 6.1.0). Floating major tags pick it up, older
// minor and patch pins do not. SHAs and branches are not judged here.
func checkoutBlocksForkPR(ref string) bool {
	m := checkoutVersionRE.FindStringSubmatch(ref)
	if m == nil {
		return false
	}
	major, err := strconv.Atoi(m[1])
	if err != nil || major < 2 {
		return false
	}
	if major >= 7 || m[2] == "" {
		return true
	}
	firstMinor := map[int]int{2: 8, 3: 7, 4: 4, 5: 1, 6: 1}
	minor, err := strconv.Atoi(m[2])
	return err == nil && minor >= firstMinor[major]
}

func isDownloadArtifactAction(s flatStep) bool {
	action := strings.ToLower(s.uses)
	if idx := strings.IndexByte(action, '@'); idx >= 0 {
		action = action[:idx]
	}
	return action == "actions/download-artifact"
}

func isPRHeadCheckoutFlatAction(s flatStep) bool {
	action := strings.ToLower(s.uses)
	if idx := strings.IndexByte(action, '@'); idx >= 0 {
		action = action[:idx]
	}
	if action != "actions/checkout" {
		return false
	}
	ref, ok := s.with["ref"]
	if !ok {
		return false
	}
	return referencesPRHead(ref)
}

func referencesPRHead(ref string) bool {
	lower := strings.ToLower(ref)
	indicators := []string{
		"github.event.pull_request.head.sha",
		"github.event.pull_request.head.ref",
		"github.event.pull_request.head.label",
		"github.event.workflow_run.head_sha",
		"github.event.workflow_run.head_branch",
		"github.head_ref",
		"refs/pull/",
	}
	for _, ind := range indicators {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	return false
}

func isPRHeadCheckoutRun(script string) bool {
	return ghPRCheckoutRE.MatchString(script) || gitPRHeadFetchRE.MatchString(script)
}

func collectFlatJobSecrets(wfSecrets []secretRef, job *actionlint.Job, steps []flatStep) []secretRef {
	byName := make(map[string]secretRef)
	add := func(ref secretRef) {
		if strings.EqualFold(ref.name, "GITHUB_TOKEN") {
			return
		}
		if existing, ok := byName[ref.name]; ok {
			if existing.stepLine == 0 && ref.stepLine > 0 {
				byName[ref.name] = ref
			}
			return
		}
		byName[ref.name] = ref
	}

	for _, s := range wfSecrets {
		add(s)
	}
	for _, s := range collectEnvSecrets(job.Env, "env", "", jobLine(job), "") {
		add(s)
	}
	for _, step := range steps {
		envKeys := sortedKeys(step.env)
		for _, k := range envKeys {
			for _, name := range extractSecretNames(step.env[k]) {
				add(secretRef{name: name, location: "env", stepName: step.label, stepLine: step.line, condition: step.condition, pathExtra: step.pathExtra})
			}
		}
		if step.isAction {
			for _, k := range sortedKeys(step.with) {
				for _, name := range extractSecretNames(step.with[k]) {
					add(secretRef{name: name, location: "with", stepName: step.label, stepLine: step.line, condition: step.condition, pathExtra: step.pathExtra})
				}
			}
		}
		if step.isRun {
			for _, name := range extractSecretNames(step.run) {
				add(secretRef{name: name, location: "run", stepName: step.label, stepLine: step.line, condition: step.condition, pathExtra: step.pathExtra})
			}
		}
	}

	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]secretRef, 0, len(names))
	for _, n := range names {
		out = append(out, byName[n])
	}
	return out
}

func collectInjections(steps []flatStep) []injectionRef {
	var out []injectionRef
	seen := make(map[string]bool)
	for _, step := range steps {
		if !step.isRun {
			continue
		}
		for _, block := range exprBlockRE.FindAllStringSubmatch(step.run, -1) {
			expr := block[1]
			for _, m := range untrustedExprRE.FindAllStringSubmatch(expr, -1) {
				name := strings.ToLower(m[1])
				if seen[name] {
					continue
				}
				seen[name] = true
				out = append(out, injectionRef{
					expr:      name,
					stepName:  step.label,
					stepLine:  step.line,
					condition: step.condition,
					pathExtra: step.pathExtra,
				})
			}
		}
	}
	return out
}

func collectEnvSecrets(env *actionlint.Env, location, stepName string, line int, cond string) []secretRef {
	if env == nil {
		return nil
	}
	var refs []secretRef
	if env.Expression != nil {
		for _, name := range extractSecretNames(env.Expression.Value) {
			refs = append(refs, secretRef{name: name, location: location, stepName: stepName, stepLine: line, condition: cond})
		}
	}
	keys := make([]string, 0, len(env.Vars))
	for k := range env.Vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ev := env.Vars[k]
		if ev == nil || ev.Value == nil {
			continue
		}
		vLine := line
		if ev.Value.Pos != nil {
			vLine = ev.Value.Pos.Line
		}
		for _, name := range extractSecretNames(ev.Value.Value) {
			refs = append(refs, secretRef{name: name, location: location, stepName: stepName, stepLine: vLine, condition: cond})
		}
	}
	return refs
}

func extractSecretNames(s string) []string {
	var names []string
	seen := make(map[string]bool)
	for _, block := range exprBlockRE.FindAllStringSubmatch(s, -1) {
		expr := block[1]
		for _, m := range secretDotRE.FindAllStringSubmatch(expr, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				names = append(names, m[1])
			}
		}
		for _, m := range secretBracketRE.FindAllStringSubmatch(expr, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				names = append(names, m[1])
			}
		}
	}
	return names
}

func baseCertainty(jobCond string, checkout checkoutInfo, execAfter *execInfo, extraCond string) string {
	if !isTrivialAlwaysTrue(jobCond) ||
		!isTrivialAlwaysTrue(checkout.condition) ||
		!isTrivialAlwaysTrue(execStepCondition(execAfter)) ||
		!isTrivialAlwaysTrue(extraCond) {
		return CertaintyPossible
	}
	return CertaintyConfirmed
}

func conditionString(s *actionlint.String) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(s.Value)
}

func isTrivialAlwaysTrue(cond string) bool {
	c := strings.TrimSpace(cond)
	if c == "" {
		return true
	}
	c = strings.TrimPrefix(c, "${{")
	c = strings.TrimSuffix(c, "}}")
	c = strings.TrimSpace(c)
	return c == "" || strings.EqualFold(c, "true") || strings.EqualFold(c, "always()")
}

func joinConditions(conds ...string) string {
	var out []string
	for _, c := range conds {
		if !isTrivialAlwaysTrue(c) {
			out = append(out, c)
		}
	}
	return strings.Join(out, " && ")
}

func stepLabel(step *actionlint.Step) string {
	if step.Name != nil && strings.TrimSpace(step.Name.Value) != "" {
		return strings.TrimSpace(step.Name.Value)
	}
	switch e := step.Exec.(type) {
	case *actionlint.ExecAction:
		if e.Uses != nil {
			return e.Uses.Value
		}
	case *actionlint.ExecRun:
		if e.Run != nil {
			first := strings.TrimSpace(strings.Split(e.Run.Value, "\n")[0])
			if len(first) > 60 {
				first = first[:57] + "..."
			}
			return first
		}
	}
	return "step"
}

func jobDisplayID(fallback string, job *actionlint.Job) string {
	if job != nil && job.ID != nil && job.ID.Value != "" {
		return job.ID.Value
	}
	return fallback
}

func jobLine(job *actionlint.Job) int {
	if job != nil && job.Pos != nil {
		return job.Pos.Line
	}
	return 0
}

func execStepLabel(e *execInfo) string {
	if e == nil {
		return ""
	}
	return e.stepName
}

func execStepLine(e *execInfo) int {
	if e == nil {
		return 0
	}
	return e.line
}

func execStepCondition(e *execInfo) string {
	if e == nil {
		return ""
	}
	return e.condition
}

func buildTokenPath(prefix []string, checkout checkoutInfo, execAfter *execInfo, cap string) []string {
	path := appendPath(prefix)
	if checkout.isPRHead && execAfter != nil {
		path = appendPath(path, checkout.pathExtra...)
		path = appendPath(path, checkout.desc)
		path = appendExtraDiff(path, checkout.pathExtra, execAfter.pathExtra)
		path = appendPath(path, execAfter.stepName)
	}
	return appendPath(path, cap)
}

func buildSecretPath(prefix []string, checkout checkoutInfo, execAfter *execInfo, sec secretRef) []string {
	path := appendPath(prefix)
	if checkout.isPRHead && execAfter != nil {
		path = appendPath(path, checkout.pathExtra...)
		path = appendPath(path, checkout.desc)
		path = appendExtraDiff(path, checkout.pathExtra, execAfter.pathExtra)
		if sec.stepName != "" && sec.stepName != execAfter.stepName {
			path = appendPath(path, execAfter.stepName)
			path = appendExtraDiff(path, execAfter.pathExtra, sec.pathExtra)
			return appendPath(path, fmt.Sprintf("%s in %s", sec.name, sec.location))
		}
		return appendPath(path, fmt.Sprintf("%s with %s in %s", execAfter.stepName, sec.name, sec.location))
	}
	path = appendPath(path, sec.pathExtra...)
	if sec.stepName != "" {
		return appendPath(path, fmt.Sprintf("%s with %s in %s", sec.stepName, sec.name, sec.location))
	}
	return appendPath(path, fmt.Sprintf("%s in %s", sec.name, sec.location))
}

func appendPath(base []string, extra ...string) []string {
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)
	return out
}

func appendExtraDiff(path, prev, next []string) []string {
	if len(next) == 0 {
		return path
	}
	if len(prev) == len(next) {
		same := true
		for i := range prev {
			if prev[i] != next[i] {
				same = false
				break
			}
		}
		if same {
			return path
		}
	}
	return appendPath(path, next...)
}

func copyVisited(visited map[string]bool, add string) map[string]bool {
	cp := make(map[string]bool, len(visited)+1)
	for k, v := range visited {
		cp[k] = v
	}
	if add != "" {
		cp[add] = true
	}
	return cp
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
