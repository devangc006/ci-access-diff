package diff

import (
	"sort"

	"github.com/devangc006/ci-access-diff/internal/graph"
)

// Result contains the access differences between base and head graphs.
type Result struct {
	AddedGrants     []graph.GrantRecord `json:"added_grants,omitempty"`
	RemovedGrants   []graph.GrantRecord `json:"removed_grants,omitempty"`
	AddedFindings   []graph.Finding     `json:"added_findings,omitempty"`
	RemovedFindings []graph.Finding     `json:"removed_findings,omitempty"`
	IgnoredFindings []graph.Finding     `json:"ignored_findings,omitempty"`
	Unresolved      []string            `json:"unresolved,omitempty"`
	Skipped         []string            `json:"skipped,omitempty"`
	Partial         bool                `json:"partial,omitempty"`
}

type jobKey struct {
	workflow string
	job      string
}

type grantSignature struct {
	actor      string
	code       string
	capability string
	certainty  string
}

// Compare computes new = head - base and removed = base - head for both grants
// and rule findings. Jobs are matched by (workflow, job) first and then by
// content similarity (Jaccard >= 0.5) so renames do not report false new access.
func Compare(base, head *graph.AccessGraph) Result {
	if base == nil {
		base = graph.NewAccessGraph()
	}
	if head == nil {
		head = graph.NewAccessGraph()
	}

	// Build a mapping from renamed head job keys back to their matched base job keys.
	renameMap := matchRenamedJobs(base.Grants, head.Grants)
	normalizeGrant := func(g graph.Grant) graph.Grant {
		if mapped, ok := renameMap[jobKey{g.Workflow, g.Job}]; ok {
			g.Workflow = mapped.workflow
			g.Job = mapped.job
		}
		return g
	}

	normHeadGrants := make(map[graph.Grant]graph.GrantRecord, len(head.Grants))
	for g, rec := range head.Grants {
		normHeadGrants[normalizeGrant(g)] = rec
	}

	normHeadFindings := make(map[graph.FindingKey]graph.Finding, len(head.Findings))
	for key, f := range head.Findings {
		normKey := graph.FindingKey{RuleID: key.RuleID, Grant: normalizeGrant(key.Grant)}
		normHeadFindings[normKey] = f
	}

	var res Result

	for ng, rec := range normHeadGrants {
		if _, exists := base.Grants[ng]; !exists {
			res.AddedGrants = append(res.AddedGrants, rec)
		}
	}
	for g, rec := range base.Grants {
		if _, exists := normHeadGrants[g]; !exists {
			if isSupersededByEscalation(g, normHeadGrants) {
				continue
			}
			res.RemovedGrants = append(res.RemovedGrants, rec)
		}
	}

	for nkey, f := range normHeadFindings {
		if _, exists := base.Findings[nkey]; !exists {
			res.AddedFindings = append(res.AddedFindings, f)
		}
	}
	for key, f := range base.Findings {
		if _, exists := normHeadFindings[key]; !exists {
			res.RemovedFindings = append(res.RemovedFindings, f)
		}
	}

	res.Unresolved = mergeUniqueStrings(base.Unresolved, head.Unresolved)
	res.Skipped = mergeUniqueStrings(base.Skipped, head.Skipped)
	res.Partial = len(res.Unresolved) > 0 || len(res.Skipped) > 0

	sortGrants(res.AddedGrants)
	sortGrants(res.RemovedGrants)
	sortFindings(res.AddedFindings)
	sortFindings(res.RemovedFindings)

	return res
}

// matchRenamedJobs matches unmatched head jobs to unmatched base jobs using
// Jaccard similarity on their (actor, code, capability, certainty) grant sets.
func matchRenamedJobs(baseGrants, headGrants map[graph.Grant]graph.GrantRecord) map[jobKey]jobKey {
	baseByJob := groupGrantsByJob(baseGrants)
	headByJob := groupGrantsByJob(headGrants)

	var unmatchedBase, unmatchedHead []jobKey
	for bk := range baseByJob {
		if _, exact := headByJob[bk]; !exact {
			unmatchedBase = append(unmatchedBase, bk)
		}
	}
	for hk := range headByJob {
		if _, exact := baseByJob[hk]; !exact {
			unmatchedHead = append(unmatchedHead, hk)
		}
	}
	if len(unmatchedBase) == 0 || len(unmatchedHead) == 0 {
		return nil
	}

	// Sort deterministically before greedy best-pair matching.
	sortJobKeys(unmatchedBase)
	sortJobKeys(unmatchedHead)

	type candidate struct {
		head  jobKey
		base  jobKey
		score float64
	}
	var candidates []candidate
	for _, hk := range unmatchedHead {
		hSet := headByJob[hk]
		for _, bk := range unmatchedBase {
			bSet := baseByJob[bk]
			score := jaccard(hSet, bSet)
			// Prefer exact workflow matches on ties by giving a tiny bonus inside same workflow.
			if hk.workflow == bk.workflow {
				score += 0.001
			}
			if score >= 0.5 {
				candidates = append(candidates, candidate{head: hk, base: bk, score: score})
			}
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		if candidates[i].head.workflow != candidates[j].head.workflow {
			return candidates[i].head.workflow < candidates[j].head.workflow
		}
		if candidates[i].head.job != candidates[j].head.job {
			return candidates[i].head.job < candidates[j].head.job
		}
		if candidates[i].base.workflow != candidates[j].base.workflow {
			return candidates[i].base.workflow < candidates[j].base.workflow
		}
		return candidates[i].base.job < candidates[j].base.job
	})

	usedBase := make(map[jobKey]bool)
	usedHead := make(map[jobKey]bool)
	mapping := make(map[jobKey]jobKey)
	for _, c := range candidates {
		if usedBase[c.base] || usedHead[c.head] {
			continue
		}
		usedBase[c.base] = true
		usedHead[c.head] = true
		mapping[c.head] = c.base
	}
	return mapping
}

func groupGrantsByJob(grants map[graph.Grant]graph.GrantRecord) map[jobKey]map[grantSignature]bool {
	out := make(map[jobKey]map[grantSignature]bool)
	for g := range grants {
		jk := jobKey{g.Workflow, g.Job}
		if out[jk] == nil {
			out[jk] = make(map[grantSignature]bool)
		}
		out[jk][grantSignature{
			actor:      g.Actor,
			code:       g.Code,
			capability: g.Capability,
			certainty:  g.Certainty,
		}] = true
	}
	return out
}

func jaccard(a, b map[grantSignature]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func sortJobKeys(keys []jobKey) {
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].workflow != keys[j].workflow {
			return keys[i].workflow < keys[j].workflow
		}
		return keys[i].job < keys[j].job
	})
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// MaxAddedSeverity returns the highest severity among AddedFindings, or "" if none.
func (r Result) MaxAddedSeverity() string {
	maxRank := -1
	maxSev := ""
	for _, f := range r.AddedFindings {
		if rank := graph.SeverityRank(f.Severity); rank > maxRank {
			maxRank = rank
			maxSev = f.Severity
		}
	}
	return maxSev
}

// ExceedsThreshold reports whether any added finding meets or exceeds failOn.
// Per the implementation plan (§4.4), only confirmed High findings fail by default
// when failOn is "high"; possible/unknown High findings are still reported without
// blocking merge.
func (r Result) ExceedsThreshold(failOn string) bool {
	if failOn == "" || failOn == "none" {
		return false
	}
	threshold := graph.SeverityRank(failOn)
	if threshold < 0 {
		return false
	}
	for _, f := range r.AddedFindings {
		rank := graph.SeverityRank(f.Severity)
		if rank < threshold {
			continue
		}
		if failOn == graph.SeverityHigh && f.Grant.Certainty != graph.CertaintyConfirmed {
			continue
		}
		return true
	}
	return false
}

// isSupersededByEscalation reports whether a grant from base was replaced in head
// by a strictly broader grant for the same workflow, job, and capability.
func isSupersededByEscalation(old graph.Grant, headGrants map[graph.Grant]graph.GrantRecord) bool {
	for h := range headGrants {
		if h.Workflow != old.Workflow || h.Job != old.Job || h.Capability != old.Capability {
			continue
		}
		actorWidened := actorRank(h.Actor) > actorRank(old.Actor)
		codeWidened := codeRank(h.Code) > codeRank(old.Code)
		actorSameOrWider := actorRank(h.Actor) >= actorRank(old.Actor)
		codeSameOrWider := codeRank(h.Code) >= codeRank(old.Code)
		if actorSameOrWider && codeSameOrWider && (actorWidened || codeWidened) {
			return true
		}
	}
	return false
}

func actorRank(actor string) int {
	switch actor {
	case graph.ActorSystem:
		return 0
	case graph.ActorWriter:
		return 1
	case graph.ActorCommenter:
		return 2
	case graph.ActorFork:
		return 3
	default:
		return 0
	}
}

func codeRank(code string) int {
	switch code {
	case graph.CodeBase:
		return 0
	case graph.CodeThirdPart:
		return 1
	case graph.CodeEventText:
		return 2
	case graph.CodePRHead:
		return 3
	default:
		return 0
	}
}

func sortGrants(records []graph.GrantRecord) {
	sort.Slice(records, func(i, j int) bool {
		a, b := records[i].Grant, records[j].Grant
		if a.Workflow != b.Workflow {
			return a.Workflow < b.Workflow
		}
		if a.Job != b.Job {
			return a.Job < b.Job
		}
		if a.Actor != b.Actor {
			return a.Actor < b.Actor
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.Capability != b.Capability {
			return a.Capability < b.Capability
		}
		return a.Certainty < b.Certainty
	})
}

func sortFindings(findings []graph.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		ri, rj := graph.SeverityRank(findings[i].Severity), graph.SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		a, b := findings[i].Grant, findings[j].Grant
		if a.Workflow != b.Workflow {
			return a.Workflow < b.Workflow
		}
		if a.Job != b.Job {
			return a.Job < b.Job
		}
		if a.Capability != b.Capability {
			return a.Capability < b.Capability
		}
		if a.Actor != b.Actor {
			return a.Actor < b.Actor
		}
		return a.Certainty < b.Certainty
	})
}
