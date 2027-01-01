package graph

import "strings"

// Actor values describe who can trigger a workflow run.
const (
	ActorFork      = "fork"
	ActorCommenter = "commenter"
	ActorWriter    = "writer"
	ActorSystem    = "system"
)

// Code values describe which code executes in a job.
const (
	CodeBase      = "base"
	CodePRHead    = "pr_head"
	CodeThirdPart = "third_party"
	CodeEventText = "event_text"
)

// Certainty values describe confidence that a grant is reachable.
const (
	CertaintyConfirmed = "confirmed"
	CertaintyPossible  = "possible"
	CertaintyUnknown   = "unknown"
)

// Severity values classify finding risk.
const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
	SeverityInfo   = "info"
)

// Capability prefixes and sentinels.
const (
	CapabilitySecretPrefix        = "secret:"
	CapabilityTokenPrefix         = "token:"
	CapabilityTokenDefault        = "token:default"
	CapabilityTokenAllW           = "token:all:write"
	CapabilitySecretsInherit      = "secrets:inherit"
	CapabilityInjectionPrefix     = "script_injection:"
	CapabilityInjectionPrivPrefix = "script_injection:privileged:"
	CapabilityActionPrefix        = "action:"
	CapabilityRunnerSelfHosted    = "runner:self-hosted"
)

// Grant represents a single effective CI access edge:
// (Actor) -> (Code) -> (Capability).
// Line numbers and path details are intentionally stored separately in Evidence
// so that line moves do not appear as new access.
type Grant struct {
	Actor      string `json:"actor"`
	Code       string `json:"code"`
	Capability string `json:"capability"`
	Workflow   string `json:"workflow"`
	Job        string `json:"job"`
	Certainty  string `json:"certainty"`
}

// IsSecret reports whether the grant exposes a named repository secret.
func (g Grant) IsSecret() bool {
	return strings.HasPrefix(g.Capability, CapabilitySecretPrefix)
}

// SecretName returns the secret name if the grant is a secret capability.
func (g Grant) SecretName() string {
	return strings.TrimPrefix(g.Capability, CapabilitySecretPrefix)
}

// IsWriteToken reports whether the grant confers a write GITHUB_TOKEN scope.
func (g Grant) IsWriteToken() bool {
	return strings.HasPrefix(g.Capability, CapabilityTokenPrefix) &&
		strings.HasSuffix(g.Capability, ":write")
}

// TokenScope returns the token scope name (e.g. "contents", "id-token", "all").
func (g Grant) TokenScope() string {
	s := strings.TrimPrefix(g.Capability, CapabilityTokenPrefix)
	s = strings.TrimSuffix(s, ":write")
	return s
}

// IsScriptInjection reports whether the grant represents untrusted event text
// interpolated directly into a shell command.
func (g Grant) IsScriptInjection() bool {
	return strings.HasPrefix(g.Capability, CapabilityInjectionPrefix)
}

// IsPrivilegedInjection reports whether a script injection occurs in a job that
// holds secrets, inherited secrets, or write token access.
func (g Grant) IsPrivilegedInjection() bool {
	return strings.HasPrefix(g.Capability, CapabilityInjectionPrivPrefix)
}

// InjectedExpr returns the untrusted event expression name for script injections.
func (g Grant) InjectedExpr() string {
	if g.IsPrivilegedInjection() {
		return strings.TrimPrefix(g.Capability, CapabilityInjectionPrivPrefix)
	}
	return strings.TrimPrefix(g.Capability, CapabilityInjectionPrefix)
}

// IsUnpinnedAction reports whether the grant represents an unpinned third-party action.
func (g Grant) IsUnpinnedAction() bool {
	return strings.HasPrefix(g.Capability, CapabilityActionPrefix)
}

// ActionRef returns the `uses:` reference string for an unpinned action grant.
func (g Grant) ActionRef() string {
	return strings.TrimPrefix(g.Capability, CapabilityActionPrefix)
}

// Evidence stores non-identity context alongside a Grant.
type Evidence struct {
	Line             int      `json:"line,omitempty"`
	Trigger          string   `json:"trigger"`
	Path             []string `json:"path"`
	CheckoutLine     int      `json:"checkout_line,omitempty"`
	ExecStep         string   `json:"exec_step,omitempty"`
	ExecLine         int      `json:"exec_line,omitempty"`
	SecretLocation   string   `json:"secret_location,omitempty"`
	Condition        string   `json:"condition,omitempty"`
	EventExpr        string   `json:"event_expr,omitempty"`
	CheckoutNote     string   `json:"checkout_note,omitempty"`
	PrivilegedPR     bool     `json:"privileged_pr,omitempty"`
	PrivilegedAccess bool     `json:"privileged_access,omitempty"`
}

// GrantRecord pairs a comparable Grant with its supporting Evidence.
type GrantRecord struct {
	Grant    Grant    `json:"grant"`
	Evidence Evidence `json:"evidence"`
}

// Finding represents a rule match attached to a specific Grant.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Why      string   `json:"why"`
	Fix      string   `json:"fix"`
	Grant    Grant    `json:"grant"`
	Evidence Evidence `json:"evidence"`
}

// FindingKey uniquely identifies a finding across base and head graphs
// independent of line numbers.
type FindingKey struct {
	RuleID string
	Grant  Grant
}

// Key returns the comparable identity key for a Finding.
func (f Finding) Key() FindingKey {
	return FindingKey{RuleID: f.RuleID, Grant: f.Grant}
}

// AccessGraph holds the set of grants, rule findings, and any unresolved/skipped
// references for one snapshot (base or head).
type AccessGraph struct {
	Grants     map[Grant]GrantRecord
	Findings   map[FindingKey]Finding
	Unresolved []string
	Skipped    []string
}

// AddUnresolved records an unresolved reusable workflow or action reference once.
func (ag *AccessGraph) AddUnresolved(msg string) {
	for _, existing := range ag.Unresolved {
		if existing == msg {
			return
		}
	}
	ag.Unresolved = append(ag.Unresolved, msg)
}

// AddSkipped records a skipped file or step once.
func (ag *AccessGraph) AddSkipped(msg string) {
	for _, existing := range ag.Skipped {
		if existing == msg {
			return
		}
	}
	ag.Skipped = append(ag.Skipped, msg)
}

// NewAccessGraph creates an empty AccessGraph.
func NewAccessGraph() *AccessGraph {
	return &AccessGraph{
		Grants:   make(map[Grant]GrantRecord),
		Findings: make(map[FindingKey]Finding),
	}
}

// AddGrant inserts or merges a GrantRecord, preferring confirmed/privileged evidence
// when multiple triggers produce the identical Grant.
func (ag *AccessGraph) AddGrant(rec GrantRecord) {
	if existing, ok := ag.Grants[rec.Grant]; ok {
		if !shouldReplaceEvidence(existing.Evidence, rec.Evidence) {
			return
		}
	}
	ag.Grants[rec.Grant] = rec
}

func shouldReplaceEvidence(existing, candidate Evidence) bool {
	// Prefer privileged triggers (e.g. pull_request_target over pull_request).
	if candidate.PrivilegedPR && !existing.PrivilegedPR {
		return true
	}
	if existing.PrivilegedPR && !candidate.PrivilegedPR {
		return false
	}
	return candidate.Trigger < existing.Trigger
}

// SeverityRank maps severity names to a numeric rank for ordering and thresholds.
func SeverityRank(sev string) int {
	switch strings.ToLower(sev) {
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	default:
		return -1
	}
}
