package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/devangc006/ci-access-diff/internal/diff"
	"github.com/devangc006/ci-access-diff/internal/graph"
)

// mentionRE matches standalone GitHub @mentions (excluding action refs like owner/repo@v2).
var mentionRE = regexp.MustCompile(`(^|[^A-Za-z0-9._/-])@([A-Za-z0-9][A-Za-z0-9_-]*)`)

// FormatMarkdown renders a diff.Result as readable Markdown suitable for CLI output
// or a pull request comment. Repository-sourced text is sanitized to prevent
// accidental markdown/HTML injection.
func FormatMarkdown(res diff.Result) string {
	var b strings.Builder

	if len(res.AddedFindings) == 0 && len(res.RemovedFindings) == 0 && len(res.AddedGrants) == 0 && len(res.RemovedGrants) == 0 && !res.Partial {
		if len(res.IgnoredFindings) > 0 {
			fmt.Fprintf(&b, "### CI Access Diff: no unignored access changes (%d ignored by base config)\n", len(res.IgnoredFindings))
			return b.String()
		}
		b.WriteString("### CI Access Diff: no access changes detected\n")
		return b.String()
	}

	b.WriteString("### CI Access Diff: ")
	b.WriteString(summaryLine(res))
	b.WriteString("\n")

	for _, f := range res.AddedFindings {
		b.WriteString("\n")
		sev := strings.ToUpper(f.Severity)
		badge := certaintyNote(f.Grant.Certainty)
		fmt.Fprintf(&b, "**%s (%s)%s: %s**\n\n", sev, f.RuleID, badge, escapeInline(f.Title))
		fmt.Fprintf(&b, "Path: %s\n\n", formatPath(f.Evidence.Path))
		if f.Evidence.CheckoutNote != "" {
			fmt.Fprintf(&b, "**Note:** %s\n\n", escapeInline(f.Evidence.CheckoutNote))
		}
		fmt.Fprintf(&b, "**Why:** %s\n\n", escapeInline(f.Why))
		fmt.Fprintf(&b, "**Fix:** %s\n", escapeInline(f.Fix))
	}

	if len(res.AddedFindings) == 0 && len(res.AddedGrants) > 0 {
		b.WriteString("\n#### New access grants\n\n")
		for _, rec := range res.AddedGrants {
			g := rec.Grant
			fmt.Fprintf(&b, "- `%s` (`%s` → `%s` → `%s`, certainty: %s)\n",
				escapeCode(g.Workflow), escapeCode(g.Actor), escapeCode(g.Code), escapeCode(g.Capability), g.Certainty)
		}
	}

	if len(res.RemovedFindings) > 0 {
		b.WriteString("\n#### Removed risks (improvements)\n\n")
		for _, f := range res.RemovedFindings {
			fmt.Fprintf(&b, "- **%s (%s):** %s (`%s`, job `%s`)\n",
				strings.ToUpper(f.Severity), f.RuleID, escapeInline(f.Title), escapeCode(f.Grant.Workflow), escapeCode(f.Grant.Job))
		}
	} else if len(res.RemovedGrants) > 0 {
		b.WriteString("\n#### Removed access (improvements)\n\n")
		for _, rec := range res.RemovedGrants {
			g := rec.Grant
			fmt.Fprintf(&b, "- `%s` job `%s`: `%s` → `%s` → `%s`\n",
				escapeCode(g.Workflow), escapeCode(g.Job), escapeCode(g.Actor), escapeCode(g.Code), escapeCode(g.Capability))
		}
	}

	if len(res.IgnoredFindings) > 0 {
		fmt.Fprintf(&b, "\n_Note: %d finding(s) suppressed by base `.github/ci-access-diff.yml`._\n", len(res.IgnoredFindings))
	}

	if res.Partial {
		b.WriteString("\n#### Incomplete analysis (some references could not be verified)\n\n")
		for _, item := range res.Unresolved {
			fmt.Fprintf(&b, "- Unresolved: %s\n", escapeInline(item))
		}
		for _, item := range res.Skipped {
			fmt.Fprintf(&b, "- Skipped: %s\n", escapeInline(item))
		}
	}

	return b.String()
}

// FormatJSON renders a diff.Result as indented JSON.
func FormatJSON(res diff.Result) (string, error) {
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal report JSON: %w", err)
	}
	return string(data) + "\n", nil
}

func summaryLine(res diff.Result) string {
	if len(res.AddedFindings) == 0 {
		if res.Partial {
			return "no new risky access found in parsed files (partial analysis)"
		}
		if len(res.RemovedFindings) > 0 || len(res.RemovedGrants) > 0 {
			return "no new risky access (access reduced)"
		}
		if len(res.AddedGrants) > 0 {
			return fmt.Sprintf("%d new access grant(s), no rule violations", len(res.AddedGrants))
		}
		return "no access changes detected"
	}

	high, med, low := 0, 0, 0
	for _, f := range res.AddedFindings {
		switch strings.ToLower(f.Severity) {
		case graph.SeverityHigh:
			high++
		case graph.SeverityMedium:
			med++
		case graph.SeverityLow:
			low++
		}
	}

	var parts []string
	if high > 0 {
		parts = append(parts, fmt.Sprintf("%d high-risk %s", high, plural(high, "change", "changes")))
	}
	if med > 0 {
		parts = append(parts, fmt.Sprintf("%d medium-risk %s", med, plural(med, "change", "changes")))
	}
	if low > 0 {
		parts = append(parts, fmt.Sprintf("%d low-risk %s", low, plural(low, "change", "changes")))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%d %s", len(res.AddedFindings), plural(len(res.AddedFindings), "change", "changes"))
	}
	return strings.Join(parts, ", ")
}

func certaintyNote(c string) string {
	switch c {
	case graph.CertaintyPossible:
		return " [possible path]"
	case graph.CertaintyUnknown:
		return " [unknown default]"
	default:
		return ""
	}
}

func formatPath(parts []string) string {
	escaped := make([]string, 0, len(parts))
	for _, p := range parts {
		escaped = append(escaped, fmt.Sprintf("`%s`", escapeCode(p)))
	}
	return strings.Join(escaped, " → ")
}

func escapeCode(s string) string {
	s = strings.ReplaceAll(s, "`", "'")
	s = neutralizeMentions(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func escapeInline(s string) string {
	r := strings.NewReplacer(
		"<", "&lt;",
		">", "&gt;",
		"\r", " ",
		"\n", " ",
	)
	return neutralizeMentions(r.Replace(s))
}

func neutralizeMentions(s string) string {
	return mentionRE.ReplaceAllString(s, "$1@\u200b$2")
}

func plural(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
