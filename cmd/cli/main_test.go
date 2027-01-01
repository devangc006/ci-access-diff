package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestFixturesEndToEnd(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		args     []string
		wantExit int
		contains []string
		excludes []string
	}{
		{
			name:     "R1 pull_request_target with PR head checkout and NPM_TOKEN",
			fixture:  "r1_pr_target_secret",
			args:     []string{"--fail-on", "high"},
			wantExit: 1,
			contains: []string{"1 high-risk change", "HIGH (R1)", "NPM_TOKEN", "pull_request_target", "checks out PR head"},
		},
		{
			name:     "R1 safe look-alike under pull_request",
			fixture:  "r1_safe_pull_request",
			args:     []string{"--fail-on", "high"},
			wantExit: 0,
			excludes: []string{"HIGH (R1)"},
		},
		{
			name:     "R1 safe look-alike without PR head checkout",
			fixture:  "r1_safe_no_pr_head_checkout",
			args:     []string{"--fail-on", "high"},
			wantExit: 0,
			excludes: []string{"HIGH (R1)"},
		},
		{
			name:     "R1 missing permissions reports unknown default",
			fixture:  "r1_missing_permissions",
			args:     []string{"--fail-on", "high"},
			wantExit: 0, // Implementation plan §4.4: only confirmed High findings fail by default.
			contains: []string{"HIGH (R1)", "[unknown default]"},
		},
		{
			name:     "R4 token write scope added",
			fixture:  "r4_token_write_scope",
			args:     []string{"--fail-on", "medium"},
			wantExit: 1,
			contains: []string{"1 medium-risk change", "MEDIUM (R4)", "contents: write"},
		},
		{
			name:     "R4 id-token write added",
			fixture:  "r4_id_token_write",
			args:     []string{"--fail-on", "high"},
			wantExit: 0,
			contains: []string{"MEDIUM (R4)", "id-token: write"},
		},
		{
			name:     "R4 job permissions override workflow write permissions",
			fixture:  "r4_job_overrides_workflow",
			args:     []string{"--fail-on", "low"},
			wantExit: 0,
			contains: []string{"no access changes detected"},
		},
		{
			name:     "Line moves only produce no diff",
			fixture:  "line_move_only",
			args:     []string{"--fail-on", "low"},
			wantExit: 0,
			contains: []string{"no access changes detected"},
		},
		{
			name:     "JSON output mode",
			fixture:  "r1_pr_target_secret",
			args:     []string{"--format", "json", "--fail-on", "none"},
			wantExit: 0,
			contains: []string{`"rule_id": "R1"`, `"severity": "high"`},
		},
		{
			name:     "R2 workflow_run checking out PR head with secret",
			fixture:  "r2_workflow_run_secret",
			args:     []string{"--fail-on", "high"},
			wantExit: 1,
			contains: []string{"HIGH (R2)", "workflow_run", "NPM_TOKEN"},
		},
		{
			name:     "R2 issue_comment checking out PR with write token",
			fixture:  "r2_issue_comment_pr_checkout",
			args:     []string{"--fail-on", "high"},
			wantExit: 1,
			contains: []string{"HIGH (R2)", "issue_comment", "contents: write"},
		},
		{
			name:     "R3 script injection in job with secret",
			fixture:  "r3_script_injection_secret",
			args:     []string{"--fail-on", "high"},
			wantExit: 1,
			contains: []string{"HIGH (R3)", "github.event.pull_request.title"},
		},
		{
			name:     "R3 safe look-alike passing PR title via env",
			fixture:  "r3_script_injection_safe_env",
			args:     []string{"--fail-on", "low"},
			wantExit: 0,
			excludes: []string{"(R3)"},
		},
		{
			name:     "R5 secrets inherit added",
			fixture:  "r5_secrets_inherit",
			args:     []string{"--fail-on", "medium"},
			wantExit: 1,
			contains: []string{"MEDIUM (R5)", "secrets: inherit"},
		},
		{
			name:     "Cross-file R1 through reusable workflow",
			fixture:  "reusable_workflow_r1",
			args:     []string{"--fail-on", "high"},
			wantExit: 1,
			contains: []string{"HIGH (R1)", "uses ./.github/workflows/reusable.yml", "job run_tests", "NPM_TOKEN"},
		},
		{
			name:     "Cross-file R1 through composite action",
			fixture:  "composite_action_r1",
			args:     []string{"--fail-on", "high"},
			wantExit: 1,
			contains: []string{"HIGH (R1)", "uses ./.github/actions/setup-pr", "checks out PR head", "NPM_TOKEN"},
		},
		{
			name:     "R6 unpinned third-party action in job with secret",
			fixture:  "r6_unpinned_action",
			args:     []string{"--fail-on", "medium"},
			wantExit: 1,
			contains: []string{"MEDIUM (R6)", "thirdparty/deploy-action@v2"},
		},
		{
			name:     "R6 safe look-alike SHA-pinned action",
			fixture:  "r6_pinned_action_safe",
			args:     []string{"--fail-on", "low"},
			wantExit: 0,
			excludes: []string{"(R6)"},
		},
		{
			name:     "R7 self-hosted runner reachable from fork PR",
			fixture:  "r7_self_hosted_fork_pr",
			args:     []string{"--fail-on", "high"},
			wantExit: 1,
			contains: []string{"HIGH (R7)", "self-hosted", "pull_request"},
		},
		{
			name:     "R7 safe look-alike self-hosted runner on push only",
			fixture:  "r7_self_hosted_push_safe",
			args:     []string{"--fail-on", "low"},
			wantExit: 0,
			excludes: []string{"(R7)"},
		},
		{
			name:     "Base config ignores approved R4 finding",
			fixture:  "config_base_ignores_rule",
			args:     []string{"--fail-on", "medium"},
			wantExit: 0,
			excludes: []string{"MEDIUM (R4)"},
			contains: []string{"suppressed by base `.github/ci-access-diff.yml`"},
		},
		{
			name:     "Head PR config cannot silence R4 warning",
			fixture:  "config_pr_cannot_silence",
			args:     []string{"--fail-on", "medium"},
			wantExit: 1,
			contains: []string{"MEDIUM (R4)", "contents: write"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			baseDir := filepath.Join("..", "..", "testdata", tc.fixture, "base")
			headDir := filepath.Join("..", "..", "testdata", tc.fixture, "head")
			var stdout, stderr bytes.Buffer
			args := append(append([]string{}, tc.args...), baseDir, headDir)

			code := run(args, &stdout, &stderr)
			if code != tc.wantExit {
				t.Fatalf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tc.wantExit, stdout.String(), stderr.String())
			}
			for _, s := range tc.contains {
				if !strings.Contains(stdout.String(), s) {
					t.Errorf("stdout missing %q\nstdout:\n%s", s, stdout.String())
				}
			}
			for _, s := range tc.excludes {
				if strings.Contains(stdout.String(), s) {
					t.Errorf("stdout unexpectedly contained %q\nstdout:\n%s", s, stdout.String())
				}
			}
		})
	}
}
