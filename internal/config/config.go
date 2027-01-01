package config

import (
	"context"
	"fmt"
	"strings"

	"github.com/devangc006/ci-access-diff/internal/diff"
	"github.com/devangc006/ci-access-diff/internal/graph"
	"github.com/devangc006/ci-access-diff/internal/parser"
	"github.com/devangc006/ci-access-diff/internal/resolver"
	"go.yaml.in/yaml/v3"
)

// FilePath is the repository-relative path of the optional configuration file.
// Always read this from the base commit so a PR cannot silence its own warnings.
const FilePath = ".github/ci-access-diff.yml"

// Config represents the optional .github/ci-access-diff.yml policy file.
type Config struct {
	FailOn string       `yaml:"fail_on"`
	Ignore []IgnoreRule `yaml:"ignore"`
}

// IgnoreRule suppresses matching findings for auditing-approved cases.
type IgnoreRule struct {
	Rule     string `yaml:"rule"`
	Workflow string `yaml:"workflow"`
	Job      string `yaml:"job"`
	Reason   string `yaml:"reason"`
}

// LoadFromReader reads and parses .github/ci-access-diff.yml from reader (always the base commit).
// If the file is absent or unreadable due to not existing, it returns an empty Config and nil error.
func LoadFromReader(ctx context.Context, reader resolver.FileReader) (Config, error) {
	if reader == nil {
		return Config{}, nil
	}
	data, err := reader.ReadFile(ctx, FilePath)
	if err != nil {
		return Config{}, nil
	}
	return Parse(data)
}

// Parse validates and decodes a configuration YAML payload.
func Parse(data []byte) (Config, error) {
	if len(data) > parser.MaxFileBytes {
		return Config{}, fmt.Errorf("%s exceeds max size of %d bytes", FilePath, parser.MaxFileBytes)
	}
	if err := parser.ValidateYAMLSafety(data); err != nil {
		return Config{}, fmt.Errorf("%s: %w", FilePath, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("%s: invalid YAML: %w", FilePath, err)
	}

	cfg.FailOn = strings.ToLower(strings.TrimSpace(cfg.FailOn))
	if cfg.FailOn != "" {
		switch cfg.FailOn {
		case "high", "medium", "low", "info", "none":
		default:
			return Config{}, fmt.Errorf("%s: invalid fail_on %q (expected high, medium, low, info, or none)", FilePath, cfg.FailOn)
		}
	}

	for i := range cfg.Ignore {
		cfg.Ignore[i].Rule = strings.ToUpper(strings.TrimSpace(cfg.Ignore[i].Rule))
		cfg.Ignore[i].Workflow = strings.TrimSpace(cfg.Ignore[i].Workflow)
		cfg.Ignore[i].Job = strings.TrimSpace(cfg.Ignore[i].Job)
		cfg.Ignore[i].Reason = strings.TrimSpace(cfg.Ignore[i].Reason)
		if cfg.Ignore[i].Rule == "" {
			return Config{}, fmt.Errorf("%s: ignore[%d].rule is required", FilePath, i)
		}
	}
	return cfg, nil
}

// Apply moves any AddedFindings matched by Ignore rules into IgnoredFindings
// so they do not fail the check while remaining visible for transparency.
func (c Config) Apply(res diff.Result) diff.Result {
	if len(c.Ignore) == 0 || len(res.AddedFindings) == 0 {
		return res
	}
	var kept, ignored []graph.Finding
	for _, f := range res.AddedFindings {
		if c.shouldIgnore(f) {
			ignored = append(ignored, f)
		} else {
			kept = append(kept, f)
		}
	}
	res.AddedFindings = kept
	res.IgnoredFindings = append(res.IgnoredFindings, ignored...)
	return res
}

func (c Config) shouldIgnore(f graph.Finding) bool {
	ruleID := strings.ToUpper(strings.TrimSpace(f.RuleID))
	for _, ig := range c.Ignore {
		if ig.Rule != ruleID {
			continue
		}
		if ig.Workflow != "" && !matchesWorkflow(f.Grant.Workflow, ig.Workflow) {
			continue
		}
		if ig.Job != "" && f.Grant.Job != ig.Job {
			continue
		}
		return true
	}
	return false
}

func matchesWorkflow(actual, pattern string) bool {
	if actual == pattern {
		return true
	}
	return strings.HasSuffix(actual, "/"+pattern) || strings.HasSuffix(pattern, "/"+actual)
}
