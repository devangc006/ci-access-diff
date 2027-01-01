package parser

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rhysd/actionlint"
	"go.yaml.in/yaml/v3"
)

// Limits enforced before parsing untrusted workflow YAML files.
const (
	MaxFileBytes       = 1 << 20 // 1 MiB
	MaxYAMLDepth       = 64
	MaxYAMLAliases     = 50
	MaxYAMLNodes       = 10000
	MaxExpandedNodes   = 25000
	workflowSubdirPath = ".github/workflows"
)

// ParsedWorkflow holds the parsed AST and source metadata for one workflow file.
type ParsedWorkflow struct {
	// Name is the workflow filename relative to the workflows directory (e.g. "ci.yml").
	Name string
	// Path is the source filesystem path when loaded from disk.
	Path string
	// AST is the typed actionlint workflow syntax tree with line/column positions.
	AST *actionlint.Workflow
}

// ParseWorkflow safely parses a single workflow YAML payload into a ParsedWorkflow.
// It enforces size, nesting, alias, and node budgets before invoking actionlint,
// and recovers from any parser panic.
func ParseWorkflow(name string, data []byte) (pw *ParsedWorkflow, err error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("%s: file exceeds max size of %d bytes", name, MaxFileBytes)
	}

	if err := ValidateYAMLSafety(data); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}

	defer func() {
		if r := recover(); r != nil {
			pw = nil
			err = fmt.Errorf("%s: parser panic recovered: %v", name, r)
		}
	}()

	wf, errs := actionlint.Parse(data)
	if wf == nil {
		if len(errs) > 0 {
			return nil, fmt.Errorf("%s: parse error: %s", name, errs[0].Message)
		}
		return nil, fmt.Errorf("%s: empty or invalid workflow", name)
	}
	if len(errs) > 0 {
		// actionlint continues past syntax errors; fail loudly on structural errors
		// so broken YAML cannot silently mask access grants.
		return nil, fmt.Errorf("%s: parse error: %s", name, errs[0].Message)
	}

	return &ParsedWorkflow{
		Name: name,
		AST:  wf,
	}, nil
}

// LoadDir loads and parses all workflow YAML files from either a repository root
// (<dir>/.github/workflows) or a direct workflows directory (<dir>).
// Non-regular files and symlinks are skipped/rejected for safety.
func LoadDir(dir string) ([]*ParsedWorkflow, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}

	wfDir := filepath.Join(dir, workflowSubdirPath)
	if subInfo, err := os.Stat(wfDir); err != nil || !subInfo.IsDir() {
		wfDir = dir
	}

	entries, err := os.ReadDir(wfDir)
	if err != nil {
		return nil, fmt.Errorf("read directory %s: %w", wfDir, err)
	}

	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		// Reject symlinks to avoid reading outside the target directory.
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: refusing to follow symlink %s", wfDir, entry.Name())
		}
		if !isYAMLFile(entry.Name()) {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)

	workflows := make([]*ParsedWorkflow, 0, len(names))
	for _, name := range names {
		fullPath := filepath.Join(wfDir, name)
		data, err := readBoundedFile(fullPath, MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", fullPath, err)
		}
		pw, err := ParseWorkflow(name, data)
		if err != nil {
			return nil, err
		}
		pw.Path = fullPath
		workflows = append(workflows, pw)
	}

	return workflows, nil
}

func isYAMLFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds max size of %d bytes", maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds max size of %d bytes", maxBytes)
	}
	return data, nil
}

// ValidateYAMLSafety checks raw YAML bytes against nesting depth, node count,
// alias count, and alias-expansion budgets before deeper parsing.
func ValidateYAMLSafety(data []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("invalid YAML: %w", err)
	}
	if doc.Kind == 0 {
		return nil
	}

	v := &yamlSafetyVisitor{}
	if err := v.walk(&doc, 0, false); err != nil {
		return err
	}
	return nil
}

type yamlSafetyVisitor struct {
	nodes         int
	aliases       int
	expandedNodes int
}

func (v *yamlSafetyVisitor) walk(node *yaml.Node, depth int, inAlias bool) error {
	if node == nil {
		return nil
	}
	if depth > MaxYAMLDepth {
		return fmt.Errorf("YAML nesting depth exceeds limit (%d)", MaxYAMLDepth)
	}

	if inAlias {
		v.expandedNodes++
		if v.expandedNodes > MaxExpandedNodes {
			return fmt.Errorf("YAML alias expansion exceeds limit (%d nodes)", MaxExpandedNodes)
		}
	} else {
		v.nodes++
		if v.nodes > MaxYAMLNodes {
			return fmt.Errorf("YAML node count exceeds limit (%d)", MaxYAMLNodes)
		}
	}

	if node.Kind == yaml.AliasNode {
		v.aliases++
		if v.aliases > MaxYAMLAliases {
			return fmt.Errorf("YAML alias count exceeds limit (%d)", MaxYAMLAliases)
		}
		if node.Alias != nil {
			return v.walk(node.Alias, depth+1, true)
		}
		return nil
	}

	for _, child := range node.Content {
		if err := v.walk(child, depth+1, inAlias); err != nil {
			return err
		}
	}
	return nil
}
