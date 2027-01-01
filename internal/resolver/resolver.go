package resolver

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/devangc006/ci-access-diff/internal/parser"
	"go.yaml.in/yaml/v3"
)

// MaxDepth limits how deeply reusable workflows and composite actions are followed.
const MaxDepth = 5

// FileReader reads repository files by slash-separated repository-relative path.
type FileReader interface {
	ReadFile(ctx context.Context, relPath string) ([]byte, error)
}

// LocalFileReader reads repository files safely from a local directory tree.
// It rejects path traversal, symlinks, non-regular files, and oversized files.
type LocalFileReader struct {
	rootDir string
}

// NewLocalFileReader creates a FileReader rooted at rootDir.
func NewLocalFileReader(rootDir string) *LocalFileReader {
	return &LocalFileReader{rootDir: rootDir}
}

// ReadFile reads relPath relative to rootDir without following symlinks outside root.
func (r *LocalFileReader) ReadFile(_ context.Context, relPath string) ([]byte, error) {
	cleaned, err := cleanRepoRelPath(relPath)
	if err != nil {
		return nil, err
	}

	absRoot, err := filepath.Abs(r.rootDir)
	if err != nil {
		return nil, fmt.Errorf("abs root: %w", err)
	}
	full := filepath.Join(absRoot, filepath.FromSlash(cleaned))

	// Ensure no intermediate component escapes rootDir via symlink.
	rel, err := filepath.Rel(absRoot, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("path escapes repository root: %s", relPath)
	}

	linfo, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to follow symlink: %s", cleaned)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", cleaned)
	}
	if linfo.Size() > parser.MaxFileBytes {
		return nil, fmt.Errorf("%s exceeds max size of %d bytes", cleaned, parser.MaxFileBytes)
	}

	f, err := os.Open(full)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, parser.MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > parser.MaxFileBytes {
		return nil, fmt.Errorf("%s exceeds max size of %d bytes", cleaned, parser.MaxFileBytes)
	}
	return data, nil
}

// ActionMetadata represents the subset of action.yml needed for composite action analysis.
type ActionMetadata struct {
	Name string
	Path string
	Runs ActionRuns
}

// ActionRuns describes the runs section of an action.yml file.
type ActionRuns struct {
	Using string
	Steps []ActionStep
}

// ActionStep describes one step inside a composite action, preserving its YAML line number.
type ActionStep struct {
	Name string
	If   string
	Uses string
	Run  string
	With map[string]string
	Env  map[string]string
	Line int
}

// IsComposite reports whether the action metadata describes a composite action.
func (a *ActionMetadata) IsComposite() bool {
	return a != nil && strings.EqualFold(strings.TrimSpace(a.Runs.Using), "composite")
}

// Resolver follows local reusable workflow and composite action references with caching
// and bounded depth.
type Resolver struct {
	reader      FileReader
	wfCache     map[string]*parser.ParsedWorkflow
	actionCache map[string]*ActionMetadata
}

// New creates a Resolver backed by reader.
func New(reader FileReader) *Resolver {
	return &Resolver{
		reader:      reader,
		wfCache:     make(map[string]*parser.ParsedWorkflow),
		actionCache: make(map[string]*ActionMetadata),
	}
}

// IsLocalRef reports whether a `uses:` reference targets a local path in the repository.
func IsLocalRef(uses string) bool {
	return strings.HasPrefix(strings.TrimSpace(uses), "./")
}

// ResolveWorkflow loads and parses a local reusable workflow (e.g. "./.github/workflows/build.yml").
func (r *Resolver) ResolveWorkflow(ctx context.Context, uses string) (*parser.ParsedWorkflow, error) {
	if r == nil || r.reader == nil {
		return nil, fmt.Errorf("resolver not configured")
	}
	relPath, err := cleanRepoRelPath(uses)
	if err != nil {
		return nil, err
	}
	if cached, ok := r.wfCache[relPath]; ok {
		return cached, nil
	}

	data, err := r.reader.ReadFile(ctx, relPath)
	if err != nil {
		return nil, fmt.Errorf("read reusable workflow %s: %w", relPath, err)
	}
	pw, err := parser.ParseWorkflow(relPath, data)
	if err != nil {
		return nil, err
	}
	pw.Path = relPath
	r.wfCache[relPath] = pw
	return pw, nil
}

// ResolveAction loads and parses a local action's action.yml or action.yaml file.
func (r *Resolver) ResolveAction(ctx context.Context, uses string) (*ActionMetadata, error) {
	if r == nil || r.reader == nil {
		return nil, fmt.Errorf("resolver not configured")
	}
	relPath, err := cleanRepoRelPath(uses)
	if err != nil {
		return nil, err
	}
	if cached, ok := r.actionCache[relPath]; ok {
		return cached, nil
	}

	var candidates []string
	lower := strings.ToLower(relPath)
	if strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") {
		candidates = []string{relPath}
	} else {
		candidates = []string{
			path.Join(relPath, "action.yml"),
			path.Join(relPath, "action.yaml"),
		}
	}

	var data []byte
	var foundPath string
	var lastErr error
	for _, cand := range candidates {
		b, err := r.reader.ReadFile(ctx, cand)
		if err == nil {
			data = b
			foundPath = cand
			break
		}
		lastErr = err
	}
	if foundPath == "" {
		return nil, fmt.Errorf("read action metadata for %s: %w", relPath, lastErr)
	}

	meta, err := ParseActionYAML(foundPath, data)
	if err != nil {
		return nil, err
	}
	r.actionCache[relPath] = meta
	return meta, nil
}

// ParseActionYAML safely parses an action.yml payload while preserving step line numbers.
func ParseActionYAML(relPath string, data []byte) (*ActionMetadata, error) {
	if len(data) > parser.MaxFileBytes {
		return nil, fmt.Errorf("%s: file exceeds max size of %d bytes", relPath, parser.MaxFileBytes)
	}
	if err := parser.ValidateYAMLSafety(data); err != nil {
		return nil, fmt.Errorf("%s: %w", relPath, err)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: invalid YAML: %w", relPath, err)
	}

	meta := &ActionMetadata{Path: relPath}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return meta, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return meta, fmt.Errorf("%s: expected mapping root", relPath)
	}

	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i].Value, root.Content[i+1]
		switch k {
		case "name":
			meta.Name = v.Value
		case "runs":
			if v.Kind == yaml.MappingNode {
				meta.Runs = parseRunsNode(v)
			}
		}
	}
	return meta, nil
}

func parseRunsNode(n *yaml.Node) ActionRuns {
	var runs ActionRuns
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		switch k {
		case "using":
			runs.Using = v.Value
		case "steps":
			if v.Kind == yaml.SequenceNode {
				for _, stepNode := range v.Content {
					if stepNode.Kind == yaml.MappingNode {
						runs.Steps = append(runs.Steps, parseStepNode(stepNode))
					}
				}
			}
		}
	}
	return runs
}

func parseStepNode(n *yaml.Node) ActionStep {
	step := ActionStep{
		Line: n.Line,
		With: make(map[string]string),
		Env:  make(map[string]string),
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		switch k {
		case "name":
			step.Name = v.Value
		case "if":
			step.If = v.Value
		case "uses":
			step.Uses = v.Value
		case "run":
			step.Run = v.Value
		case "with":
			if v.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(v.Content); j += 2 {
					step.With[strings.ToLower(v.Content[j].Value)] = v.Content[j+1].Value
				}
			}
		case "env":
			if v.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(v.Content); j += 2 {
					step.Env[v.Content[j].Value] = v.Content[j+1].Value
				}
			}
		}
	}
	return step
}

func cleanRepoRelPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("empty repository path")
	}
	p = strings.TrimPrefix(p, "./")
	if strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
		return "", fmt.Errorf("unsafe repository path: %s", raw)
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path escapes repository root: %s", raw)
	}
	return cleaned, nil
}
