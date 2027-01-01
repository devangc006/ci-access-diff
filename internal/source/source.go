package source

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/devangc006/ci-access-diff/internal/parser"
)

// Source abstracts repository file reads so the parser, resolver, CLI, tests,
// and server share one analysis core with no direct network calls.
type Source interface {
	ReadFile(ctx context.Context, repo, sha, filePath string) ([]byte, error)
	ListDir(ctx context.Context, repo, sha, dirPath string) ([]string, error)
}

// LocalSource implements Source against a local directory tree.
// It rejects path traversal, absolute paths, symlinks, non-regular files,
// and files larger than parser.MaxFileBytes.
type LocalSource struct {
	rootDir string
}

// NewLocalSource creates a LocalSource rooted at rootDir.
func NewLocalSource(rootDir string) *LocalSource {
	return &LocalSource{rootDir: rootDir}
}

// ReadFile reads filePath relative to rootDir.
func (s *LocalSource) ReadFile(_ context.Context, _, _, filePath string) ([]byte, error) {
	full, cleaned, err := s.safeJoin(filePath)
	if err != nil {
		return nil, err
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

// ListDir returns sorted regular file names inside dirPath relative to rootDir.
func (s *LocalSource) ListDir(_ context.Context, _, _, dirPath string) ([]string, error) {
	full, _, err := s.safeJoin(dirPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(full)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

func (s *LocalSource) safeJoin(raw string) (full string, cleaned string, err error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", "", fmt.Errorf("empty repository path")
	}
	p = strings.TrimPrefix(p, "./")
	if strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
		return "", "", fmt.Errorf("unsafe repository path: %s", raw)
	}
	cleaned = path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", "", fmt.Errorf("path escapes repository root: %s", raw)
	}
	absRoot, err := filepath.Abs(s.rootDir)
	if err != nil {
		return "", "", fmt.Errorf("abs root: %w", err)
	}
	full = filepath.Join(absRoot, filepath.FromSlash(cleaned))
	rel, err := filepath.Rel(absRoot, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("path escapes repository root: %s", raw)
	}
	return full, cleaned, nil
}
