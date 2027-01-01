package parser

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseWorkflowValid(t *testing.T) {
	src := []byte(`name: CI
on: [pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo ok
`)
	pw, err := ParseWorkflow("ci.yml", src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pw.Name != "ci.yml" {
		t.Fatalf("got name %q, want ci.yml", pw.Name)
	}
	if _, ok := pw.AST.Jobs["test"]; !ok {
		t.Fatalf("expected job 'test' in parsed AST")
	}
}

func TestParseWorkflowRejectsOversized(t *testing.T) {
	data := bytes.Repeat([]byte("a"), MaxFileBytes+1)
	if _, err := ParseWorkflow("big.yml", data); err == nil {
		t.Fatal("expected error for oversized workflow")
	}
}

func TestParseWorkflowRejectsDeepNesting(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxYAMLDepth+10; i++ {
		b.WriteString(strings.Repeat("  ", i))
		b.WriteString("a:\n")
	}
	if _, err := ParseWorkflow("deep.yml", []byte(b.String())); err == nil {
		t.Fatal("expected error for deeply nested YAML")
	}
}

func TestParseWorkflowRejectsAliasBomb(t *testing.T) {
	src := []byte(`a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
`)
	if _, err := ParseWorkflow("bomb.yml", src); err == nil {
		t.Fatal("expected error for YAML alias bomb")
	}
}

func TestLoadDirRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(target, []byte("name: x\non: push\njobs: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(wfDir, "link.yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("expected error when workflows directory contains a symlink")
	}
}

func FuzzParseWorkflow(f *testing.F) {
	f.Add([]byte("name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"))
	f.Add([]byte("on:\n  pull_request_target:\npermissions: write-all\n"))
	f.Add([]byte(":::invalid:::"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseWorkflow("fuzz.yml", data)
	})
}
