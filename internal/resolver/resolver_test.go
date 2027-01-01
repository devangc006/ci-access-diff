package resolver

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalFileReaderBlocksTraversalAndSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.yml")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.yml")); err != nil {
		t.Fatal(err)
	}

	r := NewLocalFileReader(root)
	if _, err := r.ReadFile(context.Background(), "../escape.yml"); err == nil {
		t.Fatal("expected traversal error")
	}
	if _, err := r.ReadFile(context.Background(), "/etc/passwd"); err == nil {
		t.Fatal("expected absolute path error")
	}
	if _, err := r.ReadFile(context.Background(), "link.yml"); err == nil {
		t.Fatal("expected symlink rejection error")
	}
}

func TestResolveCompositeActionAndCache(t *testing.T) {
	root := t.TempDir()
	actionDir := filepath.Join(root, ".github", "actions", "setup")
	if err := os.MkdirAll(actionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := []byte(`name: Setup
runs:
  using: composite
  steps:
    - name: Checkout PR
      uses: actions/checkout@v4
      with:
        ref: ${{ github.event.pull_request.head.sha }}
    - name: Install
      env:
        NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
      run: npm install
`)
	if err := os.WriteFile(filepath.Join(actionDir, "action.yaml"), src, 0o644); err != nil {
		t.Fatal(err)
	}

	res := New(NewLocalFileReader(root))
	meta1, err := res.ResolveAction(context.Background(), "./.github/actions/setup")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !meta1.IsComposite() || len(meta1.Runs.Steps) != 2 {
		t.Fatalf("unexpected action metadata: %+v", meta1)
	}
	if meta1.Runs.Steps[0].Line == 0 {
		t.Fatalf("expected non-zero line number for step 0")
	}

	// Second call should hit cache.
	meta2, err := res.ResolveAction(context.Background(), "./.github/actions/setup")
	if err != nil {
		t.Fatalf("unexpected error on cached call: %v", err)
	}
	if meta1 != meta2 {
		t.Fatal("expected cached ActionMetadata pointer to be reused")
	}
}

func FuzzResolveUses(f *testing.F) {
	f.Add("./.github/workflows/ci.yml")
	f.Add("../../../etc/passwd")
	f.Add("./.github/actions/setup")
	f.Add("/abs/path.yml")
	f.Add(`.\windows\path`)
	f.Add("")
	res := New(NewLocalFileReader(f.TempDir()))
	f.Fuzz(func(t *testing.T, uses string) {
		_, _ = res.ResolveWorkflow(context.Background(), uses)
		_, _ = res.ResolveAction(context.Background(), uses)
	})
}
