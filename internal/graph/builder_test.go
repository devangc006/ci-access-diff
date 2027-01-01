package graph

import (
	"fmt"
	"testing"

	"github.com/devangc006/ci-access-diff/internal/parser"
)

func buildFromYAML(t *testing.T, name, src string) *AccessGraph {
	t.Helper()
	pw, err := parser.ParseWorkflow(name, []byte(src))
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return Build([]*parser.ParsedWorkflow{pw})
}

func TestBuildPermissionsJobOverridesWorkflow(t *testing.T) {
	ag := buildFromYAML(t, "ci.yml", `
name: CI
on: push
permissions:
  contents: write
jobs:
  readonly:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo ok
  inherits:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`)
	ro := Grant{Actor: ActorWriter, Code: CodeBase, Capability: "token:contents:write", Workflow: "ci.yml", Job: "readonly", Certainty: CertaintyConfirmed}
	if _, ok := ag.Grants[ro]; ok {
		t.Fatalf("expected job permissions: contents: read to override workflow write permission")
	}
	inh := Grant{Actor: ActorWriter, Code: CodeBase, Capability: "token:contents:write", Workflow: "ci.yml", Job: "inherits", Certainty: CertaintyConfirmed}
	if _, ok := ag.Grants[inh]; !ok {
		t.Fatalf("expected job without permissions to inherit workflow contents: write")
	}
}

func TestBuildMissingPermissionsIsUnknown(t *testing.T) {
	ag := buildFromYAML(t, "ci.yml", `
name: CI
on: pull_request_target
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
`)
	want := Grant{
		Actor:      ActorFork,
		Code:       CodePRHead,
		Capability: CapabilityTokenDefault,
		Workflow:   "ci.yml",
		Job:        "test",
		Certainty:  CertaintyUnknown,
	}
	if _, ok := ag.Grants[want]; !ok {
		t.Fatalf("expected unknown default grant %+v, got %+v", want, ag.Grants)
	}
}

func TestBuildConditionalPathIsPossible(t *testing.T) {
	ag := buildFromYAML(t, "ci.yml", `
name: CI
on: pull_request_target
permissions:
  contents: read
jobs:
  test:
    if: github.event.label.name == 'safe-to-test'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: install
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: npm install
`)
	want := Grant{
		Actor:      ActorFork,
		Code:       CodePRHead,
		Capability: "secret:NPM_TOKEN",
		Workflow:   "ci.yml",
		Job:        "test",
		Certainty:  CertaintyPossible,
	}
	if _, ok := ag.Grants[want]; !ok {
		t.Fatalf("expected possible grant %+v, got %+v", want, ag.Grants)
	}
}

func TestBuildSecretExtractionExcludesGitHubTokenAndSupportsBrackets(t *testing.T) {
	ag := buildFromYAML(t, "ci.yml", `
name: CI
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - env:
          GH: ${{ secrets.GITHUB_TOKEN }}
          TOK1: ${{ secrets.NPM_TOKEN }}
          TOK2: ${{ secrets['DEPLOY_KEY'] }}
        run: echo ok
`)
	if _, ok := ag.Grants[Grant{Actor: ActorWriter, Code: CodeBase, Capability: "secret:GITHUB_TOKEN", Workflow: "ci.yml", Job: "test", Certainty: CertaintyConfirmed}]; ok {
		t.Fatal("GITHUB_TOKEN should not be emitted as a named secret grant")
	}
	for _, name := range []string{"secret:NPM_TOKEN", "secret:DEPLOY_KEY"} {
		g := Grant{Actor: ActorWriter, Code: CodeBase, Capability: name, Workflow: "ci.yml", Job: "test", Certainty: CertaintyConfirmed}
		if _, ok := ag.Grants[g]; !ok {
			t.Fatalf("missing expected grant %+v", g)
		}
	}
}

func TestBuildCheckoutV7MarksPossibleUnlessAllowUnsafe(t *testing.T) {
	v7 := buildFromYAML(t, "ci.yml", `
name: CI
on: pull_request_target
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: npm install
`)
	wantPossible := Grant{Actor: ActorFork, Code: CodePRHead, Capability: "secret:NPM_TOKEN", Workflow: "ci.yml", Job: "test", Certainty: CertaintyPossible}
	rec, ok := v7.Grants[wantPossible]
	if !ok {
		t.Fatalf("expected v7 checkout without opt-out to be marked possible, got %+v", v7.Grants)
	}
	if rec.Evidence.CheckoutNote == "" {
		t.Fatal("expected checkout note explaining v7 block")
	}

	v7Unsafe := buildFromYAML(t, "ci.yml", `
name: CI
on: pull_request_target
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: npm install
`)
	wantConfirmed := Grant{Actor: ActorFork, Code: CodePRHead, Capability: "secret:NPM_TOKEN", Workflow: "ci.yml", Job: "test", Certainty: CertaintyConfirmed}
	if _, ok := v7Unsafe.Grants[wantConfirmed]; !ok {
		t.Fatalf("expected allow-unsafe-pr-checkout: true to be confirmed, got %+v", v7Unsafe.Grants)
	}
}

func TestBuildWorkflowRunDownloadArtifactTaintsJob(t *testing.T) {
	ag := buildFromYAML(t, "ci.yml", `
name: After
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: pr-build
      - env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: ./run-downloaded.sh
`)
	want := Grant{Actor: ActorFork, Code: CodePRHead, Capability: "secret:NPM_TOKEN", Workflow: "ci.yml", Job: "process", Certainty: CertaintyConfirmed}
	if _, ok := ag.Grants[want]; !ok {
		t.Fatalf("expected workflow_run artifact download to taint subsequent secret grant, got %+v", ag.Grants)
	}
}

func BenchmarkAnalyze50Workflows(b *testing.B) {
	src := []byte(`
name: CI
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: install
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: npm install
`)
	wfs := make([]*parser.ParsedWorkflow, 0, 50)
	for i := 0; i < 50; i++ {
		pw, err := parser.ParseWorkflow(fmt.Sprintf("wf-%02d.yml", i), src)
		if err != nil {
			b.Fatal(err)
		}
		wfs = append(wfs, pw)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Build(wfs)
	}
}

func TestCheckoutBlocksForkPR(t *testing.T) {
	cases := map[string]bool{
		"v1": false, "v2": true, "v4": true, "v7": true,
		"v4.3.1": false, "v4.4.0": true, "v6.0.2": false, "v6.1.0": true,
		"main": false, "de0fac2e4500dabe0009e67214ff5f5447ce83dd": false,
	}
	for ref, want := range cases {
		if got := checkoutBlocksForkPR(ref); got != want {
			t.Errorf("checkoutBlocksForkPR(%q) = %v, want %v", ref, got, want)
		}
	}
}
