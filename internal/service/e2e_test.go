//go:build e2e

// End-to-end test against the real world: OSV.dev, npm, the go tool and,
// when installed, poetry / uv / pipenv.
// Run with `make test-e2e`. Not part of `make test` / CI because it needs
// network access and is slower.
package service

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sbomapp/internal/fixer"
	"sbomapp/internal/gitutil"
	"sbomapp/internal/sbom"
	"sbomapp/internal/shellenv"
	"sbomapp/internal/vuln"
)

// Fixture files carry a ".fixture" suffix so GitHub's dependency graph does
// not report the intentionally vulnerable versions as real alerts.
const fixtureSuffix = ".fixture"

func copyFixture(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		out := filepath.Join(dst, strings.TrimSuffix(rel, fixtureSuffix))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(out, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestE2E_ScanFixRescan(t *testing.T) {
	shellenv.EnsureLoginPath()
	for _, tool := range []string{"npm", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	root := copyFixture(t, "testdata/vulnerable")
	// pipenv creates a virtualenv to resolve in; keep it out of ~/.local.
	t.Setenv("WORKON_HOME", t.TempDir())
	svc := &Service{
		Scanner: sbom.NewScanner(),
		Checker: vuln.NewChecker(vuln.NewOSVClient()),
		Fixer:   fixer.DefaultService(),
		Git:     gitutil.Git{},
	}
	ctx := context.Background()

	rep, err := svc.Scan(ctx, root, logf(t))
	if err != nil {
		t.Fatal(err)
	}
	// Packages pinned to known-vulnerable versions, per manifest. The same
	// npm project exists once per JS package manager.
	want := map[string]bool{
		"svc/go.mod|golang.org/x/text": false,
		"svc/go.mod|stdlib":            false,
		"ml/requirements.txt|jinja2":   false,
		"ml/requirements.txt|requests": false,
	}
	for _, lock := range []string{"web/package-lock.json", "web-yarn/yarn.lock", "web-berry/yarn.lock", "web-pnpm/pnpm-lock.yaml"} {
		want[lock+"|lodash"] = false
		want[lock+"|minimist"] = false
	}
	// Python lock projects need poetry / uv / pipenv on PATH; without them
	// only the analysis is checked and fixes for that project are skipped.
	skipFix := map[string]bool{}
	for lock, tool := range map[string]string{"ml-poetry/poetry.lock": "poetry", "ml-uv/uv.lock": "uv", "ml-pipenv/Pipfile.lock": "pipenv"} {
		want[lock+"|requests"] = false
		want[lock+"|urllib3"] = false
		if _, err := exec.LookPath(tool); err != nil {
			t.Logf("%s not installed: %s will be analysed but not fixed", tool, lock)
			skipFix[lock] = true
		}
	}
	var reqs []fixer.Request
	for _, f := range rep.Findings {
		k := f.Component.Manifest + "|" + f.Component.Name
		if _, ok := want[k]; ok {
			want[k] = true
		}
		if !f.Fixable || skipFix[f.Component.Manifest] {
			continue
		}
		reqs = append(reqs, fixer.Request{
			Ecosystem: f.Component.Ecosystem, Name: f.Component.Name,
			CurrentVersion: f.Component.Version, TargetVersion: f.FixVersion,
			Manifest: f.Component.Manifest, Direct: f.Component.Direct,
		})
	}
	for k, found := range want {
		if !found {
			t.Errorf("expected %s to be reported as vulnerable", k)
		}
	}

	pipenvDefault := func() map[string]json.RawMessage {
		var lock struct{ Default map[string]json.RawMessage }
		data, err := os.ReadFile(filepath.Join(root, "ml-pipenv", "Pipfile.lock"))
		if err == nil {
			err = json.Unmarshal(data, &lock)
		}
		if err != nil || lock.Default == nil {
			t.Fatalf("ml-pipenv/Pipfile.lock: %v", err)
		}
		return lock.Default
	}
	defaultBefore := pipenvDefault()
	if _, ok := defaultBefore["pytest"]; ok {
		t.Fatal("fixture: pytest must be dev-only")
	}

	fr, err := svc.Fix(ctx, root, reqs, logf(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range fr.Fix.Results {
		if !r.Success {
			t.Errorf("fix %s failed: %s", r.Request.Name, r.Message)
		}
	}
	if fr.Rescan == nil {
		t.Fatal("rescan missing")
	}
	// Fixing the dev-only pytest must not add it (or its own dependencies)
	// to the runtime ("default") pins. New runtime dependencies of upgraded
	// packages (charset-normalizer for requests) are expected there.
	after := pipenvDefault()
	for _, name := range []string{"pytest", "pluggy", "iniconfig"} {
		if _, ok := after[name]; ok {
			t.Errorf("pipenv fix added dev-only %s to Pipfile.lock default", name)
		}
	}
	for _, f := range fr.Rescan.Findings {
		if f.Fixable && !skipFix[f.Component.Manifest] {
			t.Errorf("still fixable after fix: %s %s@%s -> %s", f.Component.Manifest, f.Component.Name, f.Component.Version, f.FixVersion)
		}
	}
	for _, c := range fr.Fix.Commands {
		t.Logf("[%s] $ %s (ok=%v)", c.Dir, c.Command, c.Success)
	}
}

func logf(t *testing.T) func(string) {
	return func(s string) { t.Log(s) }
}
