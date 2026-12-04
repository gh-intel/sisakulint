package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// disabledRepo has a workflow with a finding at path (under .github/workflows/);
// call adds workflow_call to its events.
func disabledRepo(t *testing.T, file string, call bool) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	on := "on:\n  pull_request_target:\n"
	if call {
		on += "  workflow_call:\n"
	}
	src := on + "permissions: {}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n          persist-credentials: false\n      - run: make test\n"
	if err := os.WriteFile(filepath.Join(dir, ".github", "workflows", file), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

type disabledReport struct {
	Findings []struct {
		Rule      string `json:"rule"`
		Severity  string `json:"severity"`
		Certainty string `json:"certainty"`
		Disabled  *bool  `json:"workflow_disabled"`
	} `json:"findings"`
}

func readDisabled(t *testing.T, out string) disabledReport {
	t.Helper()
	var r disabledReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return r
}

func TestWorkflowDisabledMark(t *testing.T) {
	const fact = "workflow.enabled[repo=o/r,path=.github/workflows/w.yml]="
	dir := disabledRepo(t, "w.yml", false)
	base := run(t, args("--root", dir, "--repo", "o/r"))
	off := run(t, args("--root", dir, "--repo", "o/r", "--fact", fact+"false"))
	on := run(t, args("--root", dir, "--repo", "o/r", "--fact", fact+"true"))
	b, d, e := readDisabled(t, base.stdout), readDisabled(t, off.stdout), readDisabled(t, on.stdout)
	if len(d.Findings) == 0 || len(d.Findings) != len(b.Findings) || len(e.Findings) != len(b.Findings) {
		t.Fatalf("findings: base %d, disabled %d, enabled %d", len(b.Findings), len(d.Findings), len(e.Findings))
	}
	for i, f := range d.Findings {
		if f.Disabled == nil || !*f.Disabled {
			t.Errorf("finding %d: no workflow_disabled: true", i)
		}
		if f.Certainty != b.Findings[i].Certainty || f.Severity != b.Findings[i].Severity {
			t.Errorf("finding %d: certainty or severity changed", i)
		}
		if e.Findings[i].Disabled != nil || b.Findings[i].Disabled != nil {
			t.Errorf("finding %d: marked without a false answer", i)
		}
	}
	if off.code != base.code || on.code != base.code {
		t.Errorf("exit codes: base %d, disabled %d, enabled %d", base.code, off.code, on.code)
	}
	line := run(t, raw("--format=line", "--root", dir, "--repo", "o/r", "--fact", fact+"false"))
	if !strings.Contains(line.stdout, "workflow disabled]") {
		t.Errorf("line: %s", line.stdout)
	}
	text := run(t, raw("--format=text", "--detail=full", "--root", dir, "--repo", "o/r", "--fact", fact+"false"))
	if !strings.Contains(text.stdout, "\n  workflow disabled\n") {
		t.Errorf("text: %s", text.stdout)
	}
	sarif := run(t, raw("--format=sarif", "--root", dir, "--repo", "o/r", "--fact", fact+"false"))
	if !strings.Contains(sarif.stdout, `"workflow_disabled": true`) {
		t.Errorf("sarif: %s", sarif.stdout)
	}
}

func TestWorkflowDisabledNotMarked(t *testing.T) {
	dir := disabledRepo(t, "w.yml", true)
	got := run(t, args("--root", dir, "--repo", "o/r", "--fact", "workflow.enabled[repo=o/r,path=.github/workflows/w.yml]=false"))
	r := readDisabled(t, got.stdout)
	if len(r.Findings) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range r.Findings {
		if f.Disabled != nil {
			t.Error("a workflow with workflow_call is marked")
		}
	}
}
