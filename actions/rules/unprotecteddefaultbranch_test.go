package rules

import (
	"testing"
	"testing/fstest"

	"github.com/gh-intel/sisakulint/actions/lint"
)

const unprotectedAnswer = `{"query":{"kind":"repo.default-branch-protection"},"state":"found","value":{"branch_protection_rule":false,"rules":[],"required_approvals":0}}`

// TestUnprotectedDefaultBranchOnce: a run reports the repository once, at
// the first workflow, and its fingerprint stays when a workflow with a name
// before that one is added.
func TestUnprotectedDefaultBranchOnce(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	wf := file("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n")
	public := `{"query":{"kind":"repo.public"},"state":"found","value":true}`
	run := func(fsys fstest.MapFS, facts ...string) []lint.QualityFinding {
		return qualityReportFS(t, UnprotectedDefaultBranchID, fsys, storeOf(t, facts...)).QualityFindings
	}
	one := run(fstest.MapFS{".github/workflows/m.yml": wf, ".github/workflows/z.yml": wf}, unprotectedAnswer, public)
	if len(one) != 1 || one[0].Location.File.Input.String() != ".github/workflows/m.yml" || one[0].Certainty != lint.CertaintyConfirmed {
		t.Fatalf("two workflows: %+v", one)
	}
	two := run(fstest.MapFS{".github/workflows/a.yml": wf, ".github/workflows/m.yml": wf, ".github/workflows/z.yml": wf}, unprotectedAnswer, public)
	if len(two) != 1 || two[0].Location.File.Input.String() != ".github/workflows/a.yml" || two[0].Fingerprint != one[0].Fingerprint {
		t.Errorf("a workflow added before: %+v, want the fingerprint %s", two, one[0].Fingerprint)
	}
	// a workflow that writes no on, and an action.yml, are not where it is
	odd := run(fstest.MapFS{".github/workflows/a.yml": file("jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n"),
		".github/actions/a/action.yml": file("name: a\ndescription: a\nruns:\n  using: composite\n  steps: []\n"), ".github/workflows/m.yml": wf}, unprotectedAnswer, public)
	if len(odd) != 1 || odd[0].Location.File.Input.String() != ".github/workflows/m.yml" {
		t.Errorf("a workflow without on: %+v", odd)
	}
	fsys := fstest.MapFS{".github/workflows/m.yml": wf}
	if got := run(fsys, unprotectedAnswer, `{"query":{"kind":"repo.public"},"state":"found","value":false}`); len(got) != 0 {
		t.Errorf("a private repository: %+v", got)
	}
	if got := run(fsys, public); len(got) != 0 {
		t.Errorf("no answer of the protection: %+v", got)
	}
	if got := run(fsys, unprotectedAnswer); len(got) != 1 || got[0].Certainty != lint.CertaintyConditional {
		t.Errorf("no answer of repo.public: %+v", got)
	}
}

// TestUnprotectedDefaultBranchPolicy: without a policy any protection will
// do, also a ruleset of the organization; a policy says what is missing.
func TestUnprotectedDefaultBranchPolicy(t *testing.T) {
	fsys := fstest.MapFS{".github/workflows/m.yml": &fstest.MapFile{Data: []byte("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n")}}
	const (
		signed   = `{"branch_protection_rule":false,"rules":["required_signatures"],"required_approvals":0}`
		reviewed = `{"branch_protection_rule":false,"rules":["pull_request"],"required_approvals":1}`
		classic  = `{"branch_protection_rule":true,"rules":[],"required_approvals":0}`
		none     = `{"branch_protection_rule":false,"rules":[],"required_approvals":0}`
	)
	for _, c := range []struct{ name, protection, policy, want string }{
		{"no policy", signed, "", ""},
		{"no policy, a branch protection rule", classic, "", ""},
		{"an empty policy", signed, `{}`, ""},
		{"met", reviewed, `{"required_rules":["pull_request"],"required_approvals":1}`, ""},
		{"no pull request", signed, `{"required_rules":["pull_request"]}`, "unprotected-default-branch.below-policy"},
		{"too few approvals", reviewed, `{"required_approvals":2}`, "unprotected-default-branch.below-policy"},
		{"a branch protection rule will do", classic, `{"required_rules":["pull_request"]}`, ""},
		{"a branch protection rule will not do", classic, `{"accept_branch_protection_rule":false}`, "unprotected-default-branch.below-policy"},
		{"nothing at all", none, `{"required_rules":["pull_request"]}`, "unprotected-default-branch.no-protection"},
	} {
		answers := []string{`{"query":{"kind":"repo.default-branch-protection"},"state":"found","value":` + c.protection + `}`, `{"query":{"kind":"repo.public"},"state":"found","value":true}`}
		if c.policy != "" {
			answers = append(answers, `{"query":{"kind":"repo.branch-protection-policy"},"state":"found","value":`+c.policy+`}`)
		}
		got := ""
		for _, f := range qualityReportFS(t, UnprotectedDefaultBranchID, fsys, storeOf(t, answers...)).QualityFindings {
			got += f.Args.KindID().String()
			if f.Certainty != lint.CertaintyConfirmed {
				t.Errorf("%s: %v", c.name, f.Certainty)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
