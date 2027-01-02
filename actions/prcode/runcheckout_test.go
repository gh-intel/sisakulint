package prcode

import (
	"slices"
	"strings"
	"testing"

	"github.com/gh-intel/sisakulint/actions/calls"
)

// TestRunCheckouts: gh pr checkout of the number of a pull request, of a
// literal number, and the near misses.
func TestRunCheckouts(t *testing.T) {
	for _, c := range []struct {
		run  string
		want string // the ${{ }} or the literal number found; "" for none
	}{
		{"gh pr checkout ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"gh pr checkout \"${{ github.event.number }}\"", "${{ github.event.number }}"},
		{"gh pr checkout ${{ github.event.issue.number }}", "${{ github.event.issue.number }}"},
		{"gh pr checkout ${{ github.event.workflow_run.pull_requests[0].number }}", "${{ github.event.workflow_run.pull_requests[0].number }}"},
		{"gh pr checkout -b pr --repo o/r --force ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"gh pr checkout -R o/r -- ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"echo a && gh pr checkout ${{ github.event.pull_request.number }}", "${{ github.event.pull_request.number }}"},
		{"gh pr checkout-x ${{ github.event.pull_request.number }}", ""},
		{"gh pr view ${{ github.event.pull_request.number }}", ""},
		{"gh pr checkout ${{ github.event.pull_request.title }}", ""},
		{"gh pr checkout ${{ inputs.pr }}", ""},
		{"gh pr checkout 42", "42"},
		{"gh pr checkout \"123\" && npm ci", "123"},
		{"gh pr checkout -R o/r 7", "7"},
		{"gh pr checkout 0", ""},
		{"gh pr checkout 042", ""},
		{"gh pr checkout 42x", ""},
		{"gh pr checkout x42", ""},
		{"gh pr checkout -b 42", ""},
		{"gh pr checkout main", ""},
		{"gh pr checkout x${{ github.event.pull_request.number }}", ""},
		{"gh pr checkout -b ${{ github.event.pull_request.number }}", ""},
	} {
		w := mustWorkflow(t, "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: '"+c.run+"'\n")
		j := w.Jobs.Value.Entries[0].Value.Value
		x := j.Steps.Value.Items[0]
		got := RunCheckouts(w, &j, x, nil)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: %q; want none", c.run, got[0].Text)
		case c.want != "" && len(got) != 1:
			t.Errorf("%s: %d sites; want 1", c.run, len(got))
		case c.want != "":
			if e := got[0].NumberText; e != c.want {
				t.Errorf("%s: %q; want %q", c.run, e, c.want)
			}
			if len(got[0].Events) == 0 {
				t.Errorf("%s: no events", c.run)
			}
		}
	}
	// a run of pwsh is not read
	w := mustWorkflow(t, "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr checkout ${{ github.event.pull_request.number }}\n        shell: pwsh\n")
	j := w.Jobs.Value.Entries[0].Value.Value
	if got := RunCheckouts(w, &j, j.Steps.Value.Items[0], nil); len(got) != 0 {
		t.Errorf("pwsh: %d sites", len(got))
	}
}

// TestRunCheckoutsVariable: gh pr checkout of a shell variable is read by
// the value env gives it, and is Unknown when the value is not known.
func TestRunCheckoutsVariable(t *testing.T) {
	const n = "${{ github.event.pull_request.number }}"
	const unknown = "unknown "
	for _, c := range []struct {
		wfEnv, jobEnv, env string // the value of N
		run                string
		want               string // NumberText, after unknown when Unknown; "" for none
	}{
		{env: n, run: `gh pr checkout "$N"`, want: n},
		{env: n, run: `gh pr checkout $N`, want: n},
		{env: n, run: `gh pr checkout "${N}" --force`, want: n},
		{env: n, run: `gh pr checkout -R "$R" -- "$N"`, want: n},
		// an option with its value in the same word
		{env: n, run: `gh pr checkout --repo="$R" "$N"`, want: n},
		{env: n, run: `gh pr checkout "--repo=$R" "$N"`, want: n},
		{env: n, run: `gh pr checkout -R"$R" "$N"`, want: n},
		{env: n, run: `gh pr checkout -b"$B" --force "$N"`, want: n},
		{run: `gh pr checkout --repo="$R" ` + n, want: n},
		{run: `gh pr checkout --repo="$R" 42`, want: "42"},
		{env: n, run: `gh pr checkout --repo="$R"`},
		{env: n, run: `gh pr checkout "$F" "$N"`, want: unknown + `"$F"`},
		{jobEnv: n, run: `gh pr checkout "$N"`, want: n},
		{wfEnv: n, run: `gh pr checkout "$N"`, want: n},
		{env: "42", run: `gh pr checkout "$N"`, want: "42"},
		{wfEnv: n, env: "main", run: `gh pr checkout "$N"`}, // the step's env is the value
		{env: "${{ github.event.pull_request.base.ref }}", run: `gh pr checkout "$N"`},
		{wfEnv: "main", env: n, run: `gh pr checkout "$N"`, want: n},
		{env: "x" + n, run: `gh pr checkout "$N"`, want: unknown + `"$N"`},
		{env: "${{ inputs.pr }}", run: `gh pr checkout "$N"`, want: unknown + `"$N"`},
		{env: n, run: `gh pr checkout "$n"`, want: unknown + `"$n"`}, // names differ in case
		{run: `gh pr checkout "$N"`, want: unknown + `"$N"`},
		{env: n, run: `N=$(./pick.sh); gh pr checkout "$N"`, want: unknown + `"$N"`},
		{env: n, run: `gh pr checkout "$N"; N=1`, want: n},
		{run: `gh pr checkout "$(./pick.sh)"`, want: unknown + `"$(./pick.sh)"`},
		{run: `for p in 1 2; do gh pr checkout "$p"; done`, want: unknown + `"$p"`},
		{run: `gh pr checkout "$N"; gh pr checkout "$M"`, want: unknown + `"$N"`}, // one gap of the run
		{run: `gh pr checkout "$N"; gh pr checkout 42`, want: "42"},
		{run: `gh pr checkout -b "$N"`},
		{run: `gh pr view "$N"`},
	} {
		env := func(indent, v string) string {
			if v == "" {
				return ""
			}
			return indent + "env:\n" + indent + "  N: " + v + "\n"
		}
		w := mustWorkflow(t, "on: pull_request_target\n"+env("", c.wfEnv)+"jobs:\n  a:\n    runs-on: ubuntu-latest\n"+env("    ", c.jobEnv)+"    steps:\n      - run: |\n          "+c.run+"\n"+env("        ", c.env))
		j := w.Jobs.Value.Entries[0].Value.Value
		var got []string
		for _, s := range RunCheckouts(w, &j, j.Steps.Value.Items[0], nil) {
			text := s.NumberText
			if s.Unknown {
				text = unknown + text
			}
			got = append(got, text)
			if s.Unknown == s.Mutable || (s.MovingRef == "") != s.Unknown || len(s.Events) == 0 {
				t.Errorf("%+v: %+v", c, s)
			}
		}
		if strings.Join(got, "|") != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// TestAnalyzeRunCheckouts: the events whose payload has the number, and
// the steps after the command that run the workspace's tree.
func TestAnalyzeRunCheckouts(t *testing.T) {
	for _, c := range []struct {
		on   string
		want bool
	}{
		{"{issue_comment: {types: [created]}}", true},
		{"[pull_request_target, issue_comment]", true}, // the issue's number is in issue_comment's payload only
		{"push", false},
	} {
		w := mustWorkflow(t, "on: "+c.on+"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr checkout ${{ github.event.issue.number }}\n      - run: npm ci\n")
		got := AnalyzeRunCheckouts(nil, calls.Node{}, w, nil)
		if !c.want {
			if len(got) != 0 {
				t.Errorf("%s: %d sites; want none", c.on, len(got))
			}
			continue
		}
		if len(got) != 1 || len(got[0].PRCodeOn) == 0 || len(got[0].CodeRunSteps) != 1 {
			t.Fatalf("%s: %d sites", c.on, len(got))
		}
		for _, e := range got[0].PRCodeOn {
			if e.Name().String() != "issue_comment" {
				t.Errorf("%s: event %s", c.on, e.Name())
			}
		}
	}
}

// TestRunCheckoutLiteralEvents: a literal number names a pull request on
// each privileged event, and on push on none.
func TestRunCheckoutLiteralEvents(t *testing.T) {
	for _, c := range []struct {
		on   string
		want bool
	}{
		{"{issue_comment: {types: [created]}}", true},
		{"pull_request_target", true},
		{"{workflow_run: {workflows: [ci]}}", true},
		{"push", false},
		{"pull_request", false},
	} {
		w := mustWorkflow(t, "on: "+c.on+"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh pr checkout 123\n      - run: npm ci\n")
		got := AnalyzeRunCheckouts(nil, calls.Node{}, w, nil)
		if (len(got) == 1) != c.want || len(got) > 1 {
			t.Errorf("%s: %d sites; want %v", c.on, len(got), c.want)
		}
	}
}

// TestRunCheckoutSameRun: the commands of the same script after gh pr
// checkout run its tree; those before it do not.
func TestRunCheckoutSameRun(t *testing.T) {
	for _, c := range []struct {
		run  string
		want []string // the commands of the run that run the tree
	}{
		{"gh pr checkout ${{ github.event.issue.number }}\n          npm ci", []string{"npm ci"}},
		{"gh pr checkout ${{ github.event.issue.number }} && make", []string{"make"}},
		{"npm ci\n          gh pr checkout ${{ github.event.issue.number }}", nil},
		{"npm ci\n          gh pr checkout 42\n          make", []string{"make"}},
		{"gh pr checkout 42\n          echo done", nil},
	} {
		w := mustWorkflow(t, "on: {issue_comment: {types: [created]}}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          "+c.run+"\n")
		got := AnalyzeRunCheckouts(nil, calls.Node{}, w, nil)
		if len(got) != 1 {
			t.Fatalf("%q: %d sites", c.run, len(got))
		}
		var texts []string
		for _, e := range got[0].CodeRunSteps {
			texts = append(texts, e.Text)
		}
		if !slices.Equal(texts, c.want) {
			t.Errorf("%q: %q; want %q", c.run, texts, c.want)
		}
	}
}

// TestRunCheckoutsGitFetch: git fetch of the ref of a pull request and the
// git checkout after it, in each spelling, and the near misses.
func TestRunCheckoutsGitFetch(t *testing.T) {
	const n = "${{ github.event.pull_request.number }}"
	for _, c := range []struct {
		run  string
		want string // the ${{ }} or the literal number found; "" for none
	}{
		{`git fetch origin "pull/` + n + `/head:pr"\n          git checkout pr`, n},
		{`git fetch origin "pull/` + n + `/head:pr" && git checkout pr`, n},
		{`git fetch origin pull/` + n + `/head && git checkout FETCH_HEAD`, n},
		{`git fetch origin refs/pull/` + n + `/merge:refs/heads/pr && git checkout pr`, n},
		{`git fetch origin "+refs/pull/` + n + `/head:pr" && git checkout -f pr`, n},
		{`git fetch origin 'pull/42/head:pr' && git checkout pr`, "42"},
		{`env GIT_TERMINAL_PROMPT=0 git fetch origin pull/` + n + `/head:pr && sudo git checkout pr`, n},
		{`timeout 60 git fetch --depth 1 origin pull/` + n + `/head:pr && git checkout pr`, n},
		{`git -c protocol.version=2 fetch -q origin pull/` + n + `/head && git checkout --detach FETCH_HEAD`, n},
		{`git fetch origin pull/` + n + `/head && git checkout -b pr FETCH_HEAD`, n},
		{`/usr/bin/git fetch origin pull/` + n + `/head:pr; git checkout pr`, n},
		// near misses
		{`git fetch origin main && git checkout main`, ""},
		{`git fetch origin main && git checkout FETCH_HEAD`, ""},
		{`git fetch origin pull/` + n + `/merge-x:pr && git checkout pr`, ""},
		{`git fetch origin pull/` + n + `/headx:pr && git checkout pr`, ""},
		{`git fetch origin xpull/` + n + `/head:pr && git checkout pr`, ""},
		{`git fetch origin pull/` + n + `/head:pr && git checkout main`, ""},
		{`git checkout pr && git fetch origin pull/` + n + `/head:pr`, ""},
		{`git fetch origin pull/` + n + `/head && git fetch origin main && git checkout FETCH_HEAD`, ""},
		{`git fetch origin pull/` + n + `/head:pr && git fetch origin main:pr && git checkout pr`, ""},
		{`git fetch origin pull/` + n + `/head:pr && git checkout -- pr`, ""},
		{`git fetch origin pull/${{ github.event.pull_request.title }}/head:pr && git checkout pr`, ""},
		{`git fetch origin pull/x` + n + `/head:pr && git checkout pr`, ""},
		{`git fetch origin "pull/$PR/head:pr" && git checkout pr`, ""},
		{`git fetch origin pull/042/head:pr && git checkout pr`, ""},
		{`git -C other fetch origin pull/` + n + `/head:pr && git -C other checkout pr`, ""},
		{`git fetch pull/` + n + `/head && git checkout FETCH_HEAD`, ""}, // the only operand is the remote
	} {
		w := mustWorkflow(t, "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          "+strings.ReplaceAll(c.run, `\n`, "\n")+"\n")
		j := w.Jobs.Value.Entries[0].Value.Value
		got := RunCheckouts(w, &j, j.Steps.Value.Items[0], nil)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: %q; want none", c.run, got[0].Text)
		case c.want != "" && len(got) != 1:
			t.Errorf("%s: %d sites; want 1", c.run, len(got))
		case c.want != "":
			if e := got[0].NumberText; e != c.want {
				t.Errorf("%s: %q; want %q", c.run, e, c.want)
			}
			if !strings.Contains(got[0].Text, " fetch ") || len(got[0].Events) == 0 {
				t.Errorf("%s: text %q, events %v", c.run, got[0].Text, got[0].Events)
			}
		}
	}
}
