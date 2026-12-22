package agent

import (
	"slices"
	"testing"

	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// TestGateEvents: allow_fork_prs as forksAllowed of claude-code-action reads
// it (a trim, any letter case, true alone), on the events a gate counts on.
func TestGateEvents(t *testing.T) {
	evs := []analysis.EventActivity{
		analysis.MustEventActivity(workflow.EventNamePullRequest, workflow.ActivityTypeOpened),
		analysis.MustEventActivity(workflow.EventNamePullRequestTarget, workflow.ActivityTypeOpened),
		analysis.MustEventActivity(workflow.EventNameIssueComment, workflow.ActivityTypeCreated),
		analysis.MustEventActivity(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted),
		analysis.MustEventActivity(workflow.EventNamePullRequestReviewComment, workflow.ActivityTypeCreated),
		analysis.MustEventActivity(workflow.EventNameWorkflowRun, workflow.ActivityTypeCompleted),
	}
	const claude = "uses: anthropics/claude-code-action@v1"
	for _, c := range []struct {
		name, step string
		forks      bool
	}{
		{"no with", claude, false},
		{"not set", claude + "\n        with: {allowed_bots: '*'}", false},
		{"true", claude + "\n        with: {allow_fork_prs: 'true'}", true},
		{"a boolean", claude + "\n        with: {allow_fork_prs: true}", true},
		{"spaces and case", claude + "\n        with: {allow_fork_prs: ' TRUE '}", true},
		{"the input in another case", claude + "\n        with: {Allow_Fork_PRs: 'true'}", true},
		{"false", claude + "\n        with: {allow_fork_prs: 'false'}", false},
		{"empty", claude + "\n        with: {allow_fork_prs: ''}", false},
		{"yes", claude + "\n        with: {allow_fork_prs: 'yes'}", false},
		{"near miss", claude + "\n        with: {allow_fork_prs: 'true,'}", false},
		{"expr", claude + "\n        with: {allow_fork_prs: '${{ vars.FORKS }}'}", true},
		{"expr in a text", claude + "\n        with: {allow_fork_prs: 'tr${{ vars.FORKS }}'}", true},
		{"whole with", claude + "\n        with: ${{ fromJSON(vars.W) }}", true},
		{"codex has no such input", "uses: openai/codex-action@v1\n        with: {allow-users: '*'}", true},
		{"the base-action has no such input", "uses: anthropics/claude-code-base-action@beta", true},
	} {
		s, _ := Of(stepOf(t, c.step))
		want := evs
		if !c.forks {
			want = evs[2:]
		}
		if got, unless := s.GateEvents(evs); !slices.Equal(got, want) || len(unless) != 0 {
			t.Errorf("%s: %v (unless %v), want %v", c.name, got, unless, want)
		}
	}
}

// TestGateEventsVersion: the reading of allow_fork_prs by the ref of the
// step. A step pinned to a commit asks about the commit that changed it.
func TestGateEventsVersion(t *testing.T) {
	evs := []analysis.EventActivity{
		analysis.MustEventActivity(workflow.EventNamePullRequestTarget, workflow.ActivityTypeOpened),
		analysis.MustEventActivity(workflow.EventNameIssueComment, workflow.ActivityTypeCreated),
	}
	const (
		pin    = "ACFE7992852970efb4fee683d63d628e3e52df67"
		added  = "e5812cd75691ca7bbfc57c0ecf4441db3a1ab7dd"
		flip   = "4a461cbbb72e467c61b1e47547fc0d7dacece34a"
		unset  = "{allowed_bots: '*'}"
		refuse = "{allow_fork_prs: 'false'}"
		allow  = "{allow_fork_prs: 'true'}"
	)
	for _, c := range []struct {
		ref, with string
		forks     bool
		commit    string // the commit asked about
	}{
		{"v1.0.287", unset, true, ""},
		{"refs/tags/v1.0.287", unset, true, ""},
		{"v1.0.9", unset, true, ""}, // before v1.0.288 by number, not by text
		{"v0.0.63", unset, true, ""},
		{"v1.0.288", unset, false, ""},
		{"v1.0.1000", unset, false, ""},
		{"v1.1.0", unset, false, ""},
		{"v2.0.0", unset, false, ""},
		{"v1", unset, false, ""},
		{"v1.0", unset, false, ""},
		{"main", unset, false, ""},
		{"refs/heads/v1.0.287", unset, false, ""},
		{"1.0.287", unset, false, ""}, // not a tag of the action
		{pin[:7], unset, false, ""},
		{pin, unset, false, flip},
		// v1.0.281 is the first version that has the input
		{"v1.0.280", refuse, true, ""},
		{"v1.0.281", refuse, false, ""},
		{"v1.0.287", refuse, false, ""},
		{"v1.0.287", "{allow_fork_prs: ''}", false, ""},
		{pin, refuse, false, added},
		{"v1.0.288", allow, true, ""},
		{pin, allow, true, ""},
	} {
		s, _ := Of(stepOf(t, "uses: anthropics/claude-code-action@"+c.ref+"\n        with: "+c.with))
		on, unless := s.GateEvents(evs)
		want, wantUnless := evs, evs[:0]
		if !c.forks {
			want = evs[1:]
		}
		if c.commit != "" {
			wantUnless = evs[:1]
		}
		if !slices.Equal(on, want) || !slices.Equal(unless, wantUnless) {
			t.Errorf("%s %s: %v unless %v", c.ref, c.with, on, unless)
		}
		switch m := s.ForksUnless; {
		case m == nil && c.commit != "", m != nil && (m.Commit.String() != c.commit || m.SHA.String() != "acfe7992852970efb4fee683d63d628e3e52df67" || m.Repo != claudeCodeRepo):
			t.Errorf("%s %s: asks %+v, want %q", c.ref, c.with, m, c.commit)
		}
	}
}
