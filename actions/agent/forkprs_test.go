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
		if got := s.GateEvents(evs); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.name, got, want)
		}
	}
}
