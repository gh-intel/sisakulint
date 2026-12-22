package rules

import (
	"context"
	"slices"
	"testing"

	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// forkCommitFacts answers git.commit-contains with contains (nil: no
// answer), and the repository is public when public is true.
type forkCommitFacts struct{ contains, public *bool }

func (f forkCommitFacts) Resolve(ctx context.Context, q facts.Query) facts.RawAnswer {
	if _, ok := q.(facts.GitCommitContains); ok && f.contains != nil {
		if *f.contains {
			return facts.RawAnswer{State: facts.StateFound, Value: []byte("true")}
		}
		return facts.RawAnswer{State: facts.StateFound, Value: []byte("false")}
	}
	return exposureFacts{public: f.public}.Resolve(ctx, q)
}

// TestAgentForkVersion: a step of claude-code-action without allow_fork_prs
// on pull_request_target, by its ref, in the four rules that read the
// gates: a tag before v1.0.288 and a commit that lacks the commit of
// v1.0.288 run on a pull request from a fork, and a commit no source
// answers for gives the findings with that condition.
func TestAgentForkVersion(t *testing.T) {
	const (
		pin   = "acfe7992852970efb4fee683d63d628e3e52df67"
		lacks = `{"query":{"kind":"git.commit-contains","repo":"anthropics/claude-code-action","sha":"` + pin + `","commit":"4a461cbbb72e467c61b1e47547fc0d7dacece34a"},"eq":false}`
		user  = "github_token: t, allowed_non_write_users: '*'"
		bot   = "allowed_bots: '*'"
		vars  = "github_token: t, allowed_non_write_users: '${{ vars.U }}'"
	)
	rules := []lint.Rule{AIActionUnrestrictedTrigger, AIActionPromptInjection, AIActionExcessiveTools, AIActionExecutionOrder}
	const target, both = "{pull_request_target: {types: [opened]}}", "{pull_request_target: {types: [opened]}, issue_comment: {types: [created]}}"
	for _, c := range []struct {
		name, on, ref, with string
		facts               forkCommitFacts
		found               bool
		cond                bool // the findings of the open gate have the condition lacks
		undecided           bool // the rules give gate-expr
	}{
		{"old tag", target, "v1.0.287", user, forkCommitFacts{}, true, false, false},
		{"new tag", target, "v1.0.288", user, forkCommitFacts{}, false, false, false},
		{"major tag", target, "v1", user, forkCommitFacts{}, false, false, false},
		{"commit, no answer", target, pin, user, forkCommitFacts{}, true, true, false},
		{"commit, old", target, pin, user, forkCommitFacts{contains: ptr(false)}, true, false, false},
		{"commit, new", target, pin, user, forkCommitFacts{contains: ptr(true)}, false, false, false},
		{"commit, a comment too", both, pin, user, forkCommitFacts{}, true, false, false},
		{"bot, no answer", target, pin, bot, forkCommitFacts{public: ptr(true)}, true, true, false},
		{"bot, private", target, pin, bot, forkCommitFacts{public: ptr(false)}, false, false, false},
		{"bot, new", target, pin, bot, forkCommitFacts{contains: ptr(true), public: ptr(true)}, false, false, false},
		{"variable, old tag", target, "v1.0.287", vars, forkCommitFacts{}, false, false, true},
		{"variable, no answer", target, pin, vars, forkCommitFacts{}, false, false, true},
		{"variable, new", target, pin, vars, forkCommitFacts{contains: ptr(true)}, false, false, false},
	} {
		src := "on: " + c.on + "\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: self-hosted\n    steps:\n      - uses: anthropics/claude-code-action@" + c.ref +
			"\n        with: {" + c.with + ", claude_args: '--allowedTools \"Edit,Bash(npm test)\"', prompt: '${{ github.event.pull_request.title }}'}\n      - run: npm test\n        env: {K: '${{ secrets.K }}'}\n"
		for _, r := range rules {
			rep, _, _ := checkRules(t, []lint.Rule{r}, wfFile(src), c.facts)
			fs := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)
			if (len(fs) > 0) != c.found {
				t.Errorf("%s: %s: %d findings", c.name, r.Meta().ID, len(fs))
			}
			for _, f := range fs {
				has := false
				if f.Condition != nil {
					has = slices.ContainsFunc(f.Condition.Queries(), func(q facts.Query) bool { return q.Kind() == facts.KindGitCommitContains })
				}
				// the title is there on pull_request_target alone
				want := c.cond || c.on == both && r.Meta().ID == AIActionPromptInjectionID
				if has != want || has && f.Certainty != lint.CertaintyConditional {
					t.Errorf("%s: %s: the condition %+v, %s", c.name, r.Meta().ID, f.Condition, f.Certainty)
				}
				if has && c.with == user {
					all := f.Condition.Parts()
					if len(all) == 0 {
						all = []lint.Condition{*f.Condition}
					}
					if b, _ := all[0].MarshalJSON(); string(b) != lacks {
						t.Errorf("%s: %s: the condition is %s", c.name, r.Meta().ID, b)
					}
				}
			}
			gate := slices.ContainsFunc(rep.FindingsWith(lint.CertaintyInconclusive), func(f lint.Finding) bool { return f.InconclusiveKind == gateExpr })
			if gate != c.undecided {
				t.Errorf("%s: %s: gate-expr %v", c.name, r.Meta().ID, gate)
			}
		}
	}
}
