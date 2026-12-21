package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// TestBotActorRefused: claude-code-action stops in a run whose actor is a
// bot that allowed_bots does not name. A job whose if lets in only the runs
// whose github.actor is dependabot[bot] gives no finding of the rules of
// agent actions, in the run that adds no attacker and in the run that adds
// variables-writer, but when allowed_bots names dependabot or is '*', or
// when the if reads another actor than github.actor.
func TestBotActorRefused(t *testing.T) {
	agentRules := []lint.RuleID{AIActionPromptInjectionID, AIActionExcessiveToolsID, AIActionExecutionOrderID, AIActionUnsafeSandboxID}
	srcs := map[string]string{
		"labeled": "on:\n  issues:\n    types: [labeled]\njobs:\n  claude:\n    if: IF\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with:\n          prompt: \"Triage ${{ github.event.issue.title }}\"\n          claude_args: --allowedTools BashWITH\n",
		"vars":    "on: pull_request\njobs:\n  claude:\n    if: IF\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n        with:\n          prompt: \"Review the update. ${{ vars.NOTE }}\"\n          claude_args: --allowedTools BashWITH\n",
	}
	for _, c := range []struct {
		name, src, cond, with string
		want                  bool // whether a finding of the agent rules is given
	}{
		{"bot", "labeled", "github.actor == 'dependabot[bot]'", "", false},
		{"bot in the case of another", "labeled", "github.actor == 'Dependabot[BOT]'", "", false},
		{"any bot", "labeled", "endsWith(github.actor, '[bot]')", "", false},
		{"bot and a label", "labeled", "github.actor == 'dependabot[bot]' && github.event.label.name == 'go'", "", false},
		{"allowed_bots names another bot", "labeled", "github.actor == 'dependabot[bot]'", "renovate", false},
		{"allowed_bots names the bot", "labeled", "github.actor == 'dependabot[bot]'", "dependabot", true},
		{"allowed_bots names the bot with [bot]", "labeled", "github.actor == 'dependabot[bot]'", "'renovate, Dependabot[bot]'", true},
		{"allowed_bots any", "labeled", "github.actor == 'dependabot[bot]'", "'*'", true},
		{"allowed_bots of a ${{ }}", "labeled", "github.actor == 'dependabot[bot]'", "${{ vars.BOTS }}", true},
		{"bot or a label", "labeled", "github.actor == 'dependabot[bot]' || github.event.label.name == 'go'", "", true},
		{"triggering actor", "labeled", "github.triggering_actor == 'dependabot[bot]'", "", true},
		{"vars bot", "vars", "github.actor == 'dependabot[bot]'", "", false},
		{"vars allowed_bots names the bot", "vars", "github.actor == 'dependabot[bot]'", "dependabot", true},
	} {
		with := ""
		if c.with != "" {
			with = "\n          allowed_bots: " + c.with
		}
		src := strings.ReplaceAll(strings.ReplaceAll(srcs[c.src], "IF", c.cond), "WITH", with)
		for _, v := range [][]lint.AddedAttacker{nil, {lint.AddedAttackerVariablesWriter}} {
			if c.src == "vars" && v == nil {
				continue // a variable is the attacker's only in the run that adds variables-writer
			}
			rep, _ := runAdded(t, wfFile(src), v...)
			var got []string
			for _, f := range rep.Findings {
				if slices.Contains(agentRules, f.Rule) {
					got = append(got, f.Rule.String()+" "+f.Certainty.String())
				}
			}
			if (len(got) > 0) != c.want {
				t.Errorf("%s %v: %v, want a finding %v", c.name, v, got, c.want)
			}
		}
	}
}
