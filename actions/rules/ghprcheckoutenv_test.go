package rules

import (
	"slices"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// TestCheckoutFormGhPRCheckoutEnv: gh pr checkout of a variable of env of
// the step, the job or the workflow whose value is one whole ${{ }} of the
// number of a pull request gives the finding the inline ${{ }} gives; a
// variable the script sets, or whose value is not known, gives the
// Inconclusive run-fetch-ref-unknown; a value known not to be the code of a
// pull request gives nothing.
func TestCheckoutFormGhPRCheckoutEnv(t *testing.T) {
	const num = "${{ github.event.issue.number }}"
	check := func(wfEnv, jobEnv, stepEnv, run string) (findings, inconclusives []lint.Finding) {
		block := func(indent, env string) string {
			if env == "" {
				return ""
			}
			return indent + "env:\n" + indent + "  " + env + "\n"
		}
		src := "on: {issue_comment: {types: [created]}}\n" + block("", wfEnv) + "jobs:\n  a:\n    runs-on: ubuntu-latest\n" + block("    ", jobEnv) + "    steps:\n      - uses: actions/checkout@v4.2.2\n      - run: |\n          " + run + "\n          make\n" + block("        ", stepEnv)
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
		return rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional), rep.FindingsWith(lint.CertaintyInconclusive)
	}
	inline, _ := check("", "", "", "gh pr checkout "+num)
	if len(inline) != 1 {
		t.Fatalf("inline: %+v", inline)
	}
	want := inline[0].Args.(UntrustedCheckoutExecuted)
	for _, c := range []struct {
		name, wfEnv, jobEnv, stepEnv, run string
		want                              string // "finding", "inconclusive" or ""
	}{
		{"step env", "", "", "N: " + num, `gh pr checkout "$N"`, "finding"},
		{"job env", "", "N: " + num, "", `gh pr checkout "$N"`, "finding"},
		{"workflow env", "N: " + num, "", "", `gh pr checkout "$N"`, "finding"},
		{"unquoted", "", "", "N: " + num, `gh pr checkout $N`, "finding"},
		{"braced", "", "", "N: " + num, `gh pr checkout "${N}"`, "finding"},
		{"options", "", "", "N: " + num, `gh pr checkout --repo="$GITHUB_REPOSITORY" -b "$B" "$N"`, "finding"},
		{"attached value before the inline number", "", "", "", `gh pr checkout -R"$R" ` + num, "finding"},
		{"set by the script", "", "", "N: " + num, "N=1\n          gh pr checkout \"$N\"", "inconclusive"},
		{"set by a command", "", "", "", "N=\"$(./pick.sh)\"\n          gh pr checkout \"$N\"", "inconclusive"},
		{"command substitution", "", "", "", `gh pr checkout "$(./pick.sh)"`, "inconclusive"},
		{"no env", "", "", "", `gh pr checkout "$N"`, "inconclusive"},
		{"other case", "", "", "N: " + num, `gh pr checkout "$n"`, "inconclusive"},
		{"step output", "", "", "N: ${{ steps.pr.outputs.number }}", `gh pr checkout "$N"`, "inconclusive"},
		{"more than the value", "", "", "N: x" + num, `gh pr checkout "$N"`, "inconclusive"},
		{"more than the variable", "", "", "N: " + num, `gh pr checkout "x$N"`, "inconclusive"},
		{"step env over job env", "", "N: " + num, "N: ${{ github.sha }}", `gh pr checkout "$N"`, ""},
		{"base ref", "", "", "N: ${{ github.base_ref }}", `gh pr checkout "$N"`, ""},
		{"text", "", "", "N: main", `gh pr checkout "$N"`, ""},
	} {
		got, inc := check(c.wfEnv, c.jobEnv, c.stepEnv, c.run)
		switch c.want {
		case "finding":
			if len(got) != 1 || len(inc) != 0 {
				t.Errorf("%s: %+v %+v; want one finding", c.name, got, inc)
				continue
			}
			a, ok := got[0].Args.(UntrustedCheckoutExecuted)
			if !ok || a.CheckoutRef != want.CheckoutRef || !slices.Equal(a.PRCodeOn, want.PRCodeOn) || (got[0].Condition == nil) != (inline[0].Condition == nil) {
				t.Errorf("%s: %+v; want %+v", c.name, got[0].Args, want)
			}
		case "inconclusive":
			if len(got) != 0 || len(inc) != 1 || inc[0].InconclusiveKind != runFetchRefUnknown {
				t.Errorf("%s: %+v %+v; want one Inconclusive", c.name, got, inc)
			}
		default:
			if len(got) != 0 || len(inc) != 0 {
				t.Errorf("%s: %+v %+v; want none", c.name, got, inc)
			}
		}
	}
}
