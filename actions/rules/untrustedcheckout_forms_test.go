package rules

import (
	"github.com/gh-intel/sisakulint/actions/ir"
	"slices"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// Forms of untrusted-checkout and untrusted-checkout-toctou that the rules
// once read wrongly, each with what the rules read now.

// TestCheckoutFormAfterBefore: github.event.after and before on synchronize are commits of the
// pull request; before is not what the guard of actions/checkout compares.
func TestCheckoutFormAfterBefore(t *testing.T) {
	for _, c := range []struct {
		uses, ref string
		want      int
	}{
		{"actions/checkout@v3.6.0", "${{ github.event.after }}", 1},
		{"actions/checkout@v3.6.0", "${{ github.event.before }}", 1},
		{"actions/checkout@v4", "${{ github.event.before }}", 1},
		{"actions/checkout@v4", "${{ github.event.after }}", 0}, // the head's SHA, which the guard refuses
	} {
		src := checkoutJob("{pull_request_target: {types: [synchronize]}}", "", c.uses, "{ref: '"+c.ref+"'}", "      - run: make\n")
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
		if len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)) != c.want {
			t.Errorf("%s %s: %d findings, want %d", c.uses, c.ref, len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)), c.want)
		}
	}
}

// TestCheckoutFormToolOutsidePath: a tool run at the root does not run the tree a checkout put in pr/.
func TestCheckoutFormToolOutsidePath(t *testing.T) {
	src := "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.2.2\n      - uses: actions/checkout@v4.2.2\n        with: {ref: '${{ github.event.pull_request.head.sha }}', path: pr}\n      - run: npm ci && npm test\n"
	rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
	if len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)) != 1 || rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)[0].Args.KindID().String() != "untrusted-checkout.checkout" {
		t.Errorf("%+v", rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional))
	}
}

// TestCheckoutFormPinWholeOnly: the safe fix replaces a branch's name only when it is the whole ref.
func TestCheckoutFormPinWholeOnly(t *testing.T) {
	for _, ref := range []string{"refs/heads/${{ github.head_ref }}", "${{ github.head_ref || 'main' }}"} {
		src := checkoutJob("{pull_request_target: {types: [labeled]}}", "", "actions/checkout@v4.2.2", "{repository: '${{ github.event.pull_request.head.repo.full_name }}', ref: \""+ref+"\"}", "      - run: npm ci\n")
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckoutToctou}, wfFile(src), checkoutFacts{})
		if len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)) != 1 || rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)[0].Fix != nil || rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)[0].NoFix == nil || rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)[0].NoFix.Reason != ir.NoFixReasonManual {
			t.Errorf("%s: %+v", ref, rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional))
		}
	}
}

// A checkout whose ref is not known is a place not
// examined even with a release that has the guard, which refuses only some
// values.
func TestCheckoutFormGuardedUnknown(t *testing.T) {
	src := checkoutJob("pull_request_target", "", "actions/checkout@v4", "{ref: '${{ steps.pr.outputs.sha }}'}", "      - run: npm ci\n")
	rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
	if len(rep.FindingsWith(lint.CertaintyInconclusive)) != 1 {
		t.Errorf("unexamined %+v", rep.FindingsWith(lint.CertaintyInconclusive))
	}
}

// TestCheckoutFormGhPRCheckout: gh pr checkout of one whole ${{ }} of the
// number of a pull request, or of a number written out, is found, executed
// when a later command of the same script or a later step runs the tree; a
// command of the script before it does not; a shell variable no env gives
// is no finding (TestCheckoutFormGhPRCheckoutEnv), and push has no pull
// request to choose.
func TestCheckoutFormGhPRCheckout(t *testing.T) {
	for _, c := range []struct {
		on, run, after string
		want           string // the kind; "" for none
	}{
		{"{issue_comment: {types: [created]}}", `gh pr checkout "${{ github.event.issue.number }}"`, "      - run: npm ci\n", "untrusted-checkout.executed"},
		{"{issue_comment: {types: [created]}}", `gh pr checkout ${{ github.event.issue.number }}`, "", "untrusted-checkout.checkout"},
		{"pull_request_target", `gh pr checkout -R o/r ${{ github.event.pull_request.number }}`, "      - run: make\n", "untrusted-checkout.executed"},
		{"push", `gh pr checkout "${{ github.event.pull_request.number }}"`, "      - run: npm ci\n", ""},
		{"{issue_comment: {types: [created]}}", "gh pr checkout \"${{ github.event.issue.number }}\"\n          npm ci", "", "untrusted-checkout.executed"},
		{"{issue_comment: {types: [created]}}", "npm ci\n          gh pr checkout \"${{ github.event.issue.number }}\"", "", "untrusted-checkout.checkout"},
		{"{issue_comment: {types: [created]}}", `gh pr checkout 42`, "      - run: npm ci\n", "untrusted-checkout.executed"},
		{"pull_request_target", `gh pr checkout 42`, "", "untrusted-checkout.checkout"},
		{"push", `gh pr checkout 42`, "      - run: npm ci\n", ""},
		// git fetch of the ref of a pull request and git checkout
		{"pull_request_target", `git fetch origin "pull/${{ github.event.pull_request.number }}/head:pr" && git checkout pr`, "      - run: npm ci\n", "untrusted-checkout.executed"},
		{"pull_request_target", "git fetch origin \"pull/${{ github.event.pull_request.number }}/head:pr\"\n          git checkout pr\n          npm ci", "", "untrusted-checkout.executed"},
		{"pull_request_target", `git fetch origin pull/${{ github.event.pull_request.number }}/head && git checkout FETCH_HEAD`, "", "untrusted-checkout.checkout"},
		{"push", `git fetch origin "pull/${{ github.event.pull_request.number }}/head:pr" && git checkout pr`, "      - run: npm ci\n", ""},
		{"pull_request_target", `git fetch origin main && git checkout main`, "      - run: npm ci\n", ""},
		{"pull_request_target", `git fetch origin "pull/${{ github.event.pull_request.number }}/merge-x:pr" && git checkout pr`, "      - run: npm ci\n", ""},
		// git fetch of the head's sha written as one whole ${{ }}
		{"pull_request_target", `git fetch origin "${{ github.event.pull_request.head.sha }}" && git checkout FETCH_HEAD`, "      - run: npm ci\n", "untrusted-checkout.executed"},
		// not known: an Inconclusive, no finding
		{"{issue_comment: {types: [created]}}", `gh pr checkout "$PR"`, "      - run: npm ci\n", ""},
	} {
		src := "on: " + c.on + "\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.2.2\n      - run: |\n          " + c.run + "\n" + c.after
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
		got := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: %+v; want none", c.run, got)
		case c.want != "" && (len(got) != 1 || got[0].Args.KindID().String() != c.want):
			t.Errorf("%s: %+v; want %s", c.run, got, c.want)
		}
	}
}

// TestCheckoutFormGitFetchHead: git fetch of a value an attacker chooses
// (the head's sha or branch), written as one whole ${{ }} or as a variable
// of env of the step, the job or the workflow, and git checkout of the same
// value or of FETCH_HEAD after it. The variable is read in its case, a
// variable the script sets before is not the value of env, a command before
// the checkout does not run what it brings, git checkout <commit> --
// <path> takes only the path, and a value the base repository chooses is
// none.
func TestCheckoutFormGitFetchHead(t *testing.T) {
	const sha = "${{ github.event.pull_request.head.sha }}"
	for _, c := range []struct {
		name, wfEnv, jobEnv, stepEnv, run, after string
		want                                     string // the kind; "" for none
	}{
		{"step env", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"\n          npm ci", "", "untrusted-checkout.executed"},
		{"step env, no run", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"", "", "untrusted-checkout.checkout"},
		{"step env, later step", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"", "      - run: npm ci\n", "untrusted-checkout.executed"},
		{"braced, FETCH_HEAD", "", "", "HEAD_SHA: " + sha, "git fetch origin ${HEAD_SHA}\n          git checkout FETCH_HEAD\n          npm ci", "", "untrusted-checkout.executed"},
		{"job env", "", "HEAD_SHA: " + sha, "", "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"\n          npm ci", "", "untrusted-checkout.executed"},
		{"workflow env", "HEAD_SHA: " + sha, "", "", "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"\n          npm ci", "", "untrusted-checkout.executed"},
		{"step env over job env", "", "HEAD_SHA: " + sha, "HEAD_SHA: ${{ github.sha }}", "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"\n          npm ci", "", ""},
		{"direct", "", "", "", "git fetch origin \"" + sha + "\"\n          git checkout \"" + sha + "\"\n          npm ci", "", "untrusted-checkout.executed"},
		{"env fetch, direct checkout", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          git checkout " + sha + "\n          npm ci", "", "untrusted-checkout.executed"},
		{"head.ref", "", "", "HEAD_REF: ${{ github.event.pull_request.head.ref }}", "git fetch origin \"$HEAD_REF\"\n          git checkout FETCH_HEAD\n          npm ci", "", "untrusted-checkout.executed"},
		{"head_ref", "", "", "", "git fetch origin \"${{ github.head_ref }}\"\n          git checkout FETCH_HEAD\n          npm ci", "", "untrusted-checkout.executed"},
		// near misses
		{"other case", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$head_sha\"\n          git checkout \"$head_sha\"\n          npm ci", "", ""},
		{"reassigned", "", "", "HEAD_SHA: " + sha, "HEAD_SHA=main\n          git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"\n          npm ci", "", ""},
		{"reassigned between", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          HEAD_SHA=main\n          git checkout \"$HEAD_SHA\"\n          npm ci", "", ""},
		{"checkout before fetch", "", "", "HEAD_SHA: " + sha, "git checkout \"$HEAD_SHA\"\n          git fetch origin \"$HEAD_SHA\"\n          npm ci", "", ""},
		{"run before checkout", "", "", "HEAD_SHA: " + sha, "npm ci\n          git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\"", "", "untrusted-checkout.checkout"},
		{"pathspec after --", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\" -- version.json\n          npm ci", "", ""},
		{"pathspec", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          git checkout \"$HEAD_SHA\" version.json\n          npm ci", "", ""},
		{"another value checked out", "", "", "HEAD_SHA: " + sha, "git fetch origin \"$HEAD_SHA\"\n          git checkout main\n          npm ci", "", ""},
		{"github.sha", "", "", "SHA: ${{ github.sha }}", "git fetch origin \"$SHA\"\n          git checkout \"$SHA\"\n          npm ci", "", ""},
		{"base.sha", "", "", "SHA: ${{ github.event.pull_request.base.sha }}", "git fetch origin \"$SHA\"\n          git checkout \"$SHA\"\n          npm ci", "", ""},
		{"base.sha direct", "", "", "", "git fetch origin ${{ github.event.pull_request.base.sha }}\n          git checkout FETCH_HEAD\n          npm ci", "", ""},
		{"not the whole value", "", "", "SHA: x${{ github.event.pull_request.head.sha }}", "git fetch origin \"$SHA\"\n          git checkout \"$SHA\"\n          npm ci", "", ""},
	} {
		block := func(indent, env string) string {
			if env == "" {
				return ""
			}
			return indent + "env:\n" + indent + "  " + env + "\n"
		}
		src := "on: pull_request_target\n" + block("", c.wfEnv) + "jobs:\n  a:\n    runs-on: ubuntu-latest\n" + block("    ", c.jobEnv) + "    steps:\n      - uses: actions/checkout@v4.2.2\n      - run: |\n          " + c.run + "\n" + block("        ", c.stepEnv) + c.after
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
		got := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: %+v; want none", c.name, got)
		case c.want != "" && (len(got) != 1 || got[0].Args.KindID().String() != c.want):
			t.Errorf("%s: %+v; want %s", c.name, got, c.want)
		}
	}
}

// TestCheckoutFormGitFetchUnknown: a git fetch in a run whose refspec is not
// known when the script is read (a command substitution, a shell variable
// the script sets) and a git checkout of FETCH_HEAD after it give one
// Inconclusive on an event that has a pull request; a literal ref that is
// not of a pull request, an event no attacker starts, and a step that
// already gives a finding give none.
func TestCheckoutFormGitFetchUnknown(t *testing.T) {
	const pick = "REF=\"$(./scripts/pick-ref.sh)\"\n          "
	for _, c := range []struct {
		name, on, run string
		finding       bool // a finding in place of the Inconclusive
		want          int  // the Inconclusives
	}{
		{"command substitution", "pull_request_target", pick + "git fetch origin \"$REF\"\n          git checkout FETCH_HEAD\n          npm ci", false, 1},
		{"inline substitution", "pull_request_target", "git fetch origin \"$(./scripts/pick-ref.sh)\"\n          git checkout FETCH_HEAD", false, 1},
		{"variable set by the script", "pull_request_target", "SHA=\"${{ github.event.pull_request.head.sha }}\"\n          git fetch origin \"$SHA\"\n          git checkout FETCH_HEAD\n          npm ci", false, 1},
		{"number in a variable", "pull_request_target", "git fetch origin \"pull/$PR/head:pr\"\n          git checkout FETCH_HEAD", false, 1},
		{"checkout of the unknown ref", "pull_request_target", pick + "git fetch origin \"$REF\"\n          git checkout \"$REF\"", false, 1},
		{"two checkouts", "pull_request_target", pick + "git fetch origin \"$REF\"\n          git checkout FETCH_HEAD\n          git checkout FETCH_HEAD", false, 1},
		// none
		{"literal branch", "pull_request_target", "git fetch origin main\n          git checkout FETCH_HEAD\n          npm ci", false, 0},
		{"tags", "pull_request_target", "git fetch origin --tags\n          git checkout FETCH_HEAD\n          npm ci", false, 0},
		{"push", "push", pick + "git fetch origin \"$REF\"\n          git checkout FETCH_HEAD\n          npm ci", false, 0},
		{"no fetch", "pull_request_target", pick + "git checkout \"$REF\"", false, 0},
		{"finding in the step", "pull_request_target", pick + "git fetch origin \"$REF\"\n          git checkout FETCH_HEAD\n          git fetch origin \"pull/${{ github.event.pull_request.number }}/head\"\n          git checkout FETCH_HEAD\n          npm ci", true, 0},
	} {
		src := "on: " + c.on + "\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.2.2\n      - run: |\n          " + c.run + "\n"
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
		got := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)
		if c.finding != (len(got) == 1) || len(got) > 1 {
			t.Errorf("%s: findings %+v; want one: %v", c.name, got, c.finding)
		}
		inc := rep.FindingsWith(lint.CertaintyInconclusive)
		if len(inc) != c.want {
			t.Errorf("%s: inconclusives %+v; want %d", c.name, inc, c.want)
		}
		for _, f := range inc {
			if f.InconclusiveKind != runFetchRefUnknown {
				t.Errorf("%s: kind %v", c.name, f.InconclusiveKind)
			}
		}
	}
}

// TestCheckoutFormGitFetchEnv: a refspec that is a variable of the env of
// the step whose value is a ref of the base or text with no ${{ }} is
// known and gives nothing (executed.git-fetch-base-sha.yml); one whose
// value is what a step computes is not known.
func TestCheckoutFormGitFetchEnv(t *testing.T) {
	for _, c := range []struct {
		env  string
		want int // the Inconclusives
	}{
		{"${{ github.event.pull_request.base.sha }}", 0},
		{"${{ github.base_ref }}", 0},
		{"main", 0},
		{"${{ steps.pick.outputs.ref }}", 1},
		{"x${{ github.event.pull_request.base.sha }}", 1},
	} {
		src := "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.2.2\n      - env:\n          REF: \"" + c.env + "\"\n        run: |\n          git fetch origin \"$REF\"\n          git checkout FETCH_HEAD\n          npm ci\n"
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckout}, wfFile(src), checkoutFacts{})
		if got := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional); len(got) != 0 {
			t.Errorf("%s: findings %+v", c.env, got)
		}
		if got := rep.FindingsWith(lint.CertaintyInconclusive); len(got) != c.want {
			t.Errorf("%s: inconclusives %+v; want %d", c.env, got, c.want)
		}
	}
}

// TestCheckoutFormRunToctou: in a job a label approves, gh pr checkout of
// the number and git fetch of pull/<n>/head or of the head's branch give
// the finding a checkout of the head's ref gives; git fetch of the head's
// sha, which the approved event names, gives none, and a refspec not known
// gives an Inconclusive.
func TestCheckoutFormRunToctou(t *testing.T) {
	const on = "{pull_request_target: {types: [labeled]}}"
	const label = "    if: github.event.label.name == 'ok'\n"
	ref := checkoutJob(on, label, "actions/checkout@v4.2.2", "{ref: '${{ github.event.pull_request.head.ref }}', repository: '${{ github.event.pull_request.head.repo.full_name }}'}", "      - run: npm ci\n")
	rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckoutToctou}, wfFile(ref), checkoutFacts{})
	base := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)
	if len(base) != 1 {
		t.Fatalf("checkout of head.ref: %+v", base)
	}
	for _, c := range []struct {
		run  string
		want string // "finding", "inconclusive" or ""
	}{
		{`gh pr checkout "${{ github.event.pull_request.number }}"`, "finding"},
		{`git fetch origin "pull/${{ github.event.pull_request.number }}/head:pr" && git checkout pr`, "finding"},
		{`git fetch origin "pull/${{ github.event.pull_request.number }}/merge" && git checkout FETCH_HEAD`, "finding"},
		{`git fetch origin "${{ github.event.pull_request.head.ref }}" && git checkout FETCH_HEAD`, "finding"},
		{`git fetch origin "${{ github.event.pull_request.head.sha }}" && git checkout FETCH_HEAD`, ""},
		{"REF=\"$(./pick.sh)\"\n          git fetch origin \"$REF\"\n          git checkout FETCH_HEAD", "inconclusive"},
		{`gh pr checkout "$PR"`, "inconclusive"},
	} {
		src := "on: " + on + "\njobs:\n  a:\n    runs-on: ubuntu-latest\n" + label + "    steps:\n      - uses: actions/checkout@v4.2.2\n      - run: |\n          " + c.run + "\n          npm ci\n"
		rep, _, _ := checkRules(t, []lint.Rule{UntrustedCheckoutToctou}, wfFile(src), checkoutFacts{})
		got, inc := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional), rep.FindingsWith(lint.CertaintyInconclusive)
		switch c.want {
		case "finding":
			if len(got) != 1 || len(inc) != 0 || got[0].Args.KindID() != base[0].Args.KindID() || (got[0].Condition == nil) != (base[0].Condition == nil) {
				t.Errorf("%s: %+v %+v; want %+v", c.run, got, inc, base)
			}
		case "inconclusive":
			if len(got) != 0 || len(inc) != 1 {
				t.Errorf("%s: %+v %+v; want one Inconclusive", c.run, got, inc)
			}
		default:
			if len(got) != 0 || len(inc) != 0 {
				t.Errorf("%s: %+v %+v; want none", c.run, got, inc)
			}
		}
	}
}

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
