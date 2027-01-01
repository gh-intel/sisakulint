package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// caseArmResults are the findings and the inconclusive places of
// output-clobbering, envvar-injection and set-output-injection on a
// workflow whose step c, on pull_request_target, runs script with the
// title of the pull request in $T: "severity kind", or "inconclusive kind".
func caseArmResults(t *testing.T, script string) []string {
	t.Helper()
	src := "on:\n  pull_request_target:\npermissions: {}\njobs:\n  p:\n    runs-on: ubuntu-latest\n    outputs:\n      skip: ${{ steps.c.outputs.skip }}\n    steps:\n      - id: c\n        env:\n          T: ${{ github.event.pull_request.title }}\n          S: ${{ github.event.action }}\n        run: |\n"
	for _, l := range strings.Split(script, "\n") {
		src += "          " + l + "\n"
	}
	src += "      - run: echo \"$V\"\n"
	rep, _, _ := checkRules(t, []lint.Rule{OutputClobbering, EnvvarInjection, SetOutputInjection}, wfFile(src), nil)
	var out []string
	for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
		out = append(out, f.Severity.String()+" "+f.Args.KindID().String())
	}
	for _, g := range rep.FindingsWith(lint.CertaintyInconclusive) {
		out = append(out, "inconclusive "+g.InconclusiveKind.String())
	}
	slices.Sort(out)
	return out
}

// TestCaseArmPrints: a value of an attacker that an echo in an arm of a
// case prints goes where the standard output of the case points: the pipe
// to a tee of the environment file, the redirect of the braces around the
// case or of the case, or the log. Each is one finding, with no
// inconclusive place for the same write; the same scripts with a constant
// in place of the value give nothing.
func TestCaseArmPrints(t *testing.T) {
	for _, c := range []struct {
		name, script string
		want         []string
	}{
		{"pipe to tee", "case \"$S\" in\n  *) echo \"v=$T\" ;;\nesac | tee -a \"$GITHUB_OUTPUT\"", []string{"critical output-clobbering.controlled"}},
		{"redirect of braces", "{ case \"$S\" in\n  *) echo \"v=$T\" ;;\nesac; } >> \"$GITHUB_OUTPUT\"", []string{"critical output-clobbering.controlled"}},
		{"redirect of the case", "case \"$S\" in\n  *) echo \"v=$T\" ;;\nesac >> \"$GITHUB_OUTPUT\"", []string{"critical output-clobbering.controlled"}},
		{"set-output", "case \"$S\" in\n  *) echo \"::set-output name=v::$T\" ;;\nesac", []string{"critical set-output-injection.controlled"}},
		{"redirect of braces, GITHUB_ENV", "{ case \"$S\" in\n  *) echo \"v=$T\" ;;\nesac; } >> \"$GITHUB_ENV\"", []string{"critical envvar-injection.controlled"}},
		{"a case in an arm", "{ case \"$S\" in\n  opened) case x in x) printf 'v=%s\\n' \"$T\" ;; esac ;;\nesac; } >> \"$GITHUB_OUTPUT\"", []string{"critical output-clobbering.controlled"}},
		{"pipe to tee, constant", "case \"$S\" in\n  *) echo \"v=1\" ;;\nesac | tee -a \"$GITHUB_OUTPUT\"", nil},
		{"redirect of braces, constant", "{ case \"$S\" in\n  *) echo \"v=1\" ;;\nesac; } >> \"$GITHUB_OUTPUT\"", nil},
		{"redirect of the case, constant", "case \"$S\" in\n  *) echo \"v=1\" ;;\nesac >> \"$GITHUB_OUTPUT\"", nil},
		{"set-output, constant", "case \"$S\" in\n  *) echo \"::set-output name=v::1\" ;;\nesac", nil},
		{"redirect of braces, GITHUB_ENV, constant", "{ case \"$S\" in\n  *) echo \"v=1\" ;;\nesac; } >> \"$GITHUB_ENV\"", nil},
		{"literal arm", "case \"$T\" in\n  a) echo \"v=$T\" ;;\nesac >> \"$GITHUB_OUTPUT\"", nil},
		// ;& runs the next arm whatever its pattern; ;;& looks at the pattern
		{"literal arm entered with ;&", "case \"$T\" in\n  *) : ;&\n  a) echo \"v=$T\" ;;\nesac >> \"$GITHUB_OUTPUT\"", []string{"critical output-clobbering.controlled"}},
		{"literal arm entered with ;& through another", "case \"$T\" in\n  *) : ;&\n  a) : ;&\n  b) echo \"v=$T\" ;;\nesac >> \"$GITHUB_OUTPUT\"", []string{"critical output-clobbering.controlled"}},
		{"set-output in a literal arm entered with ;&", "case \"$T\" in\n  *) : ;&\n  a) echo \"::set-output name=v::$T\" ;;\nesac", []string{"critical set-output-injection.controlled"}},
		{"literal arm after ;;&", "case \"$T\" in\n  *) : ;;&\n  a) echo \"v=$T\" ;;\nesac >> \"$GITHUB_OUTPUT\"", nil},
		{"literal arm after ;& and ;;", "case \"$T\" in\n  *) : ;&\n  a) : ;;\n  b) echo \"v=$T\" ;;\nesac >> \"$GITHUB_OUTPUT\"", nil},
		// a write in an arm stays the undetected form case-arm
		{"write in an arm", "case \"$S\" in\n  *) echo \"v=$T\" >> \"$GITHUB_OUTPUT\" ;;\nesac", []string{"inconclusive writer-unknown"}},
	} {
		if got := caseArmResults(t, c.script); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
