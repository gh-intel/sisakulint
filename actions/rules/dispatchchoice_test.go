package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// TestDispatchChoiceExamples: in the examples input-dispatch.choice, the
// input of the type choice gives no place of input-dispatch, and the input
// of the type string gives one.
func TestDispatchChoiceExamples(t *testing.T) {
	for _, c := range []struct {
		rule  lint.RuleID
		lines []int // the lines of the places of input-dispatch
	}{
		{CodeInjectionID, []int{24}},
		{SelfHostedRunnerID, []int{33}},
	} {
		b, err := examples.ReadFile("examples/inconclusive/" + c.rule.String() + "/input-dispatch.choice.yml")
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		rep, _, _ := checkRules(t, []lint.Rule{ruleOf(t, c.rule)}, wfFile(src), nil)
		var got []int
		for _, f := range rep.FindingsWith(lint.CertaintyInconclusive) {
			if f.InconclusiveKind.String() == "input-dispatch" {
				got = append(got, strings.Count(src[:f.Location.Span.Start], "\n")+1)
			}
		}
		if !slices.Equal(got, c.lines) {
			t.Errorf("%s: places on lines %v, want %v", c.rule, got, c.lines)
		}
	}
}
