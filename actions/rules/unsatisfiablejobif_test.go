package rules

import (
	"strings"
	"testing"
)

func TestUnsatisfiableJobIf(t *testing.T) {
	const steps = "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
	merged := "github.event.pull_request.merged == true"
	for _, c := range []struct {
		name string
		src  string
		want bool
	}{
		{"push and a pull request payload", "on: push\njobs:\n  x:\n    if: " + merged + "\n" + steps, true},
		{"synchronize and merged", "on:\n  pull_request:\n    types: [synchronize]\njobs:\n  x:\n    if: " + merged + "\n" + steps, true},
		{"other event", "on: push\njobs:\n  x:\n    if: github.event_name == 'issues'\n" + steps, true},
		{"closed may be merged", "on:\n  pull_request:\n    types: [closed]\njobs:\n  x:\n    if: " + merged + "\n" + steps, false},
		{"if false", "on: push\njobs:\n  x:\n    if: false\n" + steps, false},
		{"if ${{ false }}", "on: push\njobs:\n  x:\n    if: ${{ false }}\n" + steps, false},
		{"needed job skipped", "on: push\njobs:\n  b:\n    if: false\n" + steps + "  x:\n    needs: b\n" + steps, false},
		{"no if", "on: push\njobs:\n  x:\n" + steps, false},
		{"unread if", "on: push\njobs:\n  x:\n    if: ${{ nosuch.context }}\n" + steps, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := qualityKinds(t, UnsatisfiableJobIfID, c.src)
			if !c.want {
				if len(got) != 0 {
					t.Errorf("%v", got)
				}
				return
			}
			if len(got) != 1 || !strings.HasPrefix(got[0], "unsatisfiable-job-if.never-true: the if ") {
				t.Errorf("%v", got)
			}
		})
	}
}
