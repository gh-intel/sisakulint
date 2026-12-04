package ir

import "testing"

// TestJobOwnIf: a job never runs by its own if alone (OwnIf.Never), apart
// from the jobs it needs, and a literal false is told from an if that an
// event or its payload makes false (OwnIf.Literal).
func TestJobOwnIf(t *testing.T) {
	const steps = "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
	merged := "github.event.pull_request.merged == true"
	for _, c := range []struct {
		name           string
		src            string
		never, literal bool
	}{
		{"push and a pull request payload", "on: push\njobs:\n  x:\n    if: " + merged + "\n" + steps, true, false},
		{"synchronize and merged", "on:\n  pull_request:\n    types: [synchronize]\njobs:\n  x:\n    if: " + merged + "\n" + steps, true, false},
		{"closed may be merged", "on:\n  pull_request:\n    types: [closed]\njobs:\n  x:\n    if: " + merged + "\n" + steps, false, false},
		{"if false", "on: push\njobs:\n  x:\n    if: false\n" + steps, true, true},
		{"if ${{ false }}", "on: push\njobs:\n  x:\n    if: ${{ false }}\n" + steps, true, true},
		{"other event", "on: push\njobs:\n  x:\n    if: github.event_name == 'issues'\n" + steps, true, false},
		{"needed job skipped", "on: push\njobs:\n  b:\n    if: false\n" + steps + "  x:\n    needs: b\n" + steps, false, false},
		{"no if", "on: push\njobs:\n  x:\n" + steps, false, false},
		{"mixed if", "on: push\njobs:\n  x:\n    if: false && ${{ false }}\n" + steps, false, false},
		{"unread if", "on: push\njobs:\n  x:\n    if: ${{ nosuch.context }}\n" + steps, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			js := JobOwnIfView.Reader(newIR(t, c.src).RuleAccess()).Jobs()
			got := js[len(js)-1].OwnIf() // x is the last job
			if got.Never != c.never || got.Literal != c.literal {
				t.Errorf("got %+v, want never %v literal %v", got, c.never, c.literal)
			}
		})
	}
}
