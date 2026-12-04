package github

import (
	"context"
	"net/http"
	"testing"

	"github.com/gh-intel/sisakulint/actions/facts"
)

// TestWorkflowEnabled: workflow.enabled is true only for the state active;
// a 404 is unknown, never absent.
func TestWorkflowEnabled(t *testing.T) {
	ctx := context.Background()
	f := &fake{answers: map[string]func(http.ResponseWriter){
		"/repos/o/r/actions/workflows/on.yml":       body(200, `{"id":1,"path":".github/workflows/on.yml","state":"active"}`),
		"/repos/o/r/actions/workflows/manual.yml":   body(200, `{"id":2,"path":".github/workflows/manual.yml","state":"disabled_manually"}`),
		"/repos/o/r/actions/workflows/inactive.yml": body(200, `{"id":3,"path":".github/workflows/inactive.yml","state":"disabled_inactivity"}`),
		"/repos/o/r/actions/workflows/gone.yml":     body(404, notFoundBody),
		"/repos/o/r/actions/workflows/odd.yml":      body(200, `{}`),
	}}
	r := start(t, f, "t")
	for _, c := range []struct {
		file  string
		state facts.State
		value bool
	}{
		{"on.yml", facts.StateFound, true},
		{"manual.yml", facts.StateFound, false},
		{"inactive.yml", facts.StateFound, false},
		{"gone.yml", facts.StateUnknown, false},
		{"odd.yml", facts.StateUnknown, false},
	} {
		p, err := facts.ParseFactInputPath(".github/workflows/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		got := facts.WorkflowEnabled{Repo: mustRepo(t, "o/r"), Path: p}.Ask(ctx, r)
		if got.State != c.state || got.Value != c.value {
			t.Errorf("%s = %+v, want %v %v", c.file, got, c.state, c.value)
		}
	}
}
