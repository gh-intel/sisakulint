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
		"/repos/o/r/actions/workflows/build.yml":    body(200, `{"id":4,"path":".github/workflows/build.yml","state":"active"}`),
	}}
	r := start(t, f, "t")
	for _, c := range []struct {
		path  string
		state facts.State
		value bool
	}{
		{".github/workflows/on.yml", facts.StateFound, true},
		{".github/workflows/manual.yml", facts.StateFound, false},
		{".github/workflows/inactive.yml", facts.StateFound, false},
		{".github/workflows/gone.yml", facts.StateUnknown, false},
		{".github/workflows/odd.yml", facts.StateUnknown, false},
		{"ci/build.yml", facts.StateUnknown, false}, // not under .github/workflows: the answer is for another file
	} {
		p, err := facts.ParseFactInputPath(c.path)
		if err != nil {
			t.Fatal(err)
		}
		got := facts.WorkflowEnabled{Repo: mustRepo(t, "o/r"), Path: p}.Ask(ctx, r)
		if got.State != c.state || got.Value != c.value {
			t.Errorf("%s = %+v, want %v %v", c.path, got, c.state, c.value)
		}
	}
}
