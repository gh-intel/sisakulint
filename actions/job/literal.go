package job

import (
	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// LiteralValues are the values s, a whole ${{ }} of j, a job of w, gives:
// of an input of workflow_dispatch of the type choice (inputs.<name>,
// github.event.inputs.<name>), its options (workflow.On.DispatchChoices),
// and otherwise workflow.MatrixValues of its expression.
func LiteralValues(w *workflow.Workflow, j workflow.Job, s workflow.String) (values []expr.Value, ok bool) {
	if !s.IsExpr() {
		return nil, false
	}
	for _, p := range s.Parts {
		if p.Expr {
			if name, ok := InputName(p.Tree); ok && w != nil && w.On.Status == workflow.Present {
				if choices, ok := w.On.Value.DispatchChoices(name); ok {
					for _, c := range choices {
						values = append(values, expr.String(c))
					}
					return values, true
				}
			}
			return workflow.MatrixValues(w, j, p.Tree)
		}
	}
	return nil, false
}

// InputName is the name of the input n reads when n is inputs.<name> or
// github.event.inputs.<name>.
func InputName(n expr.Node) (string, bool) {
	p, ok := expr.AccessPath(n)
	if !ok {
		return "", false
	}
	switch {
	case len(p) == 2 && expr.EqualName(p[0].Name, "inputs") && p[1].Name != "":
		return p[1].Name, true
	case len(p) == 4 && expr.EqualName(p[0].Name, "github") && expr.EqualName(p[1].Name, "event") && expr.EqualName(p[2].Name, "inputs") && p[3].Name != "":
		return p[3].Name, true
	}
	return "", false
}
