package lint

import (
	"context"
	"strings"

	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// markDisabled sets WorkflowDisabled on the findings and the quality
// findings of rep whose place is in a workflow that GitHub has disabled
// (the fact workflow.enabled is false). It asks the fact only for an
// input that is a file directly under .github/workflows/ with the
// extension .yml or .yaml whose events have no workflow_call (GitHub runs a
// disabled workflow that another workflow calls), and only when the run
// has a repository. A fact without an answer, or true, marks nothing.
func markDisabled(ctx context.Context, rep *Report, in Inputs, r facts.Resolver) {
	if in.Repo.IsZero() {
		return
	}
	disabled := map[facts.InputPath]bool{}
	asked := map[facts.InputPath]bool{}
	is := func(l Location) bool {
		name := l.File.Input
		if name.IsZero() || l.File.Query != nil {
			return false
		}
		if v, ok := asked[name]; ok {
			return v && disabled[name]
		}
		asked[name] = false
		if !disableable(name.String()) {
			return false
		}
		input, found := in.Lookup(name)
		if found != LookupFound || input.Workflow == nil || input.Workflow.On.Status != workflow.Present {
			return false
		}
		if _, ok := input.Workflow.On.Value.Event(workflow.EventNameWorkflowCall); ok {
			return false
		}
		path, err := facts.ParseFactInputPath(name.String())
		if err != nil {
			return false
		}
		a := facts.WorkflowEnabled{Repo: in.Repo, Path: path}.Ask(ctx, r)
		asked[name] = true
		disabled[name] = a.State == facts.StateFound && !a.Value
		return disabled[name]
	}
	for i := range rep.Findings {
		rep.Findings[i].WorkflowDisabled = is(rep.Findings[i].Location)
	}
	for i := range rep.QualityFindings {
		rep.QualityFindings[i].WorkflowDisabled = is(rep.QualityFindings[i].Location)
	}
}

// disableable is whether name is a file directly under .github/workflows/
// that ends with .yml or .yaml.
func disableable(name string) bool {
	file, ok := strings.CutPrefix(name, ".github/workflows/")
	return ok && file != "" && !strings.Contains(file, "/") && (strings.HasSuffix(file, ".yml") || strings.HasSuffix(file, ".yaml"))
}

// workflowEnabledUnfound is whether e is workflow.enabled not found: the
// run asks it whatever the rules ask, and a report does not list it when
// nothing answers it.
func workflowEnabledUnfound(e facts.Entry) bool {
	_, ok := e.Query.(facts.WorkflowEnabled)
	return ok && e.RawAnswer.State != facts.StateFound
}
