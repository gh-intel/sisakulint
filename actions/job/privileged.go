package job

import (
	"strings"

	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// ReachesPrivilege is, by expr.FoldName of its ID, each job of w from which
// code that runs in it may reach a privilege: a job that has one
// (holdsPrivilege), and a job that such a job needs, directly or through other
// jobs, as the job that needs it may take its outputs, or an artifact it
// uploads. js are the jobs of w (AnalyzeIn). Each job and each of its needs
// is read once.
func ReachesPrivilege(w *workflow.Workflow, js []Job) map[string]bool {
	out := map[string]bool{}
	byName := ByName(w)
	var mark func(id string)
	mark = func(id string) {
		j, ok := byName[id]
		if !ok || out[id] {
			return
		}
		out[id] = true
		if j.Needs.Status == workflow.Present {
			for _, n := range j.Needs.Value.Items {
				mark(expr.FoldName(n.AsString()))
			}
		}
	}
	for _, j := range js {
		if holdsPrivilege(w, j) {
			mark(expr.FoldName(j.Job.ID.AsString()))
		}
	}
	return out
}

// holdsPrivilege is whether j has something that code run in it can take or
// change: a GITHUB_TOKEN that may write, or whose permissions no one wrote;
// the permission to ask for an OIDC token; a secret; or a runner that is not
// known to be a new virtual machine of GitHub, on which the code may stay for
// the next job.
func holdsPrivilege(w *workflow.Workflow, j Job) bool {
	return j.TokenWrite != analysis.TokenWriteNo || idTokenWrite(j.Job.Permissions, w.Permissions) ||
		j.Secrets.All || len(j.Secrets.Names) > 0 || Hosted(j.Job) != analysis.RunnerHostingGitHub
}

// idTokenWrite is whether the scope id-token is written write, or a ${{ }},
// in the job's permissions, else the workflow's. write-all is
// TokenWriteOf's.
func idTokenWrite(job, wf workflow.Field[workflow.Permissions]) bool {
	p := job
	if p.Status == workflow.Absent {
		p = wf
	}
	if p.Status != workflow.Present {
		return false
	}
	for _, s := range p.Value.Scopes {
		if strings.EqualFold(s.Name.AsString(), "id-token") && (s.Access.HasExpr() || strings.EqualFold(strings.TrimSpace(s.Access.AsString()), "write")) {
			return true
		}
	}
	return false
}
