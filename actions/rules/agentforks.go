package rules

import (
	"context"
	"slices"

	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// What the rules of the gates of the AI agent actions share for a step of
// claude-code-action pinned to a commit: whether it runs on a pull request
// from a fork is that of its version, which git.commit-contains tells.

// forkCommit gives gates and settings, of a step whose ForksUnless is
// unless, with the events of OpenUnlessOn and UndecidedUnlessOn decided when
// the facts say whether the commit of the step has the commit from which on
// the action skips a pull request from a fork: dropped when it has, and
// joined to OpenOn and UndecidedOn when it lacks it, so that the step reads
// as one at the tag of the same commit. When no source answers, the events
// stay where they are, and a finding on them alone has the condition cond.
func forkCommit(ctx context.Context, c *lint.RuleContext, unless []ir.MissingCommit, gates []ir.OpenGate, settings []ir.InconclusiveSetting) ([]ir.OpenGate, []ir.InconclusiveSetting, *lint.Condition) {
	// a gate that does not depend on the commit asks nothing
	if !slices.ContainsFunc(gates, func(g ir.OpenGate) bool { return len(g.OpenUnlessOn) > 0 }) &&
		!slices.ContainsFunc(settings, func(s ir.InconclusiveSetting) bool { return len(s.UndecidedUnlessOn) > 0 }) {
		return gates, settings, nil
	}
	lacks := true
	for _, u := range unless {
		a := facts.GitCommitContains{Repo: u.Repo, SHA: u.SHA, Commit: u.Commit}.Ask(ctx, c.Resolver)
		if a.State != facts.StateFound {
			return gates, settings, unlessCond(unless)
		}
		lacks = lacks && !a.Value
	}
	gates, settings = slices.Clone(gates), slices.Clone(settings)
	for i := range gates {
		g := &gates[i]
		if lacks {
			g.OpenOn = slices.Concat(g.OpenOn, g.OpenUnlessOn)
		}
		g.OpenUnlessOn = nil
	}
	for i := range settings {
		s := &settings[i]
		if lacks {
			s.UndecidedOn = slices.Concat(s.UndecidedOn, s.UndecidedUnlessOn)
		}
		s.UndecidedUnlessOn = nil
	}
	return gates, settings, nil
}
