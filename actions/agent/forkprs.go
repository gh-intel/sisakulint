package agent

import (
	"strings"

	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// MissingCommit is a commit that the commit SHA, which a step of Repo is
// pinned to, has to lack for the step to run on a pull request from a fork.
type MissingCommit struct {
	Repo        facts.Repo
	SHA, Commit facts.SHA
}

// forkRelease is a release of claude-code-action and its commit, from which
// on the action reads allow_fork_prs another way.
type forkRelease struct {
	version facts.PackageVersion
	commit  facts.SHA
}

// The releases of claude-code-action that changed allow_fork_prs, each one
// commit (action.yml and the history of the tags, read on 2026-12-22): no
// version before v1.0.281 has the input, and such a version runs on a pull
// request from a fork whatever the input says; in v1.0.281 to v1.0.287 the
// input defaults to true; from v1.0.288 on the input defaults to false. The
// commit of v1.0.288 is in the history of every later release and of none
// of the earlier ones.
//   - https://github.com/anthropics/claude-code-action/commit/e5812cd75691ca7bbfc57c0ecf4441db3a1ab7dd
//   - https://github.com/anthropics/claude-code-action/commit/4a461cbbb72e467c61b1e47547fc0d7dacece34a
var (
	forkInputAdded     = mustForkRelease("v1.0.281", "e5812cd75691ca7bbfc57c0ecf4441db3a1ab7dd")
	forkDefaultRefuses = mustForkRelease("v1.0.288", "4a461cbbb72e467c61b1e47547fc0d7dacece34a")
)

func mustForkRelease(version, commit string) forkRelease {
	v, err := facts.ParsePackageVersion(version)
	if err != nil {
		panic(err)
	}
	c, err := facts.ParseSHA(commit)
	if err != nil {
		panic(err)
	}
	return forkRelease{version: v, commit: c}
}

// refusesForks is whether s, a step of claude-code-action at ref, skips a
// pull request from a fork: allow_fork_prs is not true after a trim and in
// any letter case, in a version that reads the input so. A value with a
// ${{ }} may be true (forksAllowed, as read on 2026-12-22 at
// https://github.com/anthropics/claude-code-action/blob/bbf0250c9672175517039bce8e01e0ec1dfc7b23/src/github/validation/fork-pr.ts).
// The version is that of a tag that writes all of it (v1.0.287); a major
// tag and a branch are read as the newest version. For a full commit SHA,
// the step skips the pull request unless the commit lacks the commit that
// unless names.
func refusesForks(s workflow.Step, ref string) (refuses bool, unless *MissingCommit) {
	in := inputOf(s, analysis.AgentInputAllowForkPRs)
	if in.dynamic {
		return false, nil
	}
	if v, _ := in.literal(); strings.EqualFold(v, "true") {
		return false, nil
	}
	since := forkDefaultRefuses
	if in.present {
		since = forkInputAdded // a value that is not true refuses, whatever the default
	}
	if len(ref) == 40 {
		if sha, err := facts.ParseSHA(ref); err == nil {
			return true, &MissingCommit{Repo: claudeCodeRepo, SHA: sha, Commit: since.commit}
		}
	}
	tag := strings.TrimPrefix(ref, "refs/tags/")
	if v, err := facts.ParsePackageVersion(tag); err == nil && strings.HasPrefix(tag, "v") && v.Parts() == 3 {
		return facts.ComparePackageVersions(v, since.version) >= 0, nil
	}
	return true, nil
}

// GateEvents are the events of evs on which a gate that s opens counts, and
// those on which it counts only if the commit s is pinned to lacks the
// commit of ForksUnless. On a step that refuses forks, a gate does not count
// on pull_request and pull_request_target, where the pull request of someone
// who cannot write to the repository is taken for one from a fork, which the
// step skips (one between two branches of the repository is not, the
// undetected form existing-branch-pull-request of the rules). The comments,
// the reviews and workflow_run stay: they may be about a pull request or a
// run of the repository itself.
func (s Step) GateEvents(evs []analysis.EventActivity) (on, unless []analysis.EventActivity) {
	if !s.RefusesForks {
		return evs, nil
	}
	for _, e := range evs {
		switch {
		case e.Name() != workflow.EventNamePullRequest && e.Name() != workflow.EventNamePullRequestTarget:
			on = append(on, e)
		case s.ForksUnless != nil:
			unless = append(unless, e)
		}
	}
	return on, unless
}
