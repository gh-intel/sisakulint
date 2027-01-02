package attacker

import (
	"strconv"
	"testing"

	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/expr"
	"github.com/gh-intel/sisakulint/actions/workflow"
	cst "github.com/gh-intel/sisakulint/yaml/cst/v1"
)

// ifOf is the if of the first job of a workflow whose on is on.
func ifOf(t *testing.T, on, cond string) workflow.Field[workflow.If] {
	t.Helper()
	src := "on: " + on + "\njobs:\n  a:\n    if: " + cond + "\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
	w, _ := workflow.Parse(cst.Parse([]byte(src)))
	return w.Jobs.Value.Entries[0].Value.Value.If
}

func ev(e workflow.EventName, a workflow.ActivityType) analysis.EventActivity {
	return analysis.MustEventActivity(e, a)
}

func TestKept(t *testing.T) {
	prt := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeSynchronize)
	prtLabeled := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeLabeled)
	comment := ev(workflow.EventNameIssueComment, workflow.ActivityTypeCreated)
	issues := ev(workflow.EventNameIssues, workflow.ActivityTypeOpened)
	wr := ev(workflow.EventNameWorkflowRun, workflow.ActivityTypeCompleted)
	push := ev(workflow.EventNamePush, workflow.ActivityTypeUnset)
	for _, c := range []struct {
		name, cond string
		e          analysis.EventActivity
		kept       bool
	}{
		{"fork full name: a pull request from a branch of the repository, which an outsider does not open", "github.event.pull_request.head.repo.full_name == github.repository", prt, false},
		{"fork flag: null once the fork is deleted", "github.event.pull_request.head.repo.fork == false", prt, true},
		{"not a fork", "${{ !github.event.pull_request.head.repo.fork }}", prt, true},
		{"owner's comment on the attacker's issue", "github.event.comment.author_association == 'OWNER'", comment, true},
		{"members' comment on the attacker's issue", "contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)", comment, true},
		{"owner's comment on the owner's issue", "github.event.comment.author_association == 'OWNER' && github.event.issue.author_association == 'OWNER'", comment, false},
		{"review by the owner, of a pull request on which the attacker commented", "github.event.review.author_association == 'OWNER'", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), true},
		{"issue opened by owner", "github.event.issue.author_association == 'OWNER'", issues, false},
		{"comment's issue by owner", "github.event.issue.author_association == 'OWNER'", comment, true},
		{"contributor", "github.event.comment.author_association == 'CONTRIBUTOR'", comment, true},
		{"or a contributor", "github.event.comment.author_association == 'OWNER' || github.event.comment.author_association == 'NONE'", comment, true},
		{"workflow_run: the run before may be pull_request_target's", "github.event.workflow_run.head_repository.full_name == github.repository", wr, true},
		{"workflow_run: the run before is of push", "github.event.workflow_run.event == 'push'", wr, false},
		{"workflow_run: the run before is of push, schedule or workflow_dispatch", "github.event.workflow_run.head_repository.full_name == github.repository && (github.event.workflow_run.event == 'push' || github.event.workflow_run.event == 'schedule' || github.event.workflow_run.event == 'workflow_dispatch')", wr, false},
		{"workflow_run: not pull_request, pull_request_target may be", "github.event.workflow_run.head_repository.full_name == github.repository && github.event.workflow_run.event != 'pull_request'", wr, true},
		{"workflow_run: the run before is of pull_request", "github.event.workflow_run.event == 'pull_request'", wr, true},
		{"workflow_run: of pull_request from a branch of the repository", "github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == github.repository", wr, false},
		{"workflow_run: the pair in the other order, with other spellings", "github.repository == github.event.workflow_run['head_repository']['full_name'] && 'Pull_Request' == github.event.workflow_run.event", wr, false},
		{"workflow_run: the pair with the repository of the payload", "github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == github.event.workflow_run.repository.full_name", wr, false},
		{"workflow_run: the pair with the owner", "github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.owner.login == github.repository_owner", wr, false},
		{"workflow_run: the pair with the name of the repository: null of a deleted fork and a string that is no number are not read", "github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == 'octo/repo'", wr, true},
		{"fork full name on the right, of a reviewed pull request from a fork only", "github.repository != github.event.pull_request.head.repo.full_name", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), false},
		{"workflow_run: the pair, or push", "github.event.workflow_run.head_repository.full_name == github.repository && (github.event.workflow_run.event == 'pull_request' || github.event.workflow_run.event == 'push')", wr, false},
		{"workflow_run: the pair, or issue_comment", "github.event.workflow_run.head_repository.full_name == github.repository && (github.event.workflow_run.event == 'pull_request' || github.event.workflow_run.event == 'issue_comment')", wr, true},
		{"workflow_run: either of the pair", "github.event.workflow_run.event == 'pull_request' || github.event.workflow_run.head_repository.full_name == github.repository", wr, true},
		{"workflow_run: pull_request_target with the head repository", "github.event.workflow_run.event == 'pull_request_target' && github.event.workflow_run.head_repository.full_name == github.repository", wr, true},
		{"workflow_run: startsWith pull_request lets pull_request_target in", "startsWith(github.event.workflow_run.event, 'pull_request') && github.event.workflow_run.head_repository.full_name == github.repository", wr, true},
		{"workflow_run: of pull_request from a fork", "github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name != github.repository", wr, true},
		{"workflow_run: the fork flag is null once the fork is deleted", "github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.fork == false", wr, true},
		{"actor owner on opened", "github.actor == 'octocat'", ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeOpened), false},
		{"actor owner on synchronize: a maintainer may push", "github.actor == 'octocat'", prt, true},
		{"actor owner on labeled", "github.actor == 'octocat'", prtLabeled, true},
		{"actor owner on issues closed", "github.actor == 'octocat'", ev(workflow.EventNameIssues, workflow.ActivityTypeClosed), true},
		{"sender owner on comment deleted", "github.event.sender.login == 'octocat'", ev(workflow.EventNameIssueComment, workflow.ActivityTypeDeleted), true},
		{"actor owner on comment created: the owner comments on the attacker's issue", "github.actor == 'octocat'", comment, true},
		{"an outsider's comment on the owner's issue", "github.event.comment.author_association == 'NONE' && github.event.issue.author_association == 'OWNER'", comment, true},
		{"actor on workflow_run", "github.actor == 'octocat'", wr, true},
		{"dependabot", "github.actor == 'dependabot[bot]'", prt, true},
		{"pr author dependabot", "github.event.pull_request.user.login == 'dependabot[bot]'", prt, false},
		{"actor id", "github.actor_id == 49699333", prt, true},
		{"head ref", "github.head_ref == 'main'", prt, true},
		{"push not a table event", "github.actor == 'octocat'", push, true},
		{"step output", "steps.x.outputs.ok == 'true'", prt, true},
		{"event name", "github.event_name == 'push'", prt, false},
		{"mixed", "x ${{ false }}", prt, true},
		{"review: a pull request from a branch of the repository", "github.event.pull_request.head.repo.full_name == github.repository", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), true},
		{"review: a pull request from a fork only", "github.event.pull_request.head.repo.full_name != github.repository", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), false},
		{"review comment: a pull request from a fork only", "github.event.pull_request.head.repo.full_name != github.repository", ev(workflow.EventNamePullRequestReviewComment, workflow.ActivityTypeCreated), false},
		{"review: the fork flag of the head is that of the repository, not known", "github.event.pull_request.head.repo.fork", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), true},
		{"review: the author of the pull request is the owner", "github.event.pull_request.user.login == 'octocat'", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), true},
	} {
		if got := Outsider.Kept(StepIf(nil, nil, ifOf(t, "pull_request_target", c.cond)), c.e); got != c.kept {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.kept)
		}
	}
}

// TestKeptSyntax: an if that does not parse keeps the
// event, as before.
func TestKeptSyntax(t *testing.T) {
	e := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeSynchronize)
	if !Outsider.Kept(StepIf(nil, nil, ifOf(t, "pull_request_target", "github.actor == (")), e) {
		t.Error("an if that does not parse kept the event out")
	}
}

func TestEventOnly(t *testing.T) {
	e := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeSynchronize)
	if got := EventOnly(StepIf(nil, nil, ifOf(t, "pull_request_target", "github.event.pull_request.head.repo.fork == false")), e); got != expr.TruthUnknown {
		t.Errorf("EventOnly reads more than the event: %v", got)
	}
	if got := EventOnly(StepIf(nil, nil, ifOf(t, "pull_request_target", "github.event_name == 'push'")), e); got != expr.TruthFalse {
		t.Errorf("EventOnly: %v", got)
	}
}

// reader is an attacker with the read role in the repository, who is
// assumed to open a pull request between two branches of the repository.
var reader = TableOf(analysis.BarrierPasses{}.With(analysis.BarrierAssociationMember, analysis.BarrierAssociationCollaborator).WithRole())

// TestKeptCode: a pull request from a branch of the repository brings the
// code of those who can write, so a guard by the head's full name keeps
// the attacker's code out, but not the title of an attacker with a role.
func TestKeptCode(t *testing.T) {
	prt := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeSynchronize)
	for _, c := range []struct {
		cond       string
		kept, code bool
	}{
		{"github.event.pull_request.head.repo.full_name == github.repository", true, false},
		{"github.event.pull_request.head.repo.fork == false", true, true},
		{"github.event.pull_request.user.login == 'octocat'", false, false},
	} {
		w := ifOf(t, "pull_request_target", c.cond)
		if got := reader.Kept(StepIf(nil, nil, w), prt); got != c.kept {
			t.Errorf("%s: kept %v", c.cond, got)
		}
		if got := reader.KeptCode(StepIf(nil, nil, w), prt); got != c.code {
			t.Errorf("%s: kept for code %v", c.cond, got)
		}
	}
	// a review is of a pull request from a branch of the repository, whose
	// code is of those who can write
	for _, e := range []analysis.EventActivity{ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), ev(workflow.EventNamePullRequestReviewComment, workflow.ActivityTypeCreated)} {
		if Outsider.KeptCode(StepIf(nil, nil, workflow.Field[workflow.If]{}), e) {
			t.Errorf("%s: kept for code", e.Name())
		}
	}
}

// TestKeptEmpty: an empty if is success(), which is not known.
func TestKeptEmpty(t *testing.T) {
	e := ev(workflow.EventNameIssueComment, workflow.ActivityTypeCreated)
	if !Outsider.Kept(StepIf(nil, nil, ifOf(t, "issue_comment", "''")), e) {
		t.Error("an empty if kept the event out")
	}
}

// TestKeptActor: the attacker triggers e themselves, as its actor, and c
// is not false then: not an activity type someone else triggers, not a
// comment of the owner; workflow_run's actor is that of the run before
// it, which may be theirs; a pull request from a branch of the repository
// is not an outsider's to open.
func TestKeptActor(t *testing.T) {
	issues := ev(workflow.EventNameIssues, workflow.ActivityTypeOpened)
	labeled := ev(workflow.EventNameIssues, workflow.ActivityTypeLabeled)
	comment := ev(workflow.EventNameIssueComment, workflow.ActivityTypeCreated)
	prt := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeSynchronize)
	wr := ev(workflow.EventNameWorkflowRun, workflow.ActivityTypeCompleted)
	for _, c := range []struct {
		name, cond string
		e          analysis.EventActivity
		kept       bool
	}{
		{"opened", "true", issues, true},
		{"labeled: a maintainer labels", "true", labeled, false},
		{"comment", "true", comment, true},
		{"owner's comment", "github.event.comment.author_association == 'OWNER'", comment, false},
		{"comment on the owner's issue", "github.event.issue.author_association == 'OWNER'", comment, true},
		{"actor owner on synchronize: the attacker pushes", "github.actor == 'octocat'", prt, false},
		{"synchronize", "true", prt, true},
		{"workflow_run: the run before is of the attacker's pull request or comment", "true", wr, true},
		{"workflow_run, actor owner", "github.actor == 'octocat'", wr, false},
		{"a branch of the repository: an outsider does not open the pull request", "github.event.pull_request.head.repo.full_name == github.repository", ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeOpened), false},
		{"a branch of the repository on synchronize: those who can write push", "github.event.pull_request.head.repo.full_name == github.repository", prt, false},
		{"dependabot", "github.actor == 'dependabot[bot]'", prt, false},
	} {
		if got := Outsider.KeptActor(StepIf(nil, nil, ifOf(t, "issues", c.cond)), c.e); got != c.kept {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.kept)
		}
	}
	if !Outsider.KeptActor(StepIf(nil, nil, workflow.Field[workflow.If]{}), issues) {
		t.Error("no if: not kept")
	}
}

// TestActorStoppedWorkflowRunDependabot: workflow_run's actor is that of
// the run before it, which Dependabot's push to the attacker's pull
// request starts, so github.actor == 'dependabot[bot]' does not stop it.
func TestActorStoppedWorkflowRunDependabot(t *testing.T) {
	wr := ev(workflow.EventNameWorkflowRun, workflow.ActivityTypeCompleted)
	for _, c := range []struct {
		cond    string
		stopped bool
	}{
		{"github.actor == 'dependabot[bot]'", false},
		{"github.triggering_actor == 'dependabot[bot]'", false},
		{"github.actor == 'octocat'", true},
	} {
		if got := Outsider.ActorStopped([]PlacedIf{StepIf(nil, nil, ifOf(t, "workflow_run", c.cond))}, wr); got != c.stopped {
			t.Errorf("%s: stopped %v, want %v", c.cond, got, c.stopped)
		}
	}
}

func path(names ...string) []expr.PathElem {
	var out []expr.PathElem
	for _, n := range names {
		out = append(out, expr.PathElem{Name: n})
	}
	return out
}

// TestKeptOthers: a run whose actor is not the
// attacker (a maintainer labels their issue, comments on it), in which the
// value is the attacker's, past the if.
func TestKeptOthers(t *testing.T) {
	opened := ev(workflow.EventNameIssues, workflow.ActivityTypeOpened)
	labeled := ev(workflow.EventNameIssues, workflow.ActivityTypeLabeled)
	comment := ev(workflow.EventNameIssueComment, workflow.ActivityTypeCreated)
	prt := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeOpened)
	fork := ev(workflow.EventNameFork, workflow.ActivityTypeUnset)
	title := path("github", "event", "issue", "title")
	body := path("github", "event", "comment", "body")
	for _, c := range []struct {
		name, cond string
		e          analysis.EventActivity
		p          []expr.PathElem
		kept       bool
	}{
		{"opened: only the author", "true", opened, title, false},
		{"labeled: a maintainer", "true", labeled, title, true},
		{"labeled, if the label", "github.event.label.name == 'triage'", labeled, title, true},
		{"labeled, if the attacker", "github.actor == 'mallory'", labeled, title, true},
		{"comment on the attacker's issue: its title", "true", comment, title, true},
		{"comment on the attacker's issue: the comment is the maintainer's", "true", comment, body, false},
		{"the owner's comment", "github.event.comment.author_association == 'OWNER'", comment, title, true},
		{"pull_request_target opened: only the author", "true", prt, path("github", "event", "pull_request", "title"), false},
		{"fork: only the attacker", "true", fork, path("github", "event", "forkee", "full_name"), false},
		{"env: read as the attacker's", "true", comment, path("env", "X"), true},
		{"another's review: of no pull request of an outsider", "true", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), path("github", "event", "pull_request", "title"), false},
		{"another's review on the attacker's pull request: the review is the other's", "true", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), path("github", "event", "review", "body"), false},
		{"another's review, if the pull request is from a fork", "github.event.pull_request.head.repo.full_name != github.repository", ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted), path("github", "event", "pull_request", "title"), false},
	} {
		if got := Outsider.KeptOthers(StepIf(nil, nil, ifOf(t, "issues", c.cond)), c.e, c.p); got != c.kept {
			t.Errorf("%s: kept %v, want %v", c.name, got, c.kept)
		}
	}
}

// TestExistingBranch: who opens a pull request between two branches that
// the repository already has: an attacker who holds an account with a role in the
// repository, not an outsider and not a token. A review that an outsider
// writes on another's pull request stays theirs, and so does what they
// wrote there before another's review.
func TestExistingBranch(t *testing.T) {
	const own = "github.event.pull_request.head.repo.full_name == github.repository"
	opened := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeOpened)
	labeled := ev(workflow.EventNamePullRequestTarget, workflow.ActivityTypeLabeled)
	review := ev(workflow.EventNamePullRequestReview, workflow.ActivityTypeSubmitted)
	reviewComment := ev(workflow.EventNamePullRequestReviewComment, workflow.ActivityTypeCreated)
	wr := ev(workflow.EventNameWorkflowRun, workflow.ActivityTypeCompleted)
	title := path("github", "event", "pull_request", "title")
	const before = "github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == github.repository"
	pullsToken := TableOf(analysis.BarrierPasses{}.With(analysis.BarrierAssociationOwner, analysis.BarrierLabelApproval).Limited(analysis.WrittenPullRequestComment, analysis.WrittenPullRequestReview))
	issuesToken := TableOf(analysis.BarrierPasses{}.With(analysis.BarrierAssociationOwner).Limited(analysis.WrittenIssue, analysis.WrittenIssueComment))
	for _, c := range []struct {
		name                                      string
		t                                         Table
		opened, labeled, title, commented, before bool
	}{
		{"outsider", Outsider, false, false, false, true, false},
		{"reader", reader, true, true, true, true, true},
		{"triage", TableOf(reader.Barriers().With(analysis.BarrierLabelApproval)), true, true, true, true, true},
		{"a token of pull requests", pullsToken, false, false, false, true, false},
		{"a token of issues", issuesToken, false, false, false, false, false},
		{"variables", TableOf(analysis.BarrierPasses{}.With(analysis.BarrierVariableValue).Limited()), false, false, false, false, false},
		{"secrets", TableOf(analysis.BarrierPasses{}.With(analysis.BarrierSecretValue).Limited()), false, false, false, false, false},
	} {
		if got := c.t.Kept(StepIf(nil, nil, ifOf(t, "pull_request_target", own)), opened); got != c.opened {
			t.Errorf("%s: opened: %v, want %v", c.name, got, c.opened)
		}
		if got := c.t.Kept(StepIf(nil, nil, ifOf(t, "pull_request_target", own)), labeled); got != c.labeled {
			t.Errorf("%s: labeled: %v, want %v", c.name, got, c.labeled)
		}
		for _, e := range []analysis.EventActivity{review, reviewComment} {
			if got := c.t.KeptOthers(StepIf(nil, nil, workflow.Field[workflow.If]{}), e, title); got != c.title {
				t.Errorf("%s: another's %s, the title: %v, want %v", c.name, e.Name(), got, c.title)
			}
			if got := c.t.WritesValue(e, title); got != c.title {
				t.Errorf("%s: %s: writes the title: %v, want %v", c.name, e.Name(), got, c.title)
			}
			if got := c.t.KeptValue(StepIf(nil, nil, workflow.Field[workflow.If]{}), e, title, "x"); got != c.title {
				t.Errorf("%s: %s: keeps the title: %v, want %v", c.name, e.Name(), got, c.title)
			}
			for _, cond := range []string{"true", "github.event.pull_request.user.login == 'octocat'", "github.event.pull_request.head.repo.full_name == github.repository"} {
				if got := c.t.KeptOthers(StepIf(nil, nil, ifOf(t, "pull_request_review", cond)), e, nil); got != c.commented {
					t.Errorf("%s: another's %s after a comment of theirs, if %s: %v, want %v", c.name, e.Name(), cond, got, c.commented)
				}
			}
		}
		if got := c.t.KeptExistingBranch(StepIf(nil, nil, ifOf(t, "workflow_run", before)), wr); got != c.before {
			t.Errorf("%s: before workflow_run: %v, want %v", c.name, got, c.before)
		}
	}
	if reader.KeptOthers(StepIf(nil, nil, ifOf(t, "pull_request_review", "github.event.pull_request.user.login == 'octocat'")), review, title) {
		t.Error("the title of the owner's pull request is a reader's")
	}
	if !Outsider.WritesValue(review, path("github", "event", "review", "body")) || !Outsider.WritesValue(opened, title) {
		t.Error("an outsider writes neither the body of a review nor the title of their pull request")
	}
	if !Outsider.KeptActor(StepIf(nil, nil, workflow.Field[workflow.If]{}), review) {
		t.Error("an outsider's review of another's pull request is not kept")
	}
}

func TestKeptExistingBranch(t *testing.T) {
	wr := analysis.MustEventActivity(workflow.EventNameWorkflowRun, workflow.ActivityTypeCompleted)
	const own = "github.event.workflow_run.head_repository.full_name == github.repository"
	for _, c := range []struct {
		cond string
		e    analysis.EventActivity
		want bool
	}{
		{"github.event.workflow_run.event == 'pull_request' && " + own, wr, true},
		{"github.event.workflow_run.event == 'pull_request' && !github.event.workflow_run.head_repository.fork", wr, true},
		{"github.event.workflow_run.event == 'push' && " + own, wr, false},
		{"github.event.workflow_run.head_repository.full_name != github.repository", wr, false},
		{"github.event.workflow_run.event == 'pull_request'", analysis.MustEventActivity(workflow.EventNameIssues, workflow.ActivityTypeOpened), false},
	} {
		w, _ := workflow.Parse(cst.ParseMode([]byte("on: workflow_run\njobs:\n  j:\n    if: "+strconv.Quote(c.cond)+"\n    runs-on: ubuntu-latest\n    steps: [{run: ls}]\n"), cst.ModeGitHub))
		j := w.Jobs.Value.Entries[0].Value.Value
		if got := reader.KeptExistingBranch(JobIfs(w, &j)[0], c.e); got != c.want {
			t.Errorf("%s on %s: %v, want %v", c.cond, c.e.Name(), got, c.want)
		}
	}
}

// TestActorStoppedUnmerged: the attacker who closes their pull request
// does not merge it, so a check of a merge stops them; on edited, which
// they can trigger after a merge, it does not.
func TestActorStoppedUnmerged(t *testing.T) {
	for _, c := range []struct {
		activity workflow.ActivityType
		cond     string
		stopped  bool
	}{
		{workflow.ActivityTypeClosed, "github.event.pull_request.merged", true},
		{workflow.ActivityTypeClosed, "github.event.pull_request.merged_at", true},
		{workflow.ActivityTypeClosed, "github.event.pull_request.merged_by", true},
		{workflow.ActivityTypeClosed, "!github.event.pull_request.merged", false},
		{workflow.ActivityTypeEdited, "github.event.pull_request.merged", false},
	} {
		e := ev(workflow.EventNamePullRequestTarget, c.activity)
		p := []PlacedIf{StepIf(nil, nil, ifOf(t, "pull_request_target", c.cond))}
		if got := Outsider.ActorStopped(p, e); got != c.stopped {
			t.Errorf("%s %s: stopped %v, want %v", c.activity, c.cond, got, c.stopped)
		}
		// a maintainer's merge of their pull request is a run someone else triggers
		if c.activity == workflow.ActivityTypeClosed && !Outsider.Kept(p[0], e) {
			if c.cond[0] != '!' {
				t.Errorf("%s: the run of a merge is not kept", c.cond)
			}
		}
	}
}
