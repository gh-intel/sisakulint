package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// DangerousTriggers is the quality rule dangerous-triggers: a job that an
// attacker's privileged event runs and no one approves, whose GITHUB_TOKEN
// may write or which reads secrets. It does not look for the flaw that
// would run the attacker's code there (the other rules do): it reports
// what such a flaw would give. Without a flaw an attacker gains nothing by
// it: the rule is a quality rule.
var DangerousTriggers lint.QualityRule = withQualityExamples(lint.WithQualityView[ir.DangerousTriggersReader](dangerousTriggers{}, ir.DangerousTriggersView))

// DangerousTriggersID is the ID of dangerous-triggers.
var DangerousTriggersID = lint.MustRuleID("dangerous-triggers")

type dangerousTriggers struct{}

func (dangerousTriggers) QualityMeta() lint.QualityMeta { return dangerousTriggersMeta }

// The anchors tell apart the two findings a job may have: the fingerprint
// does not have the kind.
const (
	anchorToken   = "token"
	anchorSecrets = "secrets"
)

func (dangerousTriggers) Check(_ context.Context, c *lint.RuleContext, v ir.DangerousTriggersReader) error {
	for _, j := range v.Jobs() {
		if len(j.PrivilegedOn()) == 0 {
			continue
		}
		// a check of the actor in its ifs keeps out the attacker's own
		// runs: the events left are those the attacker triggers
		evs := j.TriggeredOn()
		if len(evs) == 0 {
			continue
		}
		if s := j.Secrets(); j.TokenWrite() == analysis.TokenWriteNo && !s.All && len(s.Names) == 0 {
			continue // nothing to expose
		}
		approvedBy := j.Approval()
		// the ifs may leave only the labeled runs of a job with other
		// activity types (closed behind a merge)
		if analysis.LabeledOnly(evs) {
			if !freeLabel(c, j.AutomaticApproval()) {
				continue // a person approves, or undecided (undecided-label)
			}
			if approvedBy == analysis.ApprovalNone {
				approvedBy = analysis.ApprovalLabel
			}
		}
		approval, _ := approvalCond(c, approvedBy, j.Environment(), j.AutomaticApproval(), j.At(), "the job", nil)
		labeler := labelerRelated(c, approvedBy, j.AutomaticApproval())
		names := eventsOf(evs)
		switch j.TokenWrite() {
		case analysis.TokenWriteYes:
			if scopes := j.LimitedWrites(); len(scopes) > 0 {
				written := make([]string, len(scopes))
				for i, s := range scopes {
					written[i] = s.String()
				}
				c.Report(lint.FindingDraft{Location: c.At(j.At()), Anchor: anchorToken, Args: DangerousTriggersLimitedTokenWrite{PrivilegedOn: names, WriteScopes: written}, Condition: approval, Related: labeler})
				break
			}
			c.Report(lint.FindingDraft{Location: c.At(j.At()), Anchor: anchorToken, Args: DangerousTriggersTokenWrite{PrivilegedOn: names}, Condition: approval, Related: labeler})
		case analysis.TokenWriteUnwritten:
			c.Report(lint.FindingDraft{Location: c.At(j.At()), Anchor: anchorToken, Args: DangerousTriggersTokenWrite{PrivilegedOn: names}, Condition: allOf(approval, defaultWrites(c)), Related: labeler})
		}
		if s := j.Secrets(); s.All || len(s.Names) > 0 {
			secrets := s.Names
			if s.All {
				secrets = []string{"*"}
			}
			c.Report(lint.FindingDraft{Location: c.At(j.At()), Anchor: anchorSecrets, Args: DangerousTriggersSecrets{PrivilegedOn: names, Secrets: secrets}, Condition: approval, Related: labeler})
		}
	}
	return nil
}

// exposureGains are what code run in an exposed job gets.
var exposureGains = []lint.Gain{lint.GainReadSecrets, lint.GainWriteWithToken}

// exposureActorsWith are those who trigger the attacker's privileged
// events (actions/job), each with gains.
func exposureActorsWith(gains []lint.Gain) []lint.Actor {
	return []lint.Actor{
		{Attacker: lint.AttackerForkPRAuthor, Via: "opens or updates a pull request from a fork, which runs pull_request_target, and workflow_run after its pull_request",
			Events: []workflow.EventName{workflow.EventNamePullRequestTarget, workflow.EventNameWorkflowRun}, RunStarters: startedBy([]workflow.EventName{workflow.EventNamePullRequestTarget, workflow.EventNameWorkflowRun}), Gains: gains},
		{Attacker: lint.AttackerIssueAuthor, Via: "opens an issue or a discussion",
			Events: []workflow.EventName{workflow.EventNameIssues, workflow.EventNameDiscussion}, RunStarters: startedBy([]workflow.EventName{workflow.EventNameIssues, workflow.EventNameDiscussion}), Gains: gains},
		{Attacker: lint.AttackerCommenter, Via: "comments on an issue, a pull request or a discussion, or reviews a pull request from a branch of the repository or comments on the diff of the pull request",
			Events: []workflow.EventName{workflow.EventNameIssueComment, workflow.EventNameDiscussionComment, workflow.EventNamePullRequestReview, workflow.EventNamePullRequestReviewComment}, RunStarters: startedBy([]workflow.EventName{workflow.EventNameIssueComment, workflow.EventNameDiscussionComment, workflow.EventNamePullRequestReview, workflow.EventNamePullRequestReviewComment}), Gains: gains},
		{Attacker: lint.AttackerAnyoneWhoForks, Via: "forks the repository",
			Events: []workflow.EventName{workflow.EventNameFork}, RunStarters: startedBy([]workflow.EventName{workflow.EventNameFork}), Gains: gains},
	}
}

// exposureActors are those who trigger the attacker's privileged events
// (actions/job): what they get is the job's, through a flaw that runs
// their code there.
var exposureActors = exposureActorsWith(exposureGains)

var exposureAttackers = []lint.Attacker{lint.AttackerForkPRAuthor, lint.AttackerIssueAuthor, lint.AttackerCommenter, lint.AttackerAnyoneWhoForks}

// sawCalledReads is what the jobs of a called workflow got in their
// runners: the runs observed for secret-exposure, and the runs of
// 2026-11-06.
var sawCalledReads = lint.Observation{Date: observedCalledReads, Runner: runner, What: "the reusable workflows were called by ./ and by owner/repo/path@sha from the same repository, from another repository of the same organization, and two calls deep. A job of a called workflow got in its runner only the secrets that the job read by name, with secrets: inherit and with secrets passed one by one. The job got every secret that the caller passed when the job read toJSON(secrets), and a secret passed one by one that the job did not read was not in the runner of the job"}

var observedCalledReads = lint.MustDate("2026-11-06")

var (
	privilegedJob = lint.MustPreconditionID("privileged-job")
	flawInJob     = lint.MustPreconditionID("flaw-in-job")

	forkedSecrets = lint.MustCitation("https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets")
	reusingDocs   = lint.MustCitation("https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations")
)

var dangerousTriggersMeta = lint.QualityMeta{
	ID:       DangerousTriggersID,
	Problem:  "a job that an attacker's event runs, which no one approves, holds a GITHUB_TOKEN that may write or the repository's secrets: a flaw that runs the attacker's code there gives them all of it; the rule does not look for the flaw, the other rules report those they see",
	Expected: "a job of an attacker's event with permissions of only the scopes it needs and no secrets, or one a person approves",
	FindingKinds: []lint.QualityFindingKind{
		{FindingText: textDangerousTriggersTokenWrite, FactKinds: []facts.Kind{facts.KindRepoDefaultTokenWrite, facts.KindRepoEnvironmentProtected}},
		{FindingText: textDangerousTriggersLimitedTokenWrite, FactKinds: []facts.Kind{facts.KindRepoEnvironmentProtected}},
		{FindingText: textDangerousTriggersSecrets, FactKinds: []facts.Kind{facts.KindRepoEnvironmentProtected}},
	},
	Citations: []lint.Citation{prTarget, pwnRequests, forkedSecrets, tokenDocs},
	Targets:   []lint.InputKind{lint.InputKindWorkflow},
	UndetectedForms: withRemoteCallee([]lint.UndetectedForm{
		forkReviewLimit, labelApprovedCheckoutLimit,
		undecidedLabelLimit, outsideBotLabelLimit, labelerPullRequestLimit, labelerNotInputLimit, scriptLabelLimit, labelerOtherEventLimit,
		{ID: lint.MustUndetectedFormID("remote-caller"), Text: "a reusable workflow called from another repository: the caller's events, token and secrets are not seen", Disposition: lint.Limitation(lint.DeciderRemoteCaller)},
		{ID: lint.MustUndetectedFormID("id-token"), Text: "a job with id-token write and no other: code run there takes an OIDC token for the clouds that trust the repository", Disposition: lint.Todo(lint.NeedSameFile)},
		{ID: lint.MustUndetectedFormID("watch"), Text: "a job on watch: anyone can star the repository, and the run has its secrets, but the event carries no value of the attacker's, so it is not counted among the attacker's events", Disposition: lint.Todo(lint.NeedSameFile)},
		{ID: lint.MustUndetectedFormID("gollum"), Text: "a job on gollum, which an attacker triggers only where anyone may edit the wiki (repo.wiki-open)", Disposition: lint.Todo(lint.NeedFact)},
		existingBranchTargetLimit,
		{ID: lint.MustUndetectedFormID("existing-branch-workflow-run"), Text: "a job on workflow_run with an if that lets in only the runs of pull_request whose head repository is the repository (github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == github.repository), after the run of a pull request that an account that has the read role or the triage role in the repository opens between two branches that the repository already has: such a run passes the if. The linter assumes, without having seen it on GitHub, that such an account can open the pull request. On 2026-12-28 the web interface of GitHub refused such a pull request of an account with no role in a public repository; the API and a private repository were not tried. The code and the branches of the pull request are of those who can write; the attacker writes only the title and the body. The title is github.event.workflow_run.display_title of the event, which the injection rules read as the attacker's under this if in a run of the linter that adds such an account; the rest reaches the job only when the run before it passes it on (in an artifact, for one) or the job asks the API for it. The rule takes every pull_request run of someone without write access for one from a fork.", Disposition: lint.Todo(lint.NeedRepoFile)},
		newActivityTypeLimit,
		insiderAssociationLimit,
		mergeGateLimit,
	}),
	FalsePositiveForms: append([]lint.FalsePositiveForm{
		forkFlagReview(kindDangerousTriggersSecrets, kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite),
		{ID: lint.MustFalsePositiveFormID("approval-if"), Text: "an if that lets in only the comments of the owner and the members (author_association OWNER, MEMBER), in a job that reads nothing of the issue or pull request the comment is on, where every member has a role that can write: such a comment on an attacker's issue runs the job, but the job reads nothing that the attacker wrote; the rule does not tell such a job apart from a job that reads what the attacker wrote. The rule reads such an if as keeping out the attacker's own comment, and reports nothing for a job on the activity types that the attacker triggers themselves alone (issue_comment created); it still reports a job whose on has other activity types (edited, deleted), whose runs are not read with the attacker as the actor. A member whose role is read only is the undetected form insider-association", FindingKinds: []lint.FindingKindID{kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite, kindDangerousTriggersSecrets}, Disposition: lint.Todo(lint.NeedSameFile)},
		{ID: actionsPolicy, Text: "a run that the Actions policies of the repository block: an event policy without the event among the allowed events, or an actor rule that does not allow the account of the attacker; the rule does not ask repo.pull-request-target-allowed, and reads no policy", FindingKinds: []lint.FindingKindID{kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite, kindDangerousTriggersSecrets}, Disposition: lint.Todo(lint.NeedFact)},
		{ID: appChecksUnasked, Text: "a run of status, check_suite or check_run in a repository where no app outside GitHub Actions makes a commit status or a check run for a commit that the attacker writes; the rule does not ask repo.fork-pr-app-checks", FindingKinds: []lint.FindingKindID{kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite, kindDangerousTriggersSecrets}, Disposition: lint.Todo(lint.NeedFact)},
		{ID: lint.MustFalsePositiveFormID("environment-protected"), Text: "a job whose environment has required reviewers, who approve it before it runs; for the kind dangerous-triggers.secrets of a job that calls a reusable workflow, a job whose called workflow has such an environment on every job that reads the secrets: GitHub passes the secrets only to the runners of the jobs that read the secrets, and the job that calls has no environment of its own (GitHub does not accept environment on a job that calls a reusable workflow)", FindingKinds: []lint.FindingKindID{kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite, kindDangerousTriggersSecrets}, FactKinds: []facts.Kind{facts.KindRepoEnvironmentProtected}},
		{ID: lint.MustFalsePositiveFormID("inherit-unread"), Text: "a job that calls with secrets: inherit a reusable workflow of the repository whose contents the linter does not have, and whose jobs read no secret, by name or without a name: a workflow file that is not among the inputs, or the repository's own workflow called by owner/repo/path@ref when the linter is given the name of the repository (--repo); also a called workflow whose contents the linter has, when a job of the called workflow calls with secrets: inherit, in turn, such a reusable workflow. GitHub passes the runner of a job of the called workflow only the secrets that the job reads, and the rule assumes that the jobs of a called workflow whose contents the linter does not have read every secret", FindingKinds: []lint.FindingKindID{kindDangerousTriggersSecrets}, Disposition: lint.Todo(lint.NeedRepoFile)},
		{ID: lint.MustFalsePositiveFormID("remote-inherit-unread"), Text: "a job that calls with secrets: inherit a reusable workflow of another repository that the fact workflow.definition does not answer, and whose jobs read no secret, by name or without a name, directly or through a called workflow whose contents the linter has; or a job of a repository of a user account that calls with secrets: inherit a reusable workflow of a repository of an organization, whose jobs get no secret of the calling repository (observed on 2026-10-22: the called workflow got only github_token). The rule assumes that the jobs of a called workflow whose contents the linter does not have read every secret, and does not compare the owner of the calling repository with the owner of the called repository", FindingKinds: []lint.FindingKindID{kindDangerousTriggersSecrets}, Disposition: lint.Todo(lint.NeedFact)},
		{ID: lint.MustFalsePositiveFormID("named-unread"), Text: "a job that passes secrets one by one under secrets: to a reusable workflow whose contents the linter does not have (a workflow file that is not among the inputs, the repository's own workflow called by owner/repo/path@ref, or a reusable workflow of another repository that the fact workflow.definition does not answer), when no job of the called workflow reads any of the passed secrets: GitHub passes the runner of a job of the called workflow only the passed secrets that the job reads, so no passed secret reaches a runner, and the rule assumes that the jobs of the called workflow read every passed secret. When the jobs read some of the passed secrets, the finding holds, and the argument secrets names more secrets than GitHub passes", FindingKinds: []lint.FindingKindID{kindDangerousTriggersSecrets}, Disposition: lint.Todo(lint.NeedRepoFile, lint.NeedFact)},
		{ID: lint.MustFalsePositiveFormID("default-token-read"), Text: "a job that writes no permissions, in a repository whose default token is read", FindingKinds: []lint.FindingKindID{kindDangerousTriggersTokenWrite}, FactKinds: []facts.Kind{facts.KindRepoDefaultTokenWrite}},
		labelNameIf(kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite, kindDangerousTriggersSecrets),
	}, automaticLabelFalsePositives(kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite, kindDangerousTriggersSecrets)...),
}

// mergeGateLimit is a job that runs only after a merge: the rule reads the
// merge as the approval of the job, and code-injection reads what the
// author can still write.
var mergeGateLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("merge-gate"),
	Text:        "a job on pull_request_target with the activity type closed whose if lets in only a merged pull request (github.event.pull_request.merged), and which uses a value that the author of the pull request writes and that the merge does not approve, such as the title or the body. The rule reads the merge, which needs write access, as keeping out the attacker's own close, and reports nothing for a job on closed alone, or on closed and labeled behind the same if; it still reports a job on an activity type that the author triggers after the merge (edited). code-injection reports such a value written into a script. The linter assumes, without having seen it on GitHub, that an account without write access cannot close its own pull request so that GitHub marks it merged",
	Disposition: lint.OtherRule(CodeInjectionID, lint.MustFindingKindID("code-injection.controlled"))}

// undecidedLabelLimit is a label of which the rules with inconclusive places
// report one (automaticLabelKinds): a quality rule reports none.
var undecidedLabelLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("undecided-label"),
	Text: labeledJob + ", where the linter does not decide whether the attacker gets the label with any files of their choice: actions/labeler adds the label only for some paths, only for some base branches or only together with another label that the if requires, or the linter does not know the release or the configuration of actions/labeler or the source of the token",
	// the job that runs actions/labeler reads the secret of its token
	FindingKinds: []lint.FindingKindID{kindDangerousTriggersTokenWrite, kindDangerousTriggersLimitedTokenWrite},
	Disposition:  lint.Todo(lint.NeedSameFile, lint.NeedFact)}

// labelApprovedCheckoutLimit is a job that a label approves and whose checkout
// takes code that the label does not approve: the rule reads the label as
// the approval of the job, and untrusted-checkout-toctou reads the
// checkout.
var labelApprovedCheckoutLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("label-approved-checkout"),
	Text:        "a job that runs only when a label is added to a pull request (pull_request_target with the activity type labeled), and whose checkout takes code that the person who adds the label did not see: a ref that moves after the label is added (refs/pull/<number>/head, which follows the branch of the pull request), or the head commit at the time of the label (github.event.pull_request.head.sha), which can be a commit that the author of the pull request pushed after a review and before the label. The rule reads the label as the approval of the job. untrusted-checkout-toctou reports the checkout of a ref that moves (the kind untrusted-checkout-toctou.mutable-ref), and declares the checkout of the head commit at the time of the label as the undetected form sha-ref of untrusted-checkout-toctou",
	Disposition: lint.OtherRule(UntrustedCheckoutToctouID, lint.MustFindingKindID("untrusted-checkout-toctou.mutable-ref"))}

// existingBranchTargetLimit is of a job that only a pull request that an
// attacker with no role in the repository is not taken to open starts
// (attacker.Table).
var existingBranchTargetLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("existing-branch-target"),
	Text: "a job on pull_request_target whose if lets in only a pull request from a branch of the repository (github.event.pull_request.head.repo.full_name == github.repository), in a run of the linter that adds none of read-member, triage-account and required-reviewer: the code of such a pull request is of those who can write, and the attacker could write only the title and the body. The rule does not take an attacker with no role in the repository to open such a pull request. On 2026-12-28 the web interface of GitHub refused such a pull request of an account with no role in a public repository; the API and a private repository were not tried. The linter assumes, without having seen it on GitHub, that an account that has the read role or the triage role in the repository can open such a pull request and write the title and the body. A run of the linter that adds read-member, triage-account or required-reviewer reports the job, and the title or the body where the job uses one and the rule reads the value. " +
		botPullRequestText,
	Disposition: lint.Todo(lint.NeedFact)}
