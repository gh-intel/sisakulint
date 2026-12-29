package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// UnprotectedDefaultBranch is the quality rule unprotected-default-branch:
// a public repository whose default branch has no protection, so that who
// has write access changes the branch, and the workflows GitHub runs from
// it, without a review. An outsider gains nothing by it alone: the rule is
// a quality rule.
// What counts as protected is the repository's to say
// (repo.branch-protection-policy); without a policy, any rule will do, also
// one of a ruleset of the organization.
// The finding is about the repository: a run reports it once, at the on of
// the first workflow of the inputs, and its fingerprint does not depend on
// which workflow that is (FindingDraft.OfRepository).
var UnprotectedDefaultBranch lint.QualityRule = withQualityExamples(lint.WithQualityView[ir.UnprotectedDefaultBranchReader](unprotectedDefaultBranch{}, ir.UnprotectedDefaultBranchView))

// UnprotectedDefaultBranchID is the ID of unprotected-default-branch.
var UnprotectedDefaultBranchID = lint.MustRuleID("unprotected-default-branch")

type unprotectedDefaultBranch struct{}

func (unprotectedDefaultBranch) QualityMeta() lint.QualityMeta { return unprotectedDefaultBranchMeta }

func (unprotectedDefaultBranch) Check(ctx context.Context, c *lint.RuleContext, v ir.UnprotectedDefaultBranchReader) error {
	if !c.FirstWorkflow() {
		return nil
	}
	q := facts.RepoDefaultBranchProtection{Repo: c.Repo()}
	a := q.Ask(ctx, c.Resolver)
	if a.State != facts.StateFound {
		return nil // no answer (protection-unknown)
	}
	protection, err := lint.FactEq(q, a.Value)
	if err != nil {
		return err
	}
	conds := []lint.Condition{protection, *factCond(facts.RepoPublic{Repo: c.Repo()}, true)}
	var args lint.FindingArgs = UnprotectedDefaultBranchNoProtection{}
	if !a.Value.None() {
		// a branch with some protection: only the policy of the repository
		// says that it is not enough
		pq := facts.RepoBranchProtectionPolicy{}
		p := pq.Ask(ctx, c.Resolver)
		if p.State != facts.StateFound {
			return nil // any protection will do
		}
		missing := p.Value.Missing(a.Value)
		if missing == "" {
			return nil
		}
		policy, err := lint.FactEq(pq, p.Value)
		if err != nil {
			return err
		}
		conds = append(conds, policy)
		args = UnprotectedDefaultBranchBelowPolicy{Missing: missing}
	}
	cond := lint.All(conds...)
	for _, on := range v.WorkflowOns() {
		if on.Written() {
			c.Report(lint.FindingDraft{Location: c.At(on.At()), Args: args, Condition: &cond, OfRepository: true})
		}
	}
	return nil
}

var unprotectedDefaultBranchMeta = lint.QualityMeta{
	ID:       UnprotectedDefaultBranchID,
	Problem:  "the default branch of a public repository has no protection (the fact repo.default-branch-protection), or less than the policy of the repository requires (the fact repo.branch-protection-policy): no branch protection rule and no active rule of a ruleset applies to the branch, or a rule that the policy requires does not, so whoever has write access changes the branch, and the workflows that GitHub runs from the branch, without the checks that protect the branch",
	Expected: "a branch protection rule or a ruleset, of the repository or of its organization, applies to the default branch of every public repository, with the rules that the policy of the repository requires",
	Citations: []lint.Citation{
		lint.MustCitation("https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches"),
		lint.MustCitation("https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets"),
		lint.MustCitation("https://docs.github.com/en/rest/branches/branches#get-a-branch"),
		lint.MustCitation("https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch"),
	},
	Targets: []lint.InputKind{lint.InputKindWorkflow},
	// Without an answer the rule has nothing to report.
	DefaultRun: lint.DefaultRunFacts(facts.KindRepoDefaultBranchProtection),
	FindingKinds: []lint.QualityFindingKind{
		{FindingText: textUnprotectedDefaultBranchNoProtection, FactKinds: []facts.Kind{facts.KindRepoDefaultBranchProtection, facts.KindRepoPublic}},
		{FindingText: textUnprotectedDefaultBranchBelowPolicy, FactKinds: []facts.Kind{facts.KindRepoDefaultBranchProtection, facts.KindRepoBranchProtectionPolicy, facts.KindRepoPublic}},
	},
	UndetectedForms: []lint.UndetectedForm{
		{ID: lint.MustUndetectedFormID("protection-unknown"), Text: "a run without an answer of repo.default-branch-protection: a run without --online and without the answer in a file of facts or --fact, a run with --online that does not know the name of the repository (no --repo), or a repository whose branch GitHub does not let the token read; the rule reports nothing", Disposition: lint.Todo(lint.NeedFact)},
		{ID: lint.MustUndetectedFormID("weak-protection"), Text: "a run without an answer of repo.branch-protection-policy, and a default branch whose protection requires no pull request or no approval, such as a ruleset that only requires signed commits: without a policy, the rule reads a branch with any protection as protected. To require more, write the policy in the configuration file, such as fact: ['repo.branch-protection-policy={\"required_rules\":[\"pull_request\"],\"required_approvals\":1}']", FindingKinds: []lint.FindingKindID{kindUnprotectedDefaultBranchBelowPolicy}, Disposition: lint.Todo(lint.NeedFact)},
		{ID: lint.MustUndetectedFormID("classic-rule"), Text: "a default branch with a branch protection rule that requires less than the policy, or that administrators bypass: only a token with the Administration read permission reads what a branch protection rule requires, so the rule takes a branch protection rule to satisfy the policy, unless the policy has accept_branch_protection_rule false", FindingKinds: []lint.FindingKindID{kindUnprotectedDefaultBranchBelowPolicy}, Disposition: lint.Todo(lint.NeedFact)},
		{ID: lint.MustUndetectedFormID("ruleset-bypass"), Text: "a ruleset that lets a role, a team or an app bypass its rules: the API does not show who may bypass a ruleset to a token without write access to the ruleset, so the rule reads the rules as rules for everyone", Disposition: lint.Todo(lint.NeedFact)},
	},
	FalsePositiveForms: []lint.FalsePositiveForm{
		{ID: lint.MustFalsePositiveFormID("archived"), Text: "a repository that is archived: the repository is read-only, so nobody pushes to the default branch until the owner takes the repository out of the archive; the rule does not read whether the repository is archived", FindingKinds: []lint.FindingKindID{kindUnprotectedDefaultBranchNoProtection, kindUnprotectedDefaultBranchBelowPolicy}, Disposition: lint.Todo(lint.NeedFact)},
	},
}
