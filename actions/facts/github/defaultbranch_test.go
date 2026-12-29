package github

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/gh-intel/sisakulint/actions/facts"
)

// TestDefaultBranchProtection: repo.default-branch-protection has the branch
// protection rule and the rules of the rulesets, those of the organization
// too, and is unknown when an answer does not tell. The bodies
// have the shape of the answers of github.com (a branch, and the rules of a
// branch), read on 2026-12-29.
func TestDefaultBranchProtection(t *testing.T) {
	const (
		repoBody     = `{"visibility":"public","has_wiki":false,"default_branch":"main"}`
		free         = `{"name":"main","protected":false,"protection":{"enabled":false}}`
		classic      = `{"name":"main","protected":true,"protection":{"enabled":true,"required_status_checks":{"enforcement_level":"off","contexts":[]}}}`
		ruled        = `{"name":"main","protected":true,"protection":{"enabled":false}}`
		signed       = `[{"type":"repository_visibility","ruleset_source_type":"Organization"},{"type":"required_signatures","ruleset_source_type":"Organization"}]`
		ofRepo       = `[{"type":"repository_visibility","ruleset_source_type":"Organization"},{"type":"repository_create","ruleset_source_type":"Organization"}]`
		organization = `[{"type":"pull_request","ruleset_source_type":"Organization","parameters":{"required_approving_review_count":2}},{"type":"pull_request","ruleset_source_type":"Repository","parameters":{"required_approving_review_count":1}},{"type":"non_fast_forward","ruleset_source_type":"Organization"}]`
		pullRequest  = `[{"type":"pull_request","parameters":{"required_approving_review_count":1}}]`
	)
	for _, c := range []struct {
		name          string
		repo          string // "" is repoBody
		branch, rules string // "" is HTTP 404 of the branch, 403 of the rules
		state         facts.State
		value         string
	}{
		{"no protection", "", free, `[]`, facts.StateFound, `{"branch_protection_rule":false,"rules":[],"required_approvals":0}`},
		{"rules of the repository itself", "", ruled, ofRepo, facts.StateFound, `{"branch_protection_rule":false,"rules":[],"required_approvals":0}`},
		{"a branch protection rule", "", classic, signed, facts.StateFound, `{"branch_protection_rule":true,"rules":["required_signatures"],"required_approvals":0}`},
		{"a pull request of a ruleset of the organization", "", ruled, organization, facts.StateFound, `{"branch_protection_rule":false,"rules":["non_fast_forward","pull_request"],"required_approvals":2}`},
		{"a ruleset with a pull request", "", ruled, pullRequest, facts.StateFound, `{"branch_protection_rule":false,"rules":["pull_request"],"required_approvals":1}`},
		{"a ruleset with signed commits only", "", ruled, signed, facts.StateFound, `{"branch_protection_rule":false,"rules":["required_signatures"],"required_approvals":0}`},
		{"a rule of a ruleset wins over protected", "", free, pullRequest, facts.StateFound, `{"branch_protection_rule":false,"rules":["pull_request"],"required_approvals":1}`},
		{"protected by a rule no answer gives", "", ruled, `[]`, facts.StateUnknown, ""},
		{"no commit", "", "", `[]`, facts.StateUnknown, ""},
		{"rules not readable", "", free, "", facts.StateUnknown, ""},
		{"a branch without protection.enabled", "", `{"name":"main","protected":false}`, `[]`, facts.StateUnknown, ""},
		{"rules that are not a list", "", free, `{"message":"x"}`, facts.StateUnknown, ""},
		{"rules that are null", "", free, `null`, facts.StateUnknown, ""},
		{"a rule without a type", "", free, `[{}]`, facts.StateUnknown, ""},
		{"more rules than one answer", "", ruled, `[` + strings.Repeat(`{"type":"repository_name"},`, 99) + `{"type":"repository_name"}]`, facts.StateUnknown, ""},
		{"no default branch", `{"visibility":"public","has_wiki":false}`, free, `[]`, facts.StateUnknown, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{answers: map[string]func(http.ResponseWriter){
				"/repos/o/r":                     body(200, c.repo),
				"/repos/o/r/branches/main":       body(200, c.branch),
				"/repos/o/r/rules/branches/main": body(200, c.rules),
			}}
			if c.repo == "" {
				f.answers["/repos/o/r"] = body(200, repoBody)
			}
			if c.branch == "" {
				f.answers["/repos/o/r/branches/main"] = body(404, `{"message":"Branch not found"}`)
			}
			if c.rules == "" {
				f.answers["/repos/o/r/rules/branches/main"] = body(403, forbiddenBody)
			}
			got := start(t, f, "").Resolve(context.Background(), facts.RepoDefaultBranchProtection{Repo: mustRepo(t, "o/r")})
			if got.State != c.state || string(got.Value) != c.value {
				t.Errorf("got %v %s (%s), want %v %s", got.State, got.Value, got.Reason, c.state, c.value)
			}
		})
	}
}
