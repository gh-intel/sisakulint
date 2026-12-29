package facts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// BranchRuleType is the type of a rule of a ruleset that applies to a
// branch ($defs/branch-rule-type), as the REST API names it, such as
// pull_request. GitHub adds types, so the set is open. The zero
// BranchRuleType is none.
type BranchRuleType struct{ s string }

// BranchRulePullRequest is the type of the rule that requires a pull
// request, and has the number of the approvals required.
var BranchRulePullRequest = BranchRuleType{"pull_request"}

// ParseBranchRuleType reads a type: lower-case letters, digits and _, with
// a letter first.
func ParseBranchRuleType(s string) (BranchRuleType, error) {
	for i, c := range s {
		if (c < 'a' || c > 'z') && (i == 0 || c != '_' && (c < '0' || c > '9')) {
			s = ""
			break
		}
	}
	if s == "" {
		return BranchRuleType{}, errors.New("a type of a rule of a branch must have only lower-case letters, digits and _, and start with a letter, such as pull_request")
	}
	return BranchRuleType{s}, nil
}

func (t BranchRuleType) String() string { return t.s }

func (t BranchRuleType) MarshalJSON() ([]byte, error) {
	if t.s == "" {
		return nil, errors.New("the zero BranchRuleType is no type")
	}
	return json.Marshal(t.s)
}

func (t *BranchRuleType) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := ParseBranchRuleType(s)
	if err != nil {
		return err
	}
	*t = v
	return nil
}

// OfRepository is whether the rule is about the repository itself
// (repository_visibility, repository_create, and so on), not about the
// branch: GitHub gives such a rule of an organization with those of a
// branch.
func (t BranchRuleType) OfRepository() bool { return strings.HasPrefix(t.s, "repository_") }

// sortedRules is rules in the order of their names, each once, and not nil.
func sortedRules(rules []BranchRuleType) []BranchRuleType {
	out := append([]BranchRuleType{}, rules...)
	slices.SortFunc(out, func(a, b BranchRuleType) int { return strings.Compare(a.s, b.s) })
	return slices.Compact(out)
}

// BranchProtection is what protects a branch ($defs/branch-protection), the
// value of repo.default-branch-protection. The zero BranchProtection is a
// branch without protection.
type BranchProtection struct {
	classic   bool
	rules     []BranchRuleType // sorted, each once, none OfRepository
	approvals int
}

// NewBranchProtection is the protection of a branch: classic is whether a
// branch protection rule applies, rules are the types of the active rules of
// the rulesets that apply, those about the repository itself left out, and
// approvals the highest number of approvals that one of them requires, which
// needs a rule pull_request.
func NewBranchProtection(classic bool, rules []BranchRuleType, approvals int) (BranchProtection, error) {
	kept := sortedRules(slices.DeleteFunc(slices.Clone(rules), BranchRuleType.OfRepository))
	switch {
	case slices.Contains(kept, BranchRuleType{}):
		return BranchProtection{}, errors.New("the zero BranchRuleType is no type")
	case approvals < 0:
		return BranchProtection{}, errors.New("required_approvals of a branch protection must not be negative")
	case approvals > 0 && !slices.Contains(kept, BranchRulePullRequest):
		return BranchProtection{}, errors.New("a branch protection with required_approvals must have pull_request in rules")
	}
	return BranchProtection{classic, kept, approvals}, nil
}

// None is whether nothing protects the branch.
func (p BranchProtection) None() bool { return !p.classic && len(p.rules) == 0 }

type branchProtectionJSON struct {
	Classic   *bool             `json:"branch_protection_rule"`
	Rules     *[]BranchRuleType `json:"rules"`
	Approvals *int              `json:"required_approvals"`
}

func (p BranchProtection) MarshalJSON() ([]byte, error) {
	rules := sortedRules(p.rules)
	return json.Marshal(branchProtectionJSON{&p.classic, &rules, &p.approvals})
}

func (p *BranchProtection) UnmarshalJSON(b []byte) error {
	var j branchProtectionJSON
	if err := decodeStrict(b, &j); err != nil {
		return err
	}
	if j.Classic == nil || j.Rules == nil || j.Approvals == nil {
		return errors.New("a branch protection must have branch_protection_rule, rules and required_approvals")
	}
	v, err := NewBranchProtection(*j.Classic, *j.Rules, *j.Approvals)
	if err != nil {
		return err
	}
	*p = v
	return nil
}

// decodeStrict reads the object b into v: no unknown key and no null.
func decodeStrict(b []byte, v any) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil {
		return err
	}
	if keys == nil {
		return errors.New("null is not a value")
	}
	for k, x := range keys {
		if string(x) == "null" {
			return fmt.Errorf("the value of %s must not be null", k)
		}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// BranchProtectionPolicy is what a repository calls a protected branch
// ($defs/branch-protection-policy), the value of
// repo.branch-protection-policy. The zero BranchProtectionPolicy is the
// policy of a repository that writes none: any protection will do.
type BranchProtectionPolicy struct {
	rules     []BranchRuleType // sorted, each once
	approvals int
	noClassic bool // a branch protection rule alone does not do
}

type branchProtectionPolicyJSON struct {
	Rules     []BranchRuleType `json:"required_rules,omitempty"`
	Approvals int              `json:"required_approvals,omitempty"`
	Classic   *bool            `json:"accept_branch_protection_rule,omitempty"`
}

func (p BranchProtectionPolicy) MarshalJSON() ([]byte, error) {
	j := branchProtectionPolicyJSON{Rules: p.rules, Approvals: p.approvals}
	if p.noClassic {
		j.Classic = new(bool)
	}
	return json.Marshal(j)
}

func (p *BranchProtectionPolicy) UnmarshalJSON(b []byte) error {
	var j branchProtectionPolicyJSON
	if err := decodeStrict(b, &j); err != nil {
		return err
	}
	if j.Approvals < 0 {
		return errors.New("required_approvals of a policy must not be negative")
	}
	if slices.ContainsFunc(j.Rules, BranchRuleType.OfRepository) {
		return errors.New("required_rules of a policy must not have a rule about the repository itself (repository_...)")
	}
	*p = BranchProtectionPolicy{sortedRules(j.Rules), j.Approvals, j.Classic != nil && !*j.Classic}
	return nil
}

// Missing is what p requires that b lacks, in words, and "" when b is
// protected as p requires. A branch protection rule is taken to do unless p
// says otherwise, since what it requires is not known.
func (p BranchProtectionPolicy) Missing(b BranchProtection) string {
	if b.classic && !p.noClassic {
		return ""
	}
	var out []string
	for _, t := range p.rules {
		if !slices.Contains(b.rules, t) {
			out = append(out, "the rule "+t.s)
		}
	}
	if b.approvals < p.approvals {
		out = append(out, "required approvals: "+strconv.Itoa(p.approvals)+" (now "+strconv.Itoa(b.approvals)+")")
	}
	if len(out) == 0 && len(b.rules) == 0 {
		return "a rule of a ruleset"
	}
	return strings.Join(out, ", ")
}
