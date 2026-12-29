package facts

import (
	"encoding/json"
	"testing"
)

func TestBranchProtectionJSON(t *testing.T) {
	var p BranchProtection
	in := `{"branch_protection_rule":false,"rules":["pull_request","deletion","pull_request","repository_visibility"],"required_approvals":2}`
	if err := json.Unmarshal([]byte(in), &p); err != nil {
		t.Fatal(err)
	}
	if b, err := json.Marshal(p); err != nil || string(b) != `{"branch_protection_rule":false,"rules":["deletion","pull_request"],"required_approvals":2}` {
		t.Errorf("Marshal = %s, %v", b, err)
	}
	for _, bad := range []string{
		`null`, `true`, `{}`, `{"branch_protection_rule":true,"rules":[]}`,
		`{"branch_protection_rule":true,"rules":null,"required_approvals":0}`,
		`{"branch_protection_rule":true,"rules":["pull-request"],"required_approvals":0}`,
		`{"branch_protection_rule":true,"rules":[""],"required_approvals":0}`,
		`{"branch_protection_rule":true,"rules":[],"required_approvals":1}`,
		`{"branch_protection_rule":true,"rules":[],"required_approvals":-1}`,
		`{"branch_protection_rule":true,"rules":[],"required_approvals":0,"x":1}`,
	} {
		if err := json.Unmarshal([]byte(bad), &p); err == nil {
			t.Errorf("BranchProtection %s: no error", bad)
		}
	}
	var q BranchProtectionPolicy
	for _, bad := range []string{`null`, `[]`, `{"required_rule":[]}`, `{"required_rules":null}`, `{"required_rules":["Pull_request"]}`, `{"required_rules":["repository_name"]}`, `{"required_approvals":-1}`} {
		if err := json.Unmarshal([]byte(bad), &q); err == nil {
			t.Errorf("BranchProtectionPolicy %s: no error", bad)
		}
	}
}

func TestBranchProtectionPolicyMissing(t *testing.T) {
	for _, c := range []struct{ policy, branch, want string }{
		{`{}`, `{"branch_protection_rule":false,"rules":[],"required_approvals":0}`, "a rule of a ruleset"},
		{`{}`, `{"branch_protection_rule":false,"rules":["deletion"],"required_approvals":0}`, ""},
		{`{"accept_branch_protection_rule":true,"required_approvals":1}`, `{"branch_protection_rule":true,"rules":[],"required_approvals":0}`, ""},
		{`{"accept_branch_protection_rule":false}`, `{"branch_protection_rule":true,"rules":["deletion"],"required_approvals":0}`, ""},
		{`{"required_rules":["pull_request","deletion"],"required_approvals":2}`, `{"branch_protection_rule":false,"rules":["pull_request"],"required_approvals":1}`, "the rule deletion, required approvals: 2 (now 1)"},
	} {
		var p BranchProtectionPolicy
		var b BranchProtection
		if err := json.Unmarshal([]byte(c.policy), &p); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(c.branch), &b); err != nil {
			t.Fatal(err)
		}
		if got := p.Missing(b); got != c.want {
			t.Errorf("%s of %s: %q, want %q", c.policy, c.branch, got, c.want)
		}
	}
}
