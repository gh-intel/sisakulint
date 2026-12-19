package webhook

import (
	"strings"
	"testing"
)

const addSpec = `{"webhooks": {"issues-opened": {"post": {"x-github": {"subcategory": "issues"}, "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/w-opened"}}}}}}},
"components": {"schemas": {"w-opened": {"type": "object", "properties": {"action": {"type": "string", "enum": ["opened"]}}}}}}`

func addition(name, action, basis string) string {
	return `{"webhooks": {"` + name + `": {"post": {"x-github": {"subcategory": "issues"}, "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/w-added"}}}}}}},
"components": {"schemas": {"w-added": {"type": "object", "properties": {"action": {"type": "string", "enum": ["` + action + `"]}}}}},
"basis": {` + basis + `}}`
}

const okBasis = `"issues-status-changed": [{"url": "https://example.com/a", "quote": "q", "language": "en", "retrieved": "2026-12-19"}]`

// TestAdd: an addition joins the description, and its action becomes one
// of the event's actions.
func TestAdd(t *testing.T) {
	out, err := Add([]byte(addSpec), []byte(addition("issues-status-changed", "status_changed", okBasis)))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Actions("issues"); strings.Join(got, ",") != "opened,status_changed" {
		t.Errorf("Actions = %v", got)
	}
}

// TestAddCaughtUp: an addition that the description has now, by the name
// of the webhook, of a component schema, or by the action of the event, is
// an error that says to remove the addition. An addition without a basis
// is an error too.
func TestAddCaughtUp(t *testing.T) {
	for name, c := range map[string]struct{ add, want string }{
		"webhook":     {addition("issues-opened", "status_changed", `"issues-opened": [{"url": "https://example.com/a", "quote": "q", "language": "en", "retrieved": "2026-12-19"}]`), "remove it"},
		"action":      {addition("issues-status-changed", "opened", okBasis), "remove it"},
		"schema":      {strings.Replace(addition("issues-status-changed", "status_changed", okBasis), "w-added", "w-opened", -1), "remove it"},
		"no basis":    {addition("issues-status-changed", "status_changed", ``), "no basis"},
		"bad basis":   {addition("issues-status-changed", "status_changed", `"issues-status-changed": [{"url": "http://example.com/a", "quote": "q", "language": "en", "retrieved": "2026-12-19"}]`), "https"},
		"stray basis": {addition("issues-status-changed", "status_changed", okBasis+`, "x": [{"url": "https://example.com/a", "quote": "q", "language": "en", "retrieved": "2026-12-19"}]`), "names no webhook"},
		"bad ref":     {strings.Replace(addition("issues-status-changed", "status_changed", okBasis), `"#/components/schemas/w-added"`, `"#/components/schemas/w-typo"`, 1), "no component schema"},
		"no action":   {strings.Replace(addition("issues-status-changed", "status_changed", okBasis), `"action": {"type": "string", "enum": ["status_changed"]}`, `"title": {"type": "string"}`, 1), "no action"},
	} {
		if _, err := Add([]byte(addSpec), []byte(c.add)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}
