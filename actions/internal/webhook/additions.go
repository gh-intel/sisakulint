package webhook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Basis is a quotation of the text that describes a webhook addition: the
// URL of the text at a fixed commit, the words quoted, their language and
// the day they were read.
type Basis struct {
	URL       string `json:"url"`
	Quote     string `json:"quote"`
	Language  string `json:"language"`
	Retrieved string `json:"retrieved"`
}

// additions are webhook additions: webhooks, and the component schemas
// they refer to, that GitHub documents and the OpenAPI description does not
// have yet, each with its basis.
type additions struct {
	Webhooks   map[string]json.RawMessage `json:"webhooks"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
	Basis map[string][]Basis `json:"basis"`
}

// Add puts the webhook additions add (schema/webhook-additions.json) into
// the description src. A webhook or a component schema that the
// description has already, and a webhook whose action a webhook of the
// description already has for the same event, are errors: the description
// has caught up, so the addition is to be removed and the description's
// schema checked against the basis of the addition. A webhook without a
// basis, and a $ref of an addition that names no component schema, are
// errors too. Only tablegen reads the additions: the action of an added
// webhook is to be an activity type of the workflow schema already, as
// schemagen does not read them.
func Add(src, add []byte) ([]byte, error) {
	var a additions
	dec := json.NewDecoder(bytes.NewReader(add))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("webhook additions: %w", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	spec, err := Parse(src)
	if err != nil {
		return nil, err
	}
	var hooks map[string]json.RawMessage
	if err := json.Unmarshal(doc["webhooks"], &hooks); err != nil {
		return nil, fmt.Errorf("the description's webhooks: %w", err)
	}
	var comps map[string]json.RawMessage
	if err := json.Unmarshal(doc["components"], &comps); err != nil {
		return nil, fmt.Errorf("the description's components: %w", err)
	}
	var schemas map[string]json.RawMessage
	if err := json.Unmarshal(comps["schemas"], &schemas); err != nil {
		return nil, fmt.Errorf("the description's component schemas: %w", err)
	}
	caughtUp := func(what string) error {
		return fmt.Errorf("the OpenAPI description has %s now: remove it from schema/webhook-additions.json and check the description's schema against the basis (the URL and the quotation) of the addition", what)
	}
	for _, name := range sortedNames(a.Components.Schemas) {
		if _, ok := schemas[name]; ok {
			return nil, caughtUp("the component schema " + name)
		}
		schemas[name] = a.Components.Schemas[name]
	}
	for _, raw := range slices.Concat(mapValues(a.Webhooks), mapValues(a.Components.Schemas)) {
		if err := refsResolve(raw, schemas); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedNames(a.Webhooks) {
		if _, ok := hooks[name]; ok {
			return nil, caughtUp("the webhook " + name)
		}
		if len(a.Basis[name]) == 0 {
			return nil, fmt.Errorf("the webhook addition %s has no basis", name)
		}
		for _, b := range a.Basis[name] {
			if !strings.HasPrefix(b.URL, "https://") || b.Quote == "" || b.Language == "" || b.Retrieved == "" {
				return nil, fmt.Errorf("the webhook addition %s: a basis has no https URL, quote, language or day retrieved", name)
			}
		}
		var w Webhook
		if err := json.Unmarshal(a.Webhooks[name], &w); err != nil {
			return nil, fmt.Errorf("the webhook addition %s: %w", name, err)
		}
		body, ok := w.Body()
		if !ok || w.Subcategory() == "" {
			return nil, fmt.Errorf("the webhook addition %s has no subcategory or no application/json body", name)
		}
		added := ActionsOf(schemas, body)
		if slices.Contains(added, "") {
			return nil, fmt.Errorf("the webhook addition %s has no action", name)
		}
		for _, act := range spec.Actions(w.Subcategory()) {
			if slices.Contains(added, act) {
				return nil, caughtUp("the action " + act + " of " + w.Subcategory())
			}
		}
		hooks[name] = a.Webhooks[name]
	}
	for name := range a.Basis {
		if _, ok := a.Webhooks[name]; !ok {
			return nil, errors.New("the basis " + name + " names no webhook addition")
		}
	}
	if comps["schemas"], err = json.Marshal(schemas); err != nil {
		return nil, err
	}
	if doc["components"], err = json.Marshal(comps); err != nil {
		return nil, err
	}
	if doc["webhooks"], err = json.Marshal(hooks); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

func sortedNames(m map[string]json.RawMessage) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func mapValues(m map[string]json.RawMessage) []json.RawMessage {
	var out []json.RawMessage
	for _, k := range sortedNames(m) {
		out = append(out, m[k])
	}
	return out
}

// refsResolve is nil when each $ref in raw names a component schema of
// schemas.
func refsResolve(raw json.RawMessage, schemas map[string]json.RawMessage) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	var walk func(v any) error
	walk = func(v any) error {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				name, found := strings.CutPrefix(ref, "#/components/schemas/")
				if _, ok := schemas[name]; !found || !ok {
					return fmt.Errorf("the webhook additions refer to %s, which is no component schema", ref)
				}
			}
			for _, k := range slices.Sorted(maps.Keys(x)) {
				if err := walk(x[k]); err != nil {
					return err
				}
			}
		case []any:
			for _, e := range x {
				if err := walk(e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(v)
}
