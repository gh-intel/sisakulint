package cst

import (
	"math/rand"
	"strings"
	"testing"
)

// missedPair reports whether maybePair rules out a flow pair at the start of
// src that the grammar reads there without an error.
func missedPair(src string, m Mode) bool {
	for _, c := range []ctx{ctxFlowIn, ctxFlowKey} {
		p := newParser([]byte(src))
		p.mode = m
		if !p.maybePair(0) && p.readFlowPair(0, c) && len(p.t.errs) == 0 {
			return true
		}
	}
	return false
}

// pairPieces are the pieces of the keys that TestMaybePairMissesNoPair makes:
// every character that maybePair treats specially, and what makes them part of
// a scalar or of a property.
var pairPieces = []string{
	"a", "\u3042", " ", "'", "''", `"`, `\`, ",", "[", "]", "{", "}",
	":", "?", "!", "!<", ">", "&", "*", "#",
}

// maybePair must not miss a pair: whatever it rules out, the grammar must not
// read as one either. All short keys are compared, and longer ones at random
// (with a fixed seed).
func TestMaybePairMissesNoPair(t *testing.T) {
	missed := 0
	check := func(key string) {
		for _, m := range []Mode{ModeSpec, ModeGitHub} {
			if src := key + ": x"; missedPair(src, m) {
				if missed++; missed <= 20 {
					t.Errorf("mode %d: maybePair misses the pair %q", m, src)
				}
			}
		}
	}
	var all func(key string, n int)
	all = func(key string, n int) {
		check(key)
		if n == 0 {
			return
		}
		for _, s := range pairPieces {
			all(key+s, n-1)
		}
	}
	all("", 3)

	// Longer keys: random pieces in a frame that is often well formed.
	frames := []string{"%", "'%'", `"%"`, "[%]", "{%}", "['%']", `{"a":"%"}`, "{a: '%'}", "{'a':%}", "[a, %]", "!<%> a", "[!<%> a]", "&% a", "[&% '%']", "{? %}", "[%, '%']"}
	r := rand.New(rand.NewSource(1))
	for range 200000 {
		var b strings.Builder
		for _, f := range frames[r.Intn(len(frames))] {
			if f != '%' {
				b.WriteRune(f)
				continue
			}
			for range r.Intn(6) {
				b.WriteString(pairPieces[r.Intn(len(pairPieces))])
			}
		}
		check(b.String())
	}
	if missed > 20 {
		t.Errorf("%d pairs missed", missed)
	}
}

// Keys whose ':' a look-ahead that reads quotes, tags or ':' wrongly does not
// find. Each is one flow pair, in both modes.
func TestFlowPairKeys(t *testing.T) {
	for _, c := range []struct{ key, value string }{
		{"'it''s, ok'", "c"},
		{"'a'']'", "c"},
		{"{a: 'x'']'}", "y"},
		{"!<a,b> x", "y"},
		{"!<a]b> 'x'", "y"},
		// the value adjacent to a quoted or flow collection key ([149])
		{`{"a":"]"}`, "y"},
		{`{"a" :'],'}`, "y"},
		{`{[a]:"]"}`, "y"},
		{`{"a":&b "]"}`, "y"},
		// a '?' inside a plain scalar does not start a node
		{`a? "b`, "y"},
		// controls, read before
		{"what? it's", "y"},
		{"&\u3042 ']'", "y"},
		{"'its, ok'", "c"},
		{`"it's, ok"`, "c"},
	} {
		src := "[" + c.key + ": " + c.value + "]"
		for _, m := range []Mode{ModeSpec, ModeGitHub} {
			tr := ParseMode([]byte(src), m)
			if err := validate(tr); err != nil {
				t.Errorf("mode %d: %q: %v", m, src, err)
			}
			if errs := tr.Errors(); len(errs) > 0 {
				t.Errorf("mode %d: %q: errors %v", m, src, errs)
				continue
			}
			var pairs []string
			for i := range tr.nodes {
				n := Node{tr, int32(i)}
				if n.Kind() == NodeFlowPair && tr.nodes[tr.nodes[i].parent].kind == NodeFlowSequence {
					pairs = append(pairs, string(n.Bytes()))
				}
			}
			if want := c.key + ": " + c.value; len(pairs) != 1 || pairs[0] != want {
				t.Errorf("mode %d: %q: flow pairs %q, want %q", m, src, pairs, want)
			}
		}
	}
}

// FuzzMaybePair is TestMaybePairMissesNoPair on any input.
func FuzzMaybePair(f *testing.F) {
	for _, s := range []string{"'it''s, ok': c", "{a: 'x'']'}: y", "!<a,b> x: y", `{"a":"]"}: y`, `a? "b: y`, "[&a 'b', *a]: c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		for _, m := range []Mode{ModeSpec, ModeGitHub} {
			if missedPair(src, m) {
				t.Errorf("mode %d: maybePair misses the pair %q", m, src)
			}
		}
	})
}
