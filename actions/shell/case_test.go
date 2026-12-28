package shell

import "testing"

// TestCaseSubject: the subject of a case is the word before in; nothing
// else of the inside of case is in the tree.
func TestCaseSubject(t *testing.T) {
	for _, c := range []struct{ script, want string }{
		{`case "$T" in a) echo ;; esac`, `"$T"`},
		{"case $T\n\nin a) echo ;; esac", `$T`},
		{`case in in in) echo ;; esac`, `in`},
		{`case "a $(b "c") d" in *) case $x in *) ;; esac ;; esac`, `"a $(b "c") d"`},
	} {
		sc := Parse(c.script)
		if !sc.Complete || len(sc.List) != 1 {
			t.Errorf("%q: not read", c.script)
			continue
		}
		x, ok := sc.List[0].(*Compound)
		if !ok || x.Kind != CompoundCase || x.Subject == nil {
			t.Errorf("%q: no subject", c.script)
			continue
		}
		if got := c.script[x.Subject.Span.Start:x.Subject.Span.End]; got != c.want {
			t.Errorf("%q: subject %q, want %q", c.script, got, c.want)
		}
		if len(x.Body) != 0 {
			t.Errorf("%q: a body", c.script)
		}
	}
}
