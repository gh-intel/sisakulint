package shell

import "testing"

// TestCaseArms: the commands of the arms, with the positions of the script.
func TestCaseArms(t *testing.T) {
	for _, c := range []struct {
		script string
		want   string // the arms, each ended by /; "not read" for false
	}{
		{"x; case \"$T\" in a) echo 1; echo 2 ;; esac >f", "echo 1,echo 2,/"},
		{"case $T\n\nin\n (a|\"b c\") echo 1 ;;&\n # c)\n *)\n ;& d) echo 2\nesac", "echo 1,//echo 2,/"},
		{"case a in\nesac", ""},
		{"case a in b) case c in d) echo 1 ;; esac ;; e) echo 2;; esac", "case c in d) echo 1 ;; esac,/echo 2,/"},
		{"case a in b) cat <<E\n$x ;;\nE\n;; c) echo 2;; esac", "cat <<E,/echo 2,/"},
		{"case a in b) if x; ;; esac", "not read"},
		{"case a b in c) x ;; esac", "not read"},
	} {
		sc := Parse(c.script)
		var arms [][]Command
		ok := false
		for _, x := range sc.List {
			if x, is := x.(*Compound); is {
				arms, ok = CaseArms(c.script, x)
			}
		}
		got := ""
		for _, a := range arms {
			for _, x := range a {
				got += c.script[x.Span().Start:x.Span().End] + ","
			}
			got += "/"
		}
		if !ok {
			got = "not read"
		}
		if got != c.want {
			t.Errorf("%q: arms %q, want %q", c.script, got, c.want)
		}
	}
}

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
