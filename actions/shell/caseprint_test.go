package shell

import (
	"fmt"
	"strings"
	"testing"
)

// TestCaseLog: the echo and printf in the arms of a case that write to the
// log are marked InCase; what other commands print is not read.
func TestCaseLog(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{`case $x in a) echo "$A" ;; *) printf '%s\n' "$B" >&2 ;; esac`, "$A $B"},
		{`f() { case $x in a) echo "$A" ;; esac; }; f`, "$A"},
		{`f() { case $x in a) echo "$A" ;; esac; }`, ""},
		{`case $x in a) echo "$A" ;; esac > /dev/null`, ""},
		{`case $x in a) echo "$A" > f ;; esac`, ""},
		{`case $x in a) cat <<< "$A" ;; esac`, ""},
		{`case $x in a) A=1; echo "$A" ;; esac`, ""},
		{`case $x in a) echo "$A"; A=1 ;; esac`, "$A"},
		{`echo() { :; }; case $x in a) echo "$A"; printf '%s\n' "$B" ;; esac`, "$B"},
		{`case "$A" in a|b) echo "$A" ;; *) echo "$A" ;; esac`, "$A"},
	} {
		var got []string
		for _, w := range Writes(c.src, Parse(c.src), WriteOptions{Target: isOut, Log: true}) {
			for _, o := range w.Out {
				if w.InCase && o.Kind == OutParam {
					got = append(got, "$"+o.Part.Name.String())
				}
			}
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.src, s, c.want)
		}
	}
}

// TestCaseManyPrints: a case of many arms is read in one scan for each
// variable.
func TestCaseManyPrints(t *testing.T) {
	var b strings.Builder
	b.WriteString("case $x in\n")
	const n = 20000
	for i := range n {
		fmt.Fprintf(&b, "a%d) echo \"v=$A\" ;;\n", i)
	}
	b.WriteString("esac >> \"$OUT\"\n")
	src := b.String()
	ws := Writes(src, Parse(src), WriteOptions{Target: isOut})
	if len(ws) != 1 || len(ws[0].Out) != 3*n {
		t.Fatalf("got %d writes", len(ws))
	}
}
