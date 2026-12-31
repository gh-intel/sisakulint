package shell

import (
	"strings"
	"testing"
	"time"
)

// TestWritesCaseArms: what the echo and the printf of the arms of a case
// write goes where the standard output of the case points: its redirect,
// that of a command around it, the pipe to a tee, or the log. A case with
// anything else in an arm is one command not known.
func TestWritesCaseArms(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{`case "$S" in *) echo "v=$T" ;; esac | tee -a "$OUT"`, `"v=" $T "\n"`},
		{`{ case "$S" in *) echo "v=$T" ;; esac; } >> "$OUT"`, `T "v=" $T "\n"`},
		{`case "$S" in a) echo "a=$A" ;; b) printf 'b=%s\n' "$B" ;; esac >> "$OUT"`, `T "a=" $A "\n" "b=" $B "\n"`},
		{`case "$S" in a) echo "v=xxx" ;; esac >> "$OUT"`, `T "v=" H "\n"`},
		{`case "$S" in a) echo "a=$A" ;& b) ;; (c|d) echo c=1; esac >> "$OUT"`, `T "a=" $A "\n" "c=1" "\n"`},
		{`case "$S" in a) case "$A" in b) echo "b=$B" ;; esac ;; esac >> "$OUT"`, `T "b=" $B "\n"`},
		{`case "$(id)" in a) echo "a=$A" ;; esac >> "$OUT"`, `T "a=" $A "\n"`}, // the subject is in the tree
		{`case "$S" in a) ;; esac >> "$OUT"`, `T`},
		{`case "$S" in a) echo "a=$A" ;; esac > /dev/null | tee -a "$OUT"`, ``},
		// an arm the writer does not read: the case is a command not known
		{`case "$S" in a) echo "a=$A"; date ;; esac >> "$OUT"`, `T !case`},
		{`case "$S" in a) echo "a=$A" >&2 ;; esac >> "$OUT"`, `T !case`},
		{`case "$S" in a) X=1 echo "a=$A" ;; esac >> "$OUT"`, `T !case`},
		{`case "$S" in a) echo "a=$(id)" ;; esac >> "$OUT"`, `T !case`},
		{"case \"$S\" in a) echo \"a=`id`\" ;; esac >> \"$OUT\"", `T !case`},
		{`case "$S" in a) echo "a=$A" | cat ;; esac >> "$OUT"`, `T !case`},
		{`case "$S" in a) true && echo "a=$A" ;; esac >> "$OUT"`, `T !case`},
		{`case "$S" in a) echo -e "a=$A" ;; esac >> "$OUT"`, `T !case`},
		{`case "$S" in a) case x in x) echo "a=$A" ;; esac >&2 ;; esac >> "$OUT"`, `T !case`},
		{`echo() { :; }; case "$S" in a) echo "a=$A" ;; esac >> "$OUT"`, `T !case`},
		{`case "$S" in a) echo "a=$A" ;; esac | tr a b | tee -a "$OUT"`, `!case`},
		{`case "$S" in a) echo "a=$A"; date ;; esac | tee -a "$OUT"`, `!case`},
		// a write of an arm is not in the tree (the undetected form case-arm)
		{`case "$S" in a) echo "a=$A" >> "$OUT" ;; esac`, ``},
	} {
		if got := dumpWrites(c.src, WriteOptions{}); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.src, got, c.want)
		}
	}
	for _, c := range []struct{ src, want string }{
		{`case "$S" in *) echo "::set-output name=v::$T" ;; esac`, `L "::set-output name=v::" $T "\n"`},
		{`case "$S" in a) echo "$A" ;; b) case x in x) printf '%s' "$B" ;; esac ;; esac`, `L $A "\n" | L $B`},
		{`if true; then case "$S" in a) echo "$A" ;; esac; fi`, `L !true | L $A "\n"`},
		{`case "$S" in a) echo "$A" ;; esac > /dev/null`, ``},
		{`case "$S" in a) echo "$A" ;; esac | cat > /dev/null`, ``},
		{`x=$(case "$S" in a) echo "$A" ;; esac)`, ``},
		{`case "$S" in a) echo "$A"; date ;; esac`, ``},
		{`case "$S" in a) echo "$A" >&2 ;; esac`, ``},
	} {
		if got := dumpLog(c.src); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.src, got, c.want)
		}
	}
}

// TestWritesCasesRead: WriteOptions.CasesRead gets the cases of the tree
// whose arms the writer read, and no other.
func TestWritesCasesRead(t *testing.T) {
	for _, c := range []struct {
		src  string
		want int
	}{
		{`case "$S" in a) echo "a=$A" ;; esac >> "$OUT"`, 1},
		{`case "$S" in a) echo "a=$A" ;; esac; case "$S" in a) date ;; esac`, 1},
		{`case "$S" in a) echo "a=$A" >> "$OUT" ;; esac`, 0},
		{`case "$S" in a) case x in x) echo 1 ;; esac ;; esac`, 1},
	} {
		read := map[*Compound]bool{}
		Writes(c.src, Parse(c.src), WriteOptions{Target: isOut, CasesRead: read})
		if len(read) != c.want {
			t.Errorf("%s: %d cases read, want %d", c.src, len(read), c.want)
		}
	}
}

// nestedCases is n cases, each in the arm of the one before, whose
// innermost arm prints $T.
func nestedCases(n int) string {
	return strings.Repeat(`case "$S" in *) `, n) + `echo "v=$T" ` + strings.Repeat(`;; esac `, n)
}

// TestWritesCaseDepth: cases in the arms of cases are read down to
// maxCaseDepth; a case deeper is one command not known, and a script of
// many nested cases is read in time that does not grow with each level
// read again.
func TestWritesCaseDepth(t *testing.T) {
	for _, c := range []struct {
		n    int
		want string
	}{
		{1, `T "v=" $T "\n"`},
		{maxCaseDepth, `T "v=" $T "\n"`},
		{maxCaseDepth + 1, `T !case`},
		{4 * maxCaseDepth, `T !case`},
	} {
		src := nestedCases(c.n) + `>> "$OUT"`
		if got := dumpWrites(src, WriteOptions{}); got != c.want {
			t.Errorf("%d cases:\n got %s\nwant %s", c.n, got, c.want)
		}
	}
	if got, want := dumpLog(nestedCases(maxCaseDepth)), `L "v=" $T "\n"`; got != want {
		t.Errorf("log at the limit:\n got %s\nwant %s", got, want)
	}
	if got := dumpLog(nestedCases(maxCaseDepth + 1)); got != "" {
		t.Errorf("log past the limit: got %s", got)
	}
	// many cases side by side and deep: each is read to the limit and no
	// further
	src := strings.Repeat(nestedCases(2000)+"\n", 20) + nestedCases(2) + `>> "$OUT"`
	done := make(chan string, 1)
	go func() { done <- dumpWrites(src, WriteOptions{Log: true}) }()
	select {
	case got := <-done:
		if want := `T "v=" $T "\n"`; got != want {
			t.Errorf("deep cases:\n got %s\nwant %s", got, want)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("deep cases: Writes did not end")
	}
}
