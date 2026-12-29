package taint

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// stepOutputOf reads a workflow whose step s runs run in the shell sh: the
// verdict of the output v that a later step reads.
func stepOutputOf(t *testing.T, sh, run string) string {
	t.Helper()
	src := `on: issues
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - id: s
        shell: ` + sh + `
        env:
          X: ${{ github.event.issue.title }}
          TOKEN_A: ${{ secrets.TOKEN_A }}
        run: |
          ` + strings.ReplaceAll(run, "\n", "\n          ") + `
      - run: echo "${{ steps.s.outputs.v }}"
`
	got := analyze(t, src, false)
	last, ok := strings.CutPrefix(got[len(got)-1], "run steps.s.outputs.v ")
	if !ok {
		t.Fatalf("%s: %v", run, got)
	}
	return last
}

const writeF = "\necho \"v=${F}\" >> \"$GITHUB_OUTPUT\""

// An output written through a variable that only literal text of the run
// reaches gives nothing, as the output written as literal text does.
func TestStepOutputFixedVariable(t *testing.T) {
	for _, run := range []string{
		`F="true"` + writeF,
		`F=` + writeF,
		"F=\"false\"\nif [ -n \"${TOKEN_A}\" ]; then F=\"true\"; fi" + writeF,
		"if [ -n \"$X\" ]; then F=a; elif [ -n \"$TOKEN_A\" ]; then F='b c'; else F=d; fi" + writeF,
		"F=false\n[ -n \"$X\" ] && F=true" + writeF,
		"F=false\nwhile [ -n \"$X\" ]; do F=true; break; done" + writeF,
		"export F=true" + writeF,
		"readonly F=true" + writeF,
		"A=x\nF=\"$A-1\"" + writeF,
		"F=a\nF+=b" + writeF,
		"F=\"$X\"\nF=true" + writeF,
		"F=true\n(F=\"$X\")" + writeF,
		"set_it() { F=true; }\nset_it" + writeF,
		"for F in a b; do\necho \"v=$F\" >> \"$GITHUB_OUTPUT\"\ndone",
		"F=true\necho \"v=$F\" | tee -a \"$GITHUB_OUTPUT\"",
		"F=true\nprintf 'v=%s\\n' \"$F\" >> \"$GITHUB_OUTPUT\"",
		"F=true\necho v=$F >> $GITHUB_OUTPUT",
		"F=true\necho \"v=${F:-false}\" >> \"$GITHUB_OUTPUT\"",
		"F=true\n{\necho \"v=$F\"\necho \"w=$F\"\n} >> \"$GITHUB_OUTPUT\"",
		"F=true\ncat <<EOF >> \"$GITHUB_OUTPUT\"\nv=$F\nEOF",
		"F=true\necho \"v=$F-${{ github.sha }}\" >> \"$GITHUB_OUTPUT\"",
		"F='[\"a\",\"b\"]'" + writeF,
		"F=true\nread -r G <<< \"$X\"" + writeF,
		"F=true\ncase \"$X\" in a) G=1;; esac" + writeF,
		"F=true\nexport G=\"$X\"" + writeF,
		"log() { echo \"$X\"; }\nF=true\n\"$cmd\" build" + writeF,
		"status=0\nmake test || status=$?\necho \"v=$status\" >> \"$GITHUB_OUTPUT\"",
		"make test; echo \"v=$?\" >> \"$GITHUB_OUTPUT\"",
		"make test; echo v=${?} >> $GITHUB_OUTPUT",
		"echo \"v=$#\" >> \"$GITHUB_OUTPUT\"",
		"echo \"v=${#}\" >> \"$GITHUB_OUTPUT\"",
		"echo \"v=$((1 + 2))\" >> \"$GITHUB_OUTPUT\"",
		"echo \"v=$((X + (1 * 2)))\" >> \"$GITHUB_OUTPUT\"",
		"cat <<EOF >> \"$GITHUB_OUTPUT\"\nv=$?-$((X + 1))\nEOF",
		"printf 'v=%s\\n' \"$?\" >> \"$GITHUB_OUTPUT\"",
		"F=$((1 + 2))" + writeF,
		"F=\"$X\"\nF=$((1 + 2))" + writeF,
		"F=$((X + 1))" + writeF,
		"F=$(( $(cat f) + 1 ))" + writeF,
		"F=0\nfor i in a b; do F=$((F + 1)); done" + writeF,
		"A=$?\nF=\"code $A\"" + writeF,
		"F=a\nF+=$?" + writeF,
		"F=1\necho \"v=${F:-$?}\" >> \"$GITHUB_OUTPUT\"",
	} {
		if got := stepOutputOf(t, "bash", run); got != "NotControlled" {
			t.Errorf("%s\n%s", run, got)
		}
	}
}

// A variable that another value may reach, or that the run may assign in a
// way that is not followed, keeps the output inconclusive.
func TestStepOutputVariableNotFixed(t *testing.T) {
	for _, run := range []string{
		`F="$X"` + writeF,
		`F="$(cat f)"` + writeF,
		"F=`cat f`" + writeF,
		`F="${{ github.event.issue.title }}"` + writeF,
		"if [ -n \"$TOKEN_A\" ]; then F=true; fi" + writeF, // env, or an earlier step, may give F
		"F=true\nif [ -n \"$TOKEN_A\" ]; then F=\"$X\"; fi" + writeF,
		"F=true\n[ -n \"$TOKEN_A\" ] || F=$X" + writeF,
		"A=\"$X\"\nF=\"a$A\"" + writeF,
		"F=a\nF+=\"$X\"" + writeF,
		"F+=a" + writeF,
		"F=\"$F\"" + writeF,
		"F=\"${G:-$X}\"" + writeF,
		"F=\necho \"v=${F:-$X}\" >> \"$GITHUB_OUTPUT\"",
		"F=X\necho \"v=${!F}\" >> \"$GITHUB_OUTPUT\"",
		"F=true\necho \"v=$F$X\" >> \"$GITHUB_OUTPUT\"",
		"F=true\necho \"v=$F\" >> \"$GITHUB_OUTPUT\"\necho \"v=$X\" >> \"$GITHUB_OUTPUT\"",
		"F=true\nset_it() { F=\"$X\"; }\nset_it" + writeF,
		"F=true\nout() { echo \"v=$F\" >> \"$GITHUB_OUTPUT\"; }\nF=\"$X\"\n\"$run\"",
		"for F in \"$X\"; do" + writeF + "\ndone",
		"for F in *; do" + writeF + "\ndone",
		"F='*'\necho v=$F >> $GITHUB_OUTPUT",
		"F=\"a\nb\"" + writeF,
		"F=$'a\\nb'" + writeF,
		"F=(true)" + writeF,
		"F=true\nread -r F <<< \"$X\"" + writeF,
		"F=true\nread -rdn F <<< \"$X\"" + writeF,
		"F=true\nn=F\nread -r \"$n\" <<< \"$X\"" + writeF,
		"F=true\ncommand -p read -r F <<< \"$X\"" + writeF,
		"F=true\nmapfile -t F <<< \"$X\"" + writeF,
		"F=true\nprintf -v F %s \"$X\"" + writeF,
		"F=true\nprintf -vF %s \"$X\"" + writeF,
		"F=true\nprintf -v \"$n\" %s \"$X\"" + writeF,
		"F=true\nexport \"$X\"" + writeF,
		"F=true\ndeclare -n r=F\nr=\"$X\"" + writeF,
		"F=true\neval \"F=\\$X\"" + writeF,
		"F=true\nsource ./f" + writeF,
		"F=true\n. ./f" + writeF,
		"F=true\ntrap 'F=$X' DEBUG" + writeF,
		"F=true\n: \"${!n:=$X}\"" + writeF,
		"F=true\ncase \"$X\" in a) F=\"$X\";; esac" + writeF,
		"F=true\ncase \"$X\" in a) . ./f;; esac" + writeF,
		"F=true\nset_it() { F=\"$X\"; }\ncase \"$X\" in a) set_it;; esac" + writeF,
		// a command whose name is not literal may be a function of the run
		"F=true\nset_it() { F=\"$X\"; }\nc=set_it\n$c" + writeF,
		"F=true\nset_it() { F=\"$X\"; }\nk=it\n\"set_$k\"" + writeF,
		"F=true\nset_it() { F=\"$X\"; }\nif \"$c\"; then :; fi" + writeF,
		"F=true\nset_it() { F=\"$X\"; }\nrun() { \"$@\"; }\nrun set_it" + writeF,
		"F=true\nset_it() { F=\"$X\"; }\n${{ matrix.f }}" + writeF,
		"F=true\n${{ matrix.f }} F <<< \"$X\"" + writeF,
		"F=true\nexport ${{ matrix.f }}" + writeF,
		"F=true\nprintf ${{ matrix.f }} %s \"$X\"" + writeF,
		"F=true\nset_it() { read -r F; }\n\"$c\"" + writeF,
		"F=true\nout() { echo \"v=$F\" >> \"$GITHUB_OUTPUT\"; }\nout\nF=\"$X\"\n\"$c\"",
		"PWD=a\ncd \"$X\"\necho \"v=$PWD\" >> \"$GITHUB_OUTPUT\"",
		"status=0\nmake test || status=$?\nstatus=$(cat f)\necho \"v=$status\" >> \"$GITHUB_OUTPUT\"",
		"if [ -n \"$TOKEN_A\" ]; then status=$?; fi\necho \"v=${status:-0}\" >> \"$GITHUB_OUTPUT\"",
		"echo \"v=$?$X\" >> \"$GITHUB_OUTPUT\"",
		"echo \"v=$1\" >> \"$GITHUB_OUTPUT\"",
		"echo \"v=$((${{ github.event.issue.title }}))\" >> \"$GITHUB_OUTPUT\"",
		"F=$((${{ github.event.issue.title }}))" + writeF,
		"echo \"v=$((cat f) | (cat))\" >> \"$GITHUB_OUTPUT\"", // a $( ) of subshells
		"F=$((cat f) | (cat))" + writeF,
		// bash goes on after a $(( )) it cannot evaluate, and F keeps its value
		"F=\"$X\"\nF=$((X + 1))" + writeF,
		"F=\"$X\"\nF=\"${G:-$((X + 1))}\"" + writeF,
		"X=$((X + 1))\necho \"v=$X\" >> \"$GITHUB_OUTPUT\"",
	} {
		if got := stepOutputOf(t, "bash", run); got != "Inconclusive step-output-run" {
			t.Errorf("%s\n%s", run, got)
		}
	}
	// dash keeps an assignment before a special builtin
	if got := stepOutputOf(t, "sh", "F=true\nF=\"$X\" export G\nprintf 'v=%s\\n' \"$F\" >> \"$GITHUB_OUTPUT\""); got != "Inconclusive step-output-run" {
		t.Errorf("sh: %s", got)
	}
}

// A variable that a step before gives a value keeps it when bash cannot
// evaluate the $(( )) that assigns it.
func TestStepOutputNumberAfterEnvironmentFile(t *testing.T) {
	for write, want := range map[string]string{
		`echo "F=$X" >> "$GITHUB_ENV"`: "Inconclusive step-output-run",
		`cat f >> "$GITHUB_ENV"`:       "Inconclusive step-output-run",
		`echo "G=$X" >> "$GITHUB_ENV"`: "NotControlled",
	} {
		check(t, `on: issues
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: `+write+`
      - id: s
        run: |
          F=$((N + 1))
          echo "v=$F" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.s.outputs.v }}"
`, false, "run steps.s.outputs.v "+want)
	}
}

// The output of a job whose step writes it through such a variable is
// decided too.
func TestJobOutputFixedVariable(t *testing.T) {
	for value, want := range map[string]string{"true": "NotControlled", "$?": "NotControlled", "$((X + 1))": "NotControlled", "$X": "Inconclusive job-output"} {
		check(t, `on: issues
jobs:
  a:
    runs-on: ubuntu-latest
    outputs:
      v: ${{ steps.s.outputs.v }}
    steps:
      - id: s
        run: |
          F="`+value+`"
          echo "v=$F" >> "$GITHUB_OUTPUT"
  b:
    needs: a
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ needs.a.outputs.v }}"
`, false, "run needs.a.outputs.v "+want)
	}
}

// A chain of variables that each read the one before twice, on two paths,
// is read once per assignment.
func TestStepOutputFixedVariableChain(t *testing.T) {
	var b strings.Builder
	b.WriteString("V0=a\n")
	for i := 1; i <= 400; i++ {
		fmt.Fprintf(&b, "if [ -n \"$X\" ]; then V%d=\"$V%d$V%d\"; else V%d=\"$V%d\"; fi\n", i, i-1, i-1, i, i-1)
	}
	b.WriteString("echo \"v=$V400\" >> \"$GITHUB_OUTPUT\"")
	start := time.Now()
	if got := stepOutputOf(t, "bash", b.String()); got != "NotControlled" {
		t.Error(got)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %v", d)
	}
}
