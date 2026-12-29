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

// The output of a job whose step writes it through such a variable is
// decided too.
func TestJobOutputFixedVariable(t *testing.T) {
	for value, want := range map[string]string{"true": "NotControlled", "$X": "Inconclusive job-output"} {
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

// An output that is a number the shell makes, or digits that the script has
// checked, gives nothing whatever an attacker writes.
func TestStepOutputNumber(t *testing.T) {
	const writeX = "\necho \"v=$X\" >> \"$GITHUB_OUTPUT\""
	for run, want := range map[string]string{
		"F=0\nmake test || F=$?" + writeF:                                       "NotControlled",
		"make test\necho \"v=$?\" >> \"$GITHUB_OUTPUT\"":                        "NotControlled",
		"make test\necho v=$? >> $GITHUB_OUTPUT":                                "NotControlled",
		"echo \"v=$#\" >> \"$GITHUB_OUTPUT\"":                                   "NotControlled",
		"echo \"v=$((1 + 2))\" >> \"$GITHUB_OUTPUT\"":                           "NotControlled",
		"echo \"v=n$(( ${#X} * 2 ))\" >> \"$GITHUB_OUTPUT\"":                    "NotControlled",
		"echo \"v=${#X}\" >> \"$GITHUB_OUTPUT\"":                                "NotControlled",
		"F=$((1 + 2))" + writeF:                                                 "NotControlled",
		"F=1\nF=$((F + 1))" + writeF:                                            "NotControlled",
		"make test\nS=$?\nF=\"code $S\"" + writeF:                               "NotControlled",
		"[[ \"$X\" =~ ^[1-9][0-9]*$ ]] || exit 1" + writeX:                      "NotControlled",
		"if [[ \"$X\" =~ ^[0-9]+$ ]]; then" + writeX + "\nfi":                   "NotControlled",
		"[[ ! $X =~ ^[0-9]+$ ]] && exit 1\nF=$X" + writeF:                       "NotControlled",
		"F=0\nmake test || F=$(cat f)" + writeF:                                 "Inconclusive step-output-run",
		"if make test; then F=$?; fi\necho \"v=${F:-0}\" >> \"$GITHUB_OUTPUT\"": "Inconclusive step-output-run",
		"F=$?\nF+=$X" + writeF:                                                  "Inconclusive step-output-run",
		"F=$((1 + 2))$X" + writeF:                                               "Inconclusive step-output-run",
		"F=$(( ${{ matrix.f }} ))" + writeF:                                     "Inconclusive step-output-run",
		"F=\"$1\"" + writeF:                                                     "Inconclusive step-output-run",
		"F=\"$*\"" + writeF:                                                     "Inconclusive step-output-run",
		"echo \"v=${?:+$X}\" >> \"$GITHUB_OUTPUT\"":                             "Inconclusive step-output-run",
		"[[ $X =~ ^[0-9]+ ]] || exit 1" + writeX:                                "Inconclusive step-output-run",
		"[[ $X =~ ^[a-z0-9]+$ ]] || exit 1" + writeX:                            "Inconclusive step-output-run",
		"[[ $X =~ ^[0-9]+$ ]]" + writeX:                                         "Inconclusive step-output-run",
		"[[ $X =~ ^[0-9]+$ ]] || exit 1\nX=$(cat f)" + writeX:                   "Inconclusive step-output-run",
		"out() {" + writeX + "\n}\nout\n[[ $X =~ ^[0-9]+$ ]] || exit 1":         "Inconclusive step-output-run",
	} {
		if got := stepOutputOf(t, "bash", run); got != want {
			t.Errorf("%s\n%s, want %s", run, got, want)
		}
	}
}
