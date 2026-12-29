package shell

import (
	"strings"
	"testing"
)

// TestLineGuard reads whether $T holds no line break at the last command of
// each script, which writes it.
func TestLineGuard(t *testing.T) {
	const w = "\necho \"t=$T\" >> \"$GITHUB_OUTPUT\""
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"if ! [[ \"$T\" =~ ^[1-9][0-9]*$ ]]; then\n  echo bad >&2\n  exit 1\nfi" + w, true},
		{"if ! [[ $T =~ ^[1-9][0-9]*$ ]]; then exit; fi" + w, true},
		{"[[ \"${T}\" =~ ^([0-9]+|x[a-f0-9]{2})$ ]] || exit 1" + w, true},
		{"[[ $T =~ ^[[:alnum:]_\\-]+$ ]] || { echo bad; exit 2; }" + w, true},
		{"[[ $T =~ ^v[0-9]+\\.[0-9]+$ ]] || exit 1\necho \"$T\"; echo \"${T}\"" + w, true},
		// ! inside [[ ]], and && exit
		{"if [[ ! \"$T\" =~ ^[1-9][0-9]*$ ]]; then\n  exit 1\nfi" + w, true},
		{"[[ ! $T =~ ^[0-9]+$ ]] && exit 1" + w, true},
		{"[[ ! $T =~ ^[0-9]+$ ]] && { echo bad; exit 1; }" + w, true},
		{"[[ ! ! $T =~ ^[0-9]+$ ]] || exit 1" + w, true},
		{"if ! [[ ! $T =~ ^[0-9]+$ ]]; then exit 1; fi" + w, false},
		{"[[ ! $T =~ ^[0-9]+$ ]] || exit 1" + w, false},
		{"if [[ ! $T =~ ^[0-9]+$ && -n $X ]]; then exit 1; fi" + w, false},
		{"if [[ ! $T =~ ^[0-9]+ ]]; then exit 1; fi" + w, false},
		{"if [[ ! $T =~ [0-9]+$ ]]; then exit 1; fi" + w, false},
		{"if [[ ! $T =~ ^[0-9]+$ ]]; then echo bad; fi" + w, false},
		{"if [[ ! $T =~ ^[0-9]+$ ]]; then exit 1; fi\nT=$X" + w, false},
		{"[[ ! $T =~ ^[0-9]+$ ]] && exit 1 &" + w, false},
		// near misses
		{"if [[ \"$T\" =~ ^[1-9][0-9]*$ ]]; then exit 1; fi" + w, false},     // not negated
		{"if ! ! [[ \"$T\" =~ ^[1-9][0-9]*$ ]]; then exit 1; fi" + w, false}, // negated twice
		{"! [[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false},
		{"[[ $T =~ ^[0-9]+$ ]] && exit 1" + w, false},
		{"if ! [[ $T =~ ^[0-9]+$ ]]; then echo bad; fi" + w, false},                             // no exit
		{"if ! [[ $T =~ ^[0-9]+$ ]]; then exit 1; else :; fi" + w, false},                       // an else
		{"if ! [[ $T =~ ^[0-9]+$ ]]; then (exit 1); fi" + w, false},                             // exit in a subshell
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1 &" + w, false},                                         // in the background
		{"[[ $T =~ ^[0-9]+ ]] || exit 1" + w, false},                                            // not anchored at the end
		{"[[ $T =~ [0-9]+$ ]] || exit 1" + w, false},                                            // not anchored at the start
		{"[[ $T =~ ^a|b$ ]] || exit 1" + w, false},                                              // | outside a group
		{"[[ $T =~ ^.+$ ]] || exit 1" + w, false},                                               // . matches a line break
		{"[[ $T =~ ^[^x]+$ ]] || exit 1" + w, false},                                            // negated bracket
		{"[[ $T =~ ^[[:space:]a]+$ ]] || exit 1" + w, false},                                    // [[:space:]]
		{"[[ $T =~ ^\\s+$ ]] || exit 1" + w, false},                                             // \s
		{"[[ $T =~ ^[0-9]+\\$ ]] || exit 1" + w, false},                                         // the $ escaped
		{"[[ $T =~ \"^[0-9]+$\" ]] || exit 1" + w, false},                                       // quoted: matched as a string
		{"[[ $T =~ $re ]] || exit 1" + w, false},                                                // not written out
		{"[[ $T =~ ^[0-9]+$ && -n $U ]] || exit 1" + w, false},                                  // not alone
		{"[[ $U =~ ^[0-9]+$ ]] || exit 1" + w, false},                                           // another variable
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\nT=$'1\\nX=1'" + w, false},                             // set again
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\nread -r T < f" + w, false},                            // read again
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\neval \"$C\"" + w, false},                              // eval
		{"f() { T=$'\\n'; }\n[[ $T =~ ^[0-9]+$ ]] || exit 1\nf" + w, false},                     // a function sets it
		{"trap 'T=x' DEBUG\n[[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false},                         // a trap
		{"exit() { :; }\nif ! [[ $T =~ ^[0-9]+$ ]]; then\nexit 1\nfi" + w, false},               // exit a function
		{"function exit { :; }\n[[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false},                     // exit a function
		{"shopt -s expand_aliases\nalias exit=true\n[[ $T =~ ^[0-9]+$ ]] || exit 1" + w, false}, // an alias
		{"[[ $T =~ ^[0-9]+$ ]] || exit 1\necho \"t=${T:-$'\\n'}\" >> \"$GITHUB_OUTPUT\"", false},
	} {
		s := Parse(tc.script)
		gs := LineGuards(tc.script, s.List)
		name, _ := NameOf("T")
		if got := LineGuardHolds(gs, name, s.List[len(s.List)-1].Span(), nil); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.script, got, tc.want)
		}
	}
}

// TestLineGuardBranch reads whether $T holds no line break at the command W
// of each script, in a branch or after one.
func TestLineGuardBranch(t *testing.T) {
	const m = "if [[ \"$T\" =~ ^[1-9][0-9]*$ ]]; then "
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{m + "W; fi", true},
		{m + "echo; W; else exit 1; fi", true},
		{m + "W; elif [[ $T == x ]]; then exit 1; fi", true},
		{m + "if true; then W; fi; fi", true},
		{"if ! [[ ! $T =~ ^[0-9]+$ ]]; then W; fi", true},
		{m + "W; fi\nT=$X", true},
		{"if ! [[ $T =~ ^[0-9]+$ ]]; then W; fi", false},
		{"if [[ ! $T =~ ^[0-9]+$ ]]; then W; fi", false},
		{m + ":; else W; fi", false},
		{m + ":; elif true; then W; fi", false},
		{m + ":; fi\nW", false},
		{m + "exit 1; fi\nW", false},
		{m + "T=$X; W; fi", false},
		{m + "read -r T; W; fi", false},
		{m + "while :; do W; T=$X; done; fi", false},
		{m + "eval \"$C\"; W; fi", false},
		{"f() { T=$X; }\n" + m + "f; W; fi", false},
		{"if [[ $T =~ ^[0-9]+$ || -n $X ]]; then W; fi", false},
		{"if [[ $T =~ ^[0-9]+ ]]; then W; fi", false},
		{"if [[ $T =~ ^[0-9]+$ ]] || true; then W; fi", false},
		{"if true; [[ $T =~ ^[0-9]+$ ]]; then W; fi", false},
		{"if [[ $U =~ ^[0-9]+$ ]]; then W; fi", false},
		{"while [[ $T =~ ^[0-9]+$ ]]; do W; done", false},
	} {
		s := Parse(tc.script)
		name, _ := NameOf("T")
		at := strings.Index(tc.script, "W")
		if got := LineGuardHolds(LineGuards(tc.script, s.List), name, Span{at, at + 1}, nil); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.script, got, tc.want)
		}
	}
}

// TestRegexCommandFree reads regular expressions of which regexLineFree is
// true.
func TestRegexCommandFree(t *testing.T) {
	for re, want := range map[string]bool{
		"^[1-9][0-9]*$":          true,
		"^v[0-9]+\\.[a-z_-]{2}$": true,
		"^([[:alnum:]_.-]+|x)$":  true,
		"^[a-zA-Z0-9#-]+$":       true,
		"^[a-z:]+$":              false,
		"^a:b$":                  false,
		"^a\\:b$":                false,
		"^\\[a\\]$":              false,
		"^a\\\\b$":               false,
		"^[a\\]+$":               false,
		"^[[:print:]]+$":         false,
		"^[[:punct:]a]+$":        false,
		"^[[:graph:]]+$":         false,
		"^[!-~]+$":               false,
		"^[A-z]+$":               false,
		"^[0-z]+$":               false,
	} {
		if !regexLineFree(re) {
			t.Errorf("%q: not line free", re)
		}
		if got := regexCommandFree(re); got != want {
			t.Errorf("%q: %v, want %v", re, got, want)
		}
	}
}

// TestRegexLineFree reads regular expressions alone.
func TestRegexLineFree(t *testing.T) {
	for re, want := range map[string]bool{
		"^[1-9][0-9]*$":       true,
		"^[a-z]{1,3}-?[0-9]$": true,
		"^(a|b)+$":            true,
		"^[[:digit:]]+$":      true,
		"^a\\.b$":             true,
		"^$":                  true,
		"^a$|^b$":             false,
		"^(a$":                false,
		"^a)$":                false,
		"^[]a]$":              false,
		"^[a$":                false,
		"^[[:cntrl:]]$":       false,
		"^a\\nb$":             false,
		"^a b$":               false,
		"^a\\\\$":             true, // a backslash, then the end
		"^a\\$":               false,
	} {
		if got := regexLineFree(re); got != want {
			t.Errorf("%q: %v, want %v", re, got, want)
		}
	}
}

// TestRegexDigits reads regular expressions of which regexLineFree is true.
func TestRegexDigits(t *testing.T) {
	for re, want := range map[string]bool{
		"^[1-9][0-9]*$":         true,
		"^[[:digit:]]+$":        true,
		"^(0|[1-9][0-9]{0,8})$": true,
		"^[0-9]{2,}$":           true,
		"^[0-9a]+$":             false,
		"^[0-9-]+$":             false,
		"^[0-9.]+$":             false,
		"^v[0-9]+$":             false,
		"^-?[0-9]+$":            false,
		"^[0-9]+\\.[0-9]$":      false,
		"^*[0-9]$":              false,
		"^(+)$":                 false,
		"^{1}$":                 false,
		"^[0-9]{,$":             false,
		"^[0-9]{a}$":            false,
		"^[0-z]$":               false,
		"^[[:alnum:]]$":         false,
	} {
		if !regexLineFree(re) {
			t.Errorf("%q: not line free", re)
		}
		if got := regexDigits(re); got != want {
			t.Errorf("%q: %v, want %v", re, got, want)
		}
	}
}
