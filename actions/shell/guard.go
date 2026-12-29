package shell

import (
	"sort"
	"strings"
)

// LineGuard is a command of a script's list that tests that a variable
// holds no line break before other commands run, with [[ $V =~ P ]] alone
// in its [[ ]], where P is a regular expression written out that bash
// matches against the whole value, from ^ to $, and that admits no line
// break. bash's =~ is regcomp's extended syntax without REG_NEWLINE, where
// ^ and $ match only at the ends of the whole string: for V=$'1\nX=1',
// [[ $V =~ ^[1-9][0-9]*$ ]] is false (bash 5). A ! may stand before the [[
// or right after it. Two forms are read:
//
//   - the script ends unless the value matches: an if with no elif and no
//     else whose condition is true for a value that does not match and whose
//     commands after then end with exit, [[ $V =~ P ]] || exit, or
//     [[ ! $V =~ P ]] && exit (or { ...; exit; } for the exit). The commands
//     of the list after it are guarded.
//   - an if runs a branch only for a value that matches: the commands after
//     then of if [[ $V =~ P ]], and what follows the first branch of
//     if [[ ! $V =~ P ]] (elif and else). The commands of that branch are
//     guarded, and not those after the fi.
//
// The guard holds up to Until, where the script may assign the variable
// again (LineGuardHolds).
type LineGuard struct {
	Name  VarName
	Until int       // where the script may set the variable again after the test: a word that names it, eval, source or .
	held  []Command // the commands that run only after the value matched, in order
}

// LineGuards are the guards among the commands of list, a script's list.
// bash is whether bash runs the script: a shell without [[ (dash) gives the
// status 127 for it, which a ! before the [[ turns into the same answer as
// no match, but a ! after the [[ does not, so such a guard is none there.
// A guard whose variable a function or a trap may set is none: the call or
// the trap may run after it. A script that defines a function exit, or
// names alias anywhere (alias exit=true with expand_aliases), has none
// either: exit in the guard may not end the script.
func LineGuards(script string, list []Command, bash bool) []LineGuard {
	var out []LineGuard
	var funcs []Span
	exitDef := false
	Walk(script, list, Enclosing{}, Visitor{Command: func(c Command, _ Enclosing) bool {
		if f, ok := c.(*FuncDef); ok {
			funcs = append(funcs, f.Span())
			if n, ok := Literal(script, f.Name); !ok || n == "exit" {
				exitDef = true
			}
		}
		return true
	}})
	trap := len(bareWords(script, "trap", 0)) > 0 || len(bareWords(script, "alias", 0)) > 0 || exitDef
	for i, c := range list {
		g, from, ok := guardOf(script, c, bash)
		if !ok || trap {
			continue
		}
		if g.held == nil {
			g.held = list[i+1:]
		}
		g.Until = len(script)
		for _, at := range bareWords(script, g.Name.String(), 0) {
			for _, f := range funcs {
				if at >= f.Start && at < f.End {
					g.Until = from // a function may set it wherever it is called
				}
			}
			if at >= from && at < g.Until {
				g.Until = at
			}
		}
		for _, w := range []string{"eval", "source", "."} {
			if at := bareWords(script, w, from); len(at) > 0 && at[0] < g.Until {
				g.Until = at[0]
			}
		}
		out = append(out, g)
	}
	return out
}

// LineGuardHolds is whether the variable name holds no line break where
// the command at runs, which is in the script's list or in the commands of
// it, and not in a function: a guard of name holds a command that has at in
// it, and nothing may set name again from the guard to the end of that
// command.
func LineGuardHolds(guards []LineGuard, name VarName, at Command) bool {
	sp := at.Span()
	for _, g := range guards {
		if g.Name != name {
			continue
		}
		// the first command that ends at the end of at or after it
		i := sort.Search(len(g.held), func(i int) bool { return g.held[i].Span().End >= sp.End })
		if i < len(g.held) && g.held[i].Span().Start <= sp.Start && g.held[i].Span().End <= g.Until {
			return true
		}
	}
	return false
}

// bareWords are where w stands in script from from on as a word of its
// own, other than $w and ${w}: where a command may name a variable w to set
// it (w=, read w, printf -v w, declare -n r=w, for w in), or names a
// command w.
func bareWords(script, w string, from int) []int {
	var out []int
	for i := from; i < len(script); {
		j := strings.Index(script[i:], w)
		if j < 0 {
			break
		}
		at, end := i+j, i+j+len(w)
		i = end
		if at > 0 && isNameByte(script[at-1]) || end < len(script) && isNameByte(script[end]) {
			continue
		}
		if w == "." && (at > 0 && !isGuardSep(script[at-1]) || end < len(script) && !isGuardSep(script[end])) {
			continue // . as a command, with blanks around it
		}
		if at > 0 && script[at-1] == '$' {
			continue
		}
		if at > 1 && script[at-2:at] == "${" && end < len(script) && script[end] == '}' {
			continue
		}
		out = append(out, at)
	}
	return out
}

func isGuardSep(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == ';' }

// guardOf is the guard c is (LineGuard), without its Until, and where the
// script goes on after the test. held is nil when the guard holds for the
// commands after c.
func guardOf(script string, c Command, bash bool) (LineGuard, int, bool) {
	switch x := c.(type) {
	case *Compound:
		if x.Kind != CompoundIf || len(x.lists) < 2 || x.lists[1] != 1 {
			return LineGuard{}, 0, false
		}
		cond, ok := x.Body[0].(*Simple)
		if !ok {
			return LineGuard{}, 0, false
		}
		before := strings.TrimSpace(script[x.span.Start+len("if") : cond.span.Start])
		if before != "" && before != "!" {
			return LineGuard{}, 0, false
		}
		name, inside, ok := matchOf(script, cond)
		if !ok || inside && !bash {
			return LineGuard{}, 0, false
		}
		rest := len(x.Body) // where the commands after the first branch start
		if len(x.lists) > 2 {
			rest = x.lists[2]
		}
		switch {
		case (before == "!") == inside: // then runs for a value that matches
			return LineGuard{Name: name, held: x.Body[1:rest:rest]}, cond.span.End, true
		case len(x.lists) > 2: // elif and else run for a value that matches
			return LineGuard{Name: name, held: x.Body[rest:]}, x.Body[rest-1].Span().End, true
		case rest > 1 && isExit(script, x.Body[rest-1]):
			return LineGuard{Name: name}, x.span.End, true
		}
	case *AndOr:
		if len(x.Commands) != 2 || !isExit(script, x.Commands[1]) && !braceExits(script, x.Commands[1]) {
			return LineGuard{}, 0, false
		}
		cond, ok := x.Commands[0].(*Simple)
		if !ok {
			return LineGuard{}, 0, false
		}
		// ! before [[ is not in the tree: the list must start at [[ or at one !
		b := strings.TrimRight(script[:cond.span.Start], " \t")
		b, outside := strings.CutSuffix(b, "!")
		if outside {
			b = strings.TrimRight(b, " \t")
		}
		if b != "" && !strings.HasSuffix(b, "\n") && !strings.HasSuffix(b, ";") {
			return LineGuard{}, 0, false
		}
		name, inside, ok := matchOf(script, cond)
		if !ok || inside && !bash || (outside != inside) != (x.Ops[0] == AndOrAnd) {
			return LineGuard{}, 0, false
		}
		return LineGuard{Name: name}, x.span.End, true
	}
	return LineGuard{}, 0, false
}

func braceExits(script string, c Command) bool {
	x, ok := c.(*Compound)
	return ok && x.Kind == CompoundBrace && len(x.Body) > 0 && isExit(script, x.Body[len(x.Body)-1])
}

// isExit is whether c is exit, with a status or without.
func isExit(script string, c Command) bool {
	x, ok := c.(*Simple)
	if !ok || x.isCond || len(x.Assigns) > 0 || len(x.Words) == 0 || len(x.Words) > 2 {
		return false
	}
	n, ok := Literal(script, x.Words[0])
	return ok && n == "exit"
}

// matchOf is V of [[ $V =~ P ]] or [[ ! $V =~ P ]], alone in the [[ ]],
// whose P admits no line break (regexLineFree), and whether the ! is there.
func matchOf(script string, s *Simple) (name VarName, not, ok bool) {
	n := len(s.Words)
	if !s.isCond || len(s.cond) != n || n < 5 || len(s.Redirects) > 0 || len(s.Assigns) > 0 {
		return VarName{}, false, false
	}
	v := 1 // the word of V
	if w, ok := Literal(script, s.Words[1]); ok && w == "!" && s.cond[1] == condOperator {
		not, v = true, 2
	}
	if n < v+4 {
		return VarName{}, false, false
	}
	if op, ok := Literal(script, s.Words[v+1]); !ok || op != "=~" || s.cond[v] != condString || s.cond[v+1] != condOperator {
		return VarName{}, false, false
	}
	p := s.Words[v].Parts
	if len(p) != 1 || p[0].Kind != PartParam || p[0].Quote != QuoteNone && p[0].Quote != QuoteDouble || !isName(p[0].Name.String()) {
		return VarName{}, false, false
	}
	for i := v + 2; i < n-1; i++ {
		if s.cond[i] != condPattern {
			return VarName{}, false, false
		}
		for _, q := range s.Words[i].Parts {
			if q.Kind != PartLiteral || q.Quote != QuoteNone {
				return VarName{}, false, false
			}
		}
	}
	if !regexLineFree(script[s.Words[v+2].Span.Start:s.Words[n-2].Span.End]) {
		return VarName{}, false, false
	}
	return p[0].Name, not, true
}

// regexLineFree is whether every string the extended regular expression re
// matches (as regcomp without REG_NEWLINE reads it) has no line break, and
// re matches only the whole string: re is ^, then pieces that match no line
// break, then $. A piece is a byte that is not special, a backslash and a
// punctuation byte, a bracket expression that is not negated and holds only
// printable bytes and the classes that hold no line break, a group of such
// pieces (whose | is inside the group), and *, +, ? and {m,n} after one.
// Anything else (., a negated bracket expression, [[:space:]], \s, a | outside
// a group, a blank) is not read and gives false.
func regexLineFree(re string) bool {
	if len(re) < 2 || re[0] != '^' || re[len(re)-1] != '$' {
		return false
	}
	in := re[1 : len(re)-1]
	if strings.HasSuffix(in, `\`) && (len(in)-len(strings.TrimRight(in, `\`)))%2 == 1 {
		return false // the $ is escaped
	}
	depth := 0
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '\\':
			if i+1 >= len(in) || !isPunct(in[i+1]) {
				return false
			}
			i++
		case c == '[':
			end, ok := bracketLineFree(in, i)
			if !ok {
				return false
			}
			i = end
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth < 0 {
				return false
			}
		case c == '|':
			if depth == 0 {
				return false
			}
		case c == '.' || c == '^' || c == '$' || c <= ' ' || c > '~':
			return false
		}
	}
	return depth == 0
}

// lineFreeClasses are the character classes that hold no line break.
var lineFreeClasses = map[string]bool{"alpha": true, "digit": true, "alnum": true, "upper": true, "lower": true, "xdigit": true, "punct": true, "graph": true, "print": true, "blank": true}

// bracketLineFree reads the bracket expression at re[at]: where it ends (its
// ]), and whether it matches no line break.
func bracketLineFree(re string, at int) (int, bool) {
	i := at + 1
	if i < len(re) && (re[i] == '^' || re[i] == ']') {
		return 0, false
	}
	for ; i < len(re); i++ {
		c := re[i]
		switch {
		case c == ']':
			return i, i > at+1
		case c == '[':
			if i+1 >= len(re) || re[i+1] != ':' {
				return 0, false
			}
			end := strings.Index(re[i+2:], ":]")
			if end < 0 || !lineFreeClasses[re[i+2:i+2+end]] {
				return 0, false
			}
			i += 2 + end + 1
		case c <= ' ' || c > '~':
			return 0, false
		}
	}
	return 0, false
}

func isPunct(c byte) bool {
	return c > ' ' && c <= '~' && !isNameByte(c)
}
