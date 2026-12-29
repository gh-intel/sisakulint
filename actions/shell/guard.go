package shell

import "strings"

// LineGuard is a command of a script's list after which, or a branch of one
// in which, a variable holds no line break. The command ends the script
// unless the variable matches P: an if whose condition is ! [[ $V =~ P ]]
// or [[ ! $V =~ P ]] alone and whose commands after then end with exit (no
// elif, no else), [[ $V =~ P ]] || exit (or || { ...; exit; }), or
// [[ ! $V =~ P ]] && exit. The branch is the commands after the then of an
// if whose condition is [[ $V =~ P ]] alone. P is a regular expression
// written out that bash matches against the whole value, from ^ to $, and
// that admits no line break. bash's =~ is regcomp's extended syntax without
// REG_NEWLINE, where ^ and $ match only at the ends of the whole string:
// for V=$'1\nX=1', [[ $V =~ ^[1-9][0-9]*$ ]] is false (bash 5). The guard
// holds for the commands of list from the index from on, up to Until, where
// the script may assign the variable again (LineGuardHolds).
type LineGuard struct {
	Name  VarName
	Test  Span // the [[ ]]
	Until int  // where the script may set the variable again after the guard: a word that names it, eval, source or .
	// CommandFree is whether P also admits none of :, [, ] and \, without
	// which a value starts no workflow command of the runner (::name::value,
	// ##[name]value).
	CommandFree bool
	// Digits is whether P admits digits alone, or nothing.
	Digits bool
	// BashOnly is whether the script goes on with any value where the shell
	// has no [[, as dash does: [[ is a command not found there, which is
	// false, and the ! that makes it true stands inside the [[ ]].
	BashOnly bool
	list     []Command
	from     int
}

// LineGuards are the guards among the commands of list, a script's list.
// A guard whose variable a function or a trap may set is none: the call or
// the trap may run after it. A script that defines a function exit, or
// names alias anywhere (alias exit=true with expand_aliases), has none
// either: exit in the guard may not end the script.
func LineGuards(script string, list []Command) []LineGuard {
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
		g, ok := guardOf(script, c)
		if !ok || trap {
			continue
		}
		after, end := c.Span().End, len(script)
		if g.list == nil {
			g.list, g.from = list, i+1
		} else {
			after, end = g.list[0].Span().Start, after // the branch alone
		}
		g.Until = end
		for _, at := range bareWords(script, g.Name.String(), 0) {
			for _, f := range funcs {
				if at >= f.Start && at < f.End {
					g.Until = after // a function may set it wherever it is called
				}
			}
			if at >= after && at < g.Until {
				g.Until = at
			}
		}
		for _, w := range []string{"eval", "source", "."} {
			if at := bareWords(script, w, after); len(at) > 0 && at[0] < g.Until {
				g.Until = at[0]
			}
		}
		out = append(out, g)
	}
	return out
}

// LineGuardHolds is the guard of the variable name that holds where the
// command at at runs, which is in no function: the command is in one that
// the guard is for, and nothing may set the variable again up to the end of
// that one (a loop in it may run what is after the command before it). Only
// a guard of which enough is true counts; a nil enough is true of each.
func LineGuardHolds(guards []LineGuard, name VarName, at Span, enough func(LineGuard) bool) bool {
	for _, g := range guards {
		if g.Name != name || enough != nil && !enough(g) {
			continue
		}
		for _, c := range g.list[min(g.from, len(g.list)):] {
			if sp := c.Span(); at.Start >= sp.Start && at.Start < sp.End && g.Until >= sp.End {
				return true
			}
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

// guardOf is the guard that c is (LineGuard), with its Name and
// CommandFree, and its list when it holds in a branch of c.
func guardOf(script string, c Command) (LineGuard, bool) {
	switch x := c.(type) {
	case *Compound:
		if x.Kind != CompoundIf || len(x.lists) < 2 || x.lists[1] != 1 || len(x.Body) < 2 {
			return LineGuard{}, false
		}
		cond, ok := x.Body[0].(*Simple)
		if !ok {
			return LineGuard{}, false
		}
		g, negated, ok := matchOf(script, cond)
		switch strings.TrimSpace(script[x.span.Start+len("if") : cond.span.Start]) {
		case "":
		case "!":
			negated = !negated
		default:
			return LineGuard{}, false
		}
		switch {
		case !ok:
		case negated:
			return g, len(x.lists) == 2 && !x.elseAt && isExit(script, x.Body[len(x.Body)-1])
		default:
			end := len(x.Body)
			if len(x.lists) > 2 {
				end = x.lists[2] // where elif or else starts
			}
			g.list = x.Body[1:end]
			return g, len(g.list) > 0
		}
	case *AndOr:
		if len(x.Commands) != 2 || !isExit(script, x.Commands[1]) && !braceExits(script, x.Commands[1]) {
			return LineGuard{}, false
		}
		cond, ok := x.Commands[0].(*Simple)
		if !ok {
			return LineGuard{}, false
		}
		// ! before [[ is not in the tree: the list must start at [[
		if b := strings.TrimRight(script[:cond.span.Start], " \t"); b != "" && !strings.HasSuffix(b, "\n") && !strings.HasSuffix(b, ";") {
			return LineGuard{}, false
		}
		g, negated, ok := matchOf(script, cond)
		return g, ok && negated == (x.Ops[0] != AndOrOr)
	}
	return LineGuard{}, false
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

// matchOf is the guard of V by [[ $V =~ P ]], alone in the [[ ]], whose P
// admits no line break (regexLineFree); negated is whether it is
// [[ ! $V =~ P ]].
func matchOf(script string, s *Simple) (g LineGuard, negated, ok bool) {
	n := len(s.Words)
	if !s.isCond || len(s.cond) != n || len(s.Redirects) > 0 || len(s.Assigns) > 0 {
		return g, false, false
	}
	at := 1
	for at < n && s.cond[at] == condOperator && script[s.Words[at].Span.Start:s.Words[at].Span.End] == "!" {
		at, negated = at+1, !negated
	}
	if n < at+4 {
		return g, false, false
	}
	if op, ok := Literal(script, s.Words[at+1]); !ok || op != "=~" || s.cond[at] != condString || s.cond[at+1] != condOperator {
		return g, false, false
	}
	v := s.Words[at].Parts
	if len(v) != 1 || v[0].Kind != PartParam || v[0].Quote != QuoteNone && v[0].Quote != QuoteDouble || !isName(v[0].Name.String()) {
		return g, false, false
	}
	for i := at + 2; i < n-1; i++ {
		if s.cond[i] != condPattern {
			return g, false, false
		}
		for _, p := range s.Words[i].Parts {
			if p.Kind != PartLiteral || p.Quote != QuoteNone {
				return g, false, false
			}
		}
	}
	re := script[s.Words[at+2].Span.Start:s.Words[n-2].Span.End]
	if !regexLineFree(re) {
		return g, false, false
	}
	return LineGuard{Name: v[0].Name, Test: s.span, CommandFree: regexCommandFree(re), Digits: regexDigits(re), BashOnly: negated}, negated, true
}

// regexCommandFree is whether no string that re matches, of which
// regexLineFree is true, holds a :, a [, a ] or a \ (which echo -e and
// printf may decode to one). A range of a bracket expression is read only
// within the digits, the lower case or the upper case letters: the order of
// others is the locale's.
func regexCommandFree(re string) bool {
	within := func(a, b, from, to byte) bool { return from <= a && a <= b && b <= to }
	for i := 0; i < len(re); i++ {
		switch re[i] {
		case ':':
			return false
		case '\\':
			i++
			if strings.IndexByte(`:[]\`, re[i]) >= 0 {
				return false
			}
		case '[':
			for i++; re[i] != ']'; i++ {
				switch {
				case re[i] == '[':
					end := i + 2 + strings.Index(re[i+2:], ":]")
					if c := re[i+2 : end]; c == "punct" || c == "graph" || c == "print" {
						return false
					}
					i = end + 1
				case re[i] == ':' || re[i] == '\\':
					return false
				case re[i+1] == '-' && re[i+2] != ']':
					if a, b := re[i], re[i+2]; !within(a, b, '0', '9') && !within(a, b, 'a', 'z') && !within(a, b, 'A', 'Z') {
						return false
					}
					i += 2
				}
			}
		}
	}
	return true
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

// regexDigits is whether every string that re matches, of which
// regexLineFree is true, is digits alone: re is of digits, bracket
// expressions of digits, ranges of digits and [:digit:], groups, | and
// repetitions of them.
func regexDigits(re string) bool {
	digit := func(c byte) bool { return '0' <= c && c <= '9' }
	in := re[1 : len(re)-1]
	piece := false // a repetition may come here: at another place its byte may match itself
	for i := 0; i < len(in); i++ {
		switch c := in[i]; {
		case digit(c), c == ')':
			piece = true
		case c == '(', c == '|':
			piece = false
		case c == '*', c == '+', c == '?':
			if !piece {
				return false
			}
		case c == '{':
			n, _, closed := strings.Cut(in[i+1:], "}")
			from, to, _ := strings.Cut(n, ",")
			if !piece || !closed || from == "" || strings.Trim(from+to, "0123456789") != "" {
				return false
			}
			i += len(n) + 1
		case c == '[':
			for i++; in[i] != ']'; i++ {
				switch {
				case strings.HasPrefix(in[i:], "[:digit:]"):
					i += len("[:digit:]") - 1
				case !digit(in[i]):
					return false
				case in[i+1] == '-':
					if !digit(in[i+2]) {
						return false
					}
					i += 2
				}
			}
			piece = true
		default:
			return false
		}
	}
	return true
}

func isPunct(c byte) bool {
	return c > ' ' && c <= '~' && !isNameByte(c)
}
