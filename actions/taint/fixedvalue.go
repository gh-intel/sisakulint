package taint

import (
	"slices"
	"strings"

	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/shell"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// unfollowedNames are what a run may assign in a way that
// shell.NameVisibility does not follow: the names it writes there, or any
// name.
type unfollowedNames struct {
	any   bool
	names map[string]bool
	// call is whether a command whose name is not known runs: it may be any
	// function of the run
	call bool
}

// anyNameCommands may assign a variable the run does not name, or run
// code the tree does not have: eval, source and . run code, a trap runs
// its code between other commands, and an alias changes what a command is.
var anyNameCommands = map[string]bool{"eval": true, "source": true, ".": true, "trap": true, "alias": true}

// nameCommands assign the variables their arguments name, or unset them.
var nameCommands = map[string]bool{"read": true, "mapfile": true, "readarray": true, "getopts": true, "unset": true}

// shellSetNames are variables bash assigns itself, as other commands run
// (cd, read, getopts, select, [[ =~ ]]); so are those that start with
// BASH.
var shellSetNames = map[string]bool{"_": true, "PWD": true, "OLDPWD": true, "REPLY": true, "MAPFILE": true, "OPTARG": true, "OPTIND": true,
	"COPROC": true, "DIRSTACK": true, "FUNCNAME": true, "GROUPS": true, "LINENO": true, "PIPESTATUS": true, "RANDOM": true, "SRANDOM": true,
	"SECONDS": true, "EPOCHSECONDS": true, "EPOCHREALTIME": true, "UID": true, "EUID": true, "PPID": true, "SHELLOPTS": true, "IFS": true}

// globChars are the bytes that may make a word outside quotes a pattern,
// which bash replaces with the names of files.
const globChars = `*?[(\`

// fixedPiece is whether the piece o of what a command writes is a number
// that the shell makes (numberPart), or a parameter whose value is fixed
// (fixedParam).
func (f *secretFlow) fixedPiece(o shell.Out) bool {
	switch {
	case o.Part == nil:
		return false
	case o.Kind == shell.OutParam:
		return f.numberPart(*o.Part) || f.fixedParam(*o.Part)
	}
	return o.Kind == shell.OutOpaque && f.numberPart(*o.Part)
}

// numberPart is whether p is $?, $# or $(( )), whose value is digits, after
// a sign for $(( )), whatever the values it reads are (bashref, "Special
// Parameters" and "Arithmetic Expansion"). An expression bash cannot
// evaluate gives no value: the command is not run. A ${{ }} in $(( )) may
// end the expression, and a $(( whose parentheses do not match inside it
// ($((a) | (b))) is a $( ) of subshells: neither is a number.
func (f *secretFlow) numberPart(p shell.Part) bool {
	switch p.Kind {
	case shell.PartParam:
		n := p.Name.String()
		return n == "?" || n == "#"
	case shell.PartArith:
		return p.Arith != nil && !f.holeIn(p.Span.Start, p.Span.End) && f.balanced(p.Arith)
	}
	return false
}

// balanced is whether each ) of the literals of a closes a ( of them.
func (f *secretFlow) balanced(a *shell.Arithmetic) bool {
	depth := 0
	for _, p := range a.Parts {
		if p.Kind != shell.PartLiteral || p.Quote == shell.QuoteSingle || p.Quote == shell.QuoteANSI {
			continue
		}
		for _, c := range f.text[p.Span.Start:p.Span.End] {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// constantArith is whether a reads no value: whether bash can evaluate it
// is the same in every run.
func constantArith(a *shell.Arithmetic) bool {
	return len(a.Names) == 0 && !slices.ContainsFunc(a.Parts, func(p shell.Part) bool { return p.Kind != shell.PartLiteral })
}

// fixedParam is whether the parameter p, a piece of what a command writes,
// has a value of literal text of the run and of numbers that the shell makes
// (numberPart) alone: each assignment that
// reaches it (shell.NameVisibility) gives literal text, such numbers, or
// variables of which the same is true; on no path does it have the value from before the
// run (env, or a file an earlier step wrote); and the run assigns it in no
// way NameVisibility does not follow. A value with a line break is none: it
// ends the line of the environment file. A number that (( n = x ))
// assigns is not looked for. Each assignment is read once.
func (f *secretFlow) fixedParam(p shell.Part) bool {
	if fn := f.funcAt(p.Span.Start); fn != nil && (len(f.callsOf(fn)) == 0 || f.unfollowed().call) {
		return false // a call the tree does not have may run it: what reaches it is not known
	}
	r := fixedReader{f: f, seen: map[shell.Span]bool{}, globbed: p.Quote == shell.QuoteNone}
	return r.param(p) && !(r.globbed && r.pattern)
}

// fixedReader reads the assignments whose values a parameter may have.
type fixedReader struct {
	f    *secretFlow
	seen map[shell.Span]bool
	// globbed is whether a word outside quotes may have the value, and
	// pattern whether a literal of it has a byte of globChars
	globbed, pattern bool
	// mayFail is whether the value being read has a $(( )) of values that
	// bash may fail to evaluate: it then does not assign
	mayFail bool
}

func (r *fixedReader) param(p shell.Part) bool {
	name := p.Name.String()
	n, ok := shell.NameOf(name)
	if !ok || !wholeValue(p) || shellSetNames[name] || strings.HasPrefix(name, "BASH") {
		return false
	}
	u := r.f.unfollowed()
	if u.any || u.names[name] {
		return false
	}
	if p.Param != nil {
		if p.Param.Subscript != nil || p.Param.All != shell.ParamAllNone {
			return false
		}
		for _, w := range p.Param.ValueWords() {
			if !r.parts(w.Parts, w.Span.Start) {
				return false
			}
		}
	}
	return r.assignments(r.f.vis.Reaching(n, p.Span))
}

func (r *fixedReader) assignments(as []shell.Assignment) bool {
	for _, a := range as {
		if a.Before || a.Value == nil {
			return false // the value from before the run, or one it does not write
		}
		if r.seen[a.At] {
			continue
		}
		r.seen[a.At] = true
		if a.Value.Span == a.At {
			r.globbed = true // a word of for or select
		}
		around := r.mayFail
		r.mayFail = false
		ok := r.parts(a.Value.Parts, a.Value.Span.Start)
		failing := r.mayFail
		r.mayFail = around
		if !ok || failing && !r.kept(a) {
			return false
		}
		if a.Append && !r.assignments(r.f.vis.Bases(a)) {
			return false
		}
	}
	return len(as) > 0
}

// kept is whether the value the variable of a keeps when bash fails to
// evaluate a $(( )) of a is fixed too: bash goes on with the next command of
// the script, also with -e (seen with bash 5.2). A variable with no value in
// the script has none before it either, unless env or a step before gives it
// one.
func (r *fixedReader) kept(a shell.Assignment) bool {
	before := r.f.vis.Reaching(a.Name, a.At)
	assigned := slices.DeleteFunc(slices.Clone(before), func(b shell.Assignment) bool { return b.Before })
	if (len(before) == 0 || len(assigned) < len(before)) && r.f.givenBefore(a.Name.String()) {
		return false
	}
	return len(assigned) == 0 || r.assignments(assigned)
}

// givenBefore is whether env, or a line a script before writes to
// $GITHUB_ENV, gives the variable name a value, or may (a line not read).
// What an action before writes there is not known, and not looked for.
func (f *secretFlow) givenBefore(name string) bool {
	if _, ok := f.c.runnerVariable(name); ok || f.inEnv(name) {
		return true
	}
	for _, e := range f.c.envs {
		if e.Status == workflow.Dynamic {
			return true
		}
	}
	for i := range f.c.before {
		for _, w := range f.c.writesOf(i) {
			if w.file == analysis.EnvironmentFileEnv && (w.unread || w.name == name) {
				return true
			}
		}
	}
	return false
}

// parts is whether the parts ps, from the byte from on, are literal text
// with no line break and no ${{ }}, numbers that the shell makes
// (numberPart), and parameters of which param is true.
func (r *fixedReader) parts(ps []shell.Part, from int) bool {
	for _, p := range ps {
		if p.Span.End < from {
			continue
		}
		if r.f.numberPart(p) {
			r.mayFail = r.mayFail || p.Kind == shell.PartArith && !constantArith(p.Arith)
			continue
		}
		switch p.Kind {
		case shell.PartLiteral:
			start := max(p.Span.Start, from)
			text := r.f.text[start:p.Span.End]
			if r.f.holeIn(start, p.Span.End) || strings.ContainsAny(text, "\r\n") || p.Quote == shell.QuoteANSI && strings.Contains(text, `\`) {
				return false
			}
			r.pattern = r.pattern || strings.ContainsAny(text, globChars)
		case shell.PartParam, shell.PartParamOp:
			if !r.param(p) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// unfollowed are the unfollowedNames of the run, read once.
func (f *secretFlow) unfollowed() *unfollowedNames {
	if f.unfollowedMemo != nil {
		return f.unfollowedMemo
	}
	u := &unfollowedNames{names: map[string]bool{}, any: !f.script.Complete || f.vis.CallsNotRead().OK}
	f.unfollowedMemo = u
	shell.Walk(f.text, f.script.List, shell.Enclosing{}, shell.Visitor{
		Command: func(c shell.Command, _ shell.Enclosing) bool {
			switch c := c.(type) {
			case *shell.Simple:
				f.unfollowedSimple(u, c)
			case *shell.Compound:
				if c.Kind == shell.CompoundCase {
					f.unfollowedCase(u, f.text[c.Span().Start:c.Span().End])
				}
			}
			return true
		},
		Part: func(p *shell.Part, _ shell.Enclosing) {
			if x := p.Param; x != nil && x.Prefix == shell.ParamPrefixIndirect && x.Op == shell.ParamOpAssign {
				u.any = true // ${!n:=value} assigns the variable n names
			}
		},
	})
	if u.call {
		for _, g := range f.funcs {
			u.addText(f.text[g.body.Start:g.body.End], nil)
		}
	}
	return u
}

func (f *secretFlow) unfollowedSimple(u *unfollowedNames, c *shell.Simple) {
	if len(c.Words) == 0 {
		return
	}
	for _, w := range c.Assigns {
		// before a command word: sh keeps the assignment after a special
		// builtin (X=1 export Y)
		if n, _, _, ok := shell.AssignedName(f.text, w); ok {
			u.names[n] = true
		}
	}
	words := shell.WordsOf(f.text, c)
	for i, w := range c.Words {
		if f.holeIn(w.Span.Start, w.Span.End) {
			words[i] = shell.CommandWord{} // a ${{ }} is not the text of the word
		}
	}
	i := 0
	for i < len(words) && words[i].Known && (words[i].Text == "command" || words[i].Text == "builtin") {
		for i++; i < len(words) && words[i].Known && strings.HasPrefix(words[i].Text, "-"); i++ {
			// NameVisibility does not read the command after an option
			u.addWords(f, c.Words)
		}
	}
	if i >= len(words) {
		return
	}
	name, args := words[i], words[i+1:]
	argWords := c.Words[i+1:]
	unknown := slices.ContainsFunc(args, func(w shell.CommandWord) bool { return !w.Known })
	switch {
	case !name.Known:
		u.call = true
		u.addWords(f, c.Words) // the command may be one that assigns
	case anyNameCommands[name.Text]:
		u.any = true
	case nameCommands[name.Text]:
		u.any = u.any || unknown
		u.addWords(f, argWords)
	case name.Text == "printf":
		if len(args) == 0 {
			return
		}
		p := argWords[0].Parts
		switch {
		case !args[0].Known && (len(p) == 0 || p[0].Kind != shell.PartLiteral || p[0].Span.Start == p[0].Span.End || f.text[p[0].Span.Start] == '-' || f.holeIn(p[0].Span.Start, p[0].Span.Start+1)):
			u.any = true // it may be -v
		case args[0].Known && strings.HasPrefix(args[0].Text, "-v"):
			u.any = u.any || !args[min(1, len(args)-1)].Known
			u.addWords(f, argWords[:min(2, len(argWords))])
			u.names[strings.TrimPrefix(args[0].Text, "-v")] = true
		}
	case declarers[name.Text]:
		for j, w := range args {
			if w.Known {
				if strings.HasPrefix(w.Text, "-") && strings.Contains(w.Text, "n") && name.Text != "export" {
					u.any = true // a nameref: an assignment to it is one of another variable
				}
				continue
			}
			if _, _, _, ok := shell.AssignedName(f.text, argWords[j]); ok {
				continue
			}
			if _, _, ok := f.vis.DeclaredName(f.text, argWords[j]); !ok {
				u.any = true // export "$x", export $(cat f)
			}
		}
	}
}

// caseWords are the words in a case after which the names a command
// assigns are not read.
var caseWords = map[string]bool{"read": true, "mapfile": true, "readarray": true, "getopts": true, "unset": true, "printf": true,
	"export": true, "local": true, "declare": true, "readonly": true, "typeset": true}

// unfollowedCase adds the names the case text may assign: the tree does
// not have the commands of its clauses, so that each name written there but
// as $NAME or ${NAME} is one, and any is where a clause calls a function of
// the run or a command that assigns a variable not written there.
func (f *secretFlow) unfollowedCase(u *unfollowedNames, text string) {
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n;&|(){}", r) }) {
		if anyNameCommands[w] {
			u.any = true
		}
	}
	u.addText(text, func(n string) {
		if anyNameCommands[n] || caseWords[n] || slices.ContainsFunc(f.funcs, func(g function) bool { return g.name == n }) {
			u.any = true
		}
	})
}

func (u *unfollowedNames) addWords(f *secretFlow, ws []shell.Word) {
	for _, w := range ws {
		u.addText(f.text[w.Span.Start:w.Span.End], nil)
	}
}

// addText adds the names written in text, but those of $NAME and ${NAME},
// and gives each to also when it is not nil.
func (u *unfollowedNames) addText(text string, also func(string)) {
	nameByte := func(c byte) bool {
		return c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
	}
	for i := 0; i < len(text); {
		if !nameByte(text[i]) {
			i++
			continue
		}
		start := i
		for i < len(text) && nameByte(text[i]) {
			i++
		}
		if start > 0 && text[start-1] == '$' || strings.HasSuffix(text[:start], "${") && i < len(text) && text[i] == '}' {
			continue
		}
		u.names[text[start:i]] = true
		if also != nil {
			also(text[start:i])
		}
	}
}
