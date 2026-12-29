package taint

import (
	"slices"
	"strings"

	"github.com/gh-intel/sisakulint/actions/shell"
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

// fixedParam is whether the parameter p, a piece of what a command writes,
// has a value of literal text of the run alone: each assignment that
// reaches it (shell.NameVisibility) gives literal text, or variables of
// which the same is true; on no path does it have the value from before the
// run (env, or a file an earlier step wrote); and the run assigns it in no
// way NameVisibility does not follow. A value with a line break is none: it
// ends the line of the environment file. A number that the shell makes
// (number) counts as literal text; one that an arithmetic command assigns
// ((( n = x )), let) is not looked for. Each assignment is read once.
func (f *secretFlow) fixedParam(p shell.Part) bool {
	if f.number(p) || f.checkedDigits(p) {
		return true
	}
	if fn := f.funcAt(p.Span.Start); fn != nil && (len(f.callsOf(fn)) == 0 || f.unfollowed().call) {
		return false // a call the tree does not have may run it: what reaches it is not known
	}
	r := fixedReader{f: f, seen: map[shell.Span]bool{}, globbed: p.Quote == shell.QuoteNone}
	return r.param(p) && !(r.globbed && r.pattern)
}

// numberParams are the parameters whose value is a number, or nothing: the
// status of the last command, how many positional parameters there are, and
// the ids of the shell and of the last job in the background.
var numberParams = map[string]bool{"?": true, "#": true, "$": true, "!": true}

// number is whether the value of p is digits, with a sign or without,
// whatever an attacker writes: $?, $#, $$, $!, a length (${#x}) or the
// result of $(( )). A ${{ }} inside $(( )) may close it, so that one is
// none. What bash runs as it reads $(( )) is the finding of the step that
// has it.
func (f *secretFlow) number(p shell.Part) bool {
	switch p.Kind {
	case shell.PartArith:
		return p.Arith != nil && !f.holeIn(p.Span.Start, p.Span.End)
	case shell.PartParam:
		return numberParams[p.Name.String()]
	case shell.PartParamOp:
		return p.Param != nil && p.Param.Prefix == shell.ParamPrefixLength
	}
	return false
}

// checkedDigits is whether p is the value of a variable that the script has
// checked to be digits alone, on every path to p, with a regular
// expression (shell.LineGuard): it carries no more than a number does.
func (f *secretFlow) checkedDigits(p shell.Part) bool {
	return p.Kind == shell.PartParam && f.funcAt(p.Span.Start) == nil &&
		shell.LineGuardHolds(f.lineGuards(), p.Name, p.Span, func(g shell.LineGuard) bool { return g.Digits })
}

// lineGuards are the shell.LineGuards of the run, read once.
func (f *secretFlow) lineGuards() []shell.LineGuard {
	if f.guardsMemo == nil {
		g := lineGuards(f.text, f.script, f.s.Shell, f.holeIn)
		f.guardsMemo = &g
	}
	return *f.guardsMemo
}

// lineGuards are the shell.LineGuards of script, whose text is text, with no
// ${{ }} in their test (holeIn): the runner writes the regular expression
// there, which may admit anything. Only bash is known to have [[: sh is dash
// on the Ubuntu runners.
func lineGuards(text string, script *shell.Script, sh Shell, holeIn func(start, end int) bool) []shell.LineGuard {
	return slices.DeleteFunc(shell.LineGuards(text, script.List), func(g shell.LineGuard) bool { return holeIn(g.Test.Start, g.Test.End) || g.BashOnly && sh != ShellBash })
}

// fixedReader reads the assignments whose values a parameter may have.
type fixedReader struct {
	f    *secretFlow
	seen map[shell.Span]bool
	// globbed is whether a word outside quotes may have the value, and
	// pattern whether a literal of it has a byte of globChars
	globbed, pattern bool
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
		if !r.parts(a.Value.Parts, a.Value.Span.Start) {
			return false
		}
		if a.Append && !r.assignments(r.f.vis.Bases(a)) {
			return false
		}
	}
	return len(as) > 0
}

// parts is whether the parts ps, from the byte from on, are literal text
// with no line break and no ${{ }}, numbers (secretFlow.number,
// secretFlow.checkedDigits), and parameters of which param is true.
func (r *fixedReader) parts(ps []shell.Part, from int) bool {
	for _, p := range ps {
		if p.Span.End < from {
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
			if !r.f.number(p) && !r.f.checkedDigits(p) && !r.param(p) {
				return false
			}
		case shell.PartArith:
			if !r.f.number(p) {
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
