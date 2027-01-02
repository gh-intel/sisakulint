package shell

import (
	"slices"
	"strings"
)

// casePrint is an echo or a printf in an arm of a case: X, what it writes,
// and whether a >&2 of its own points it at the standard error.
type casePrint struct {
	x      *Simple
	out    []Out
	stderr bool
}

// maxCaseDepth is how deep cases in the arms of cases are read, each from
// its own text again.
const maxCaseDepth = 8

// casePrints are the commands in the arms of the case c that write to the
// standard output or error of c what is known: an echo or a printf with no
// redirect but >&2, in the order of the script. all is whether every other
// command of the arms writes nothing (:, true, false, exit, break,
// continue). There are none where the arms hold an exec or a function,
// which may point the output elsewhere or change what a name runs. A
// command whose name the script defines as a function (defines) is neither,
// because it may run the function. A command that expands a variable which
// the text of the case before the command may set is not one: the tree does
// not hold the assignment, and the value is not the one from before the
// case.
//
// In an arm whose patterns are all plain text, the variable that is the
// subject of the case holds one of the patterns, and is given as that text.
// It may hold any value in an arm after one that ends with ;&.
func (w *writer) casePrints(c *Compound) (out []casePrint, all bool) {
	all = true
	fixed := map[VarName]string{}
	from := c.span.Start
	if c.Subject != nil {
		from = c.Subject.Span.End
	}
	first := map[VarName]int{} // where the case may first set a variable; one scan for each name
	setAt := func(name VarName) int {
		at, ok := first[name]
		if !ok {
			at = c.span.End
			if ats := bareWords(w.s[:c.span.End], name.String(), from); len(ats) > 0 {
				at = ats[0]
			}
			first[name] = at
		}
		return at
	}
	var read func(c *Compound, depth int) bool
	read = func(x *Compound, depth int) bool {
		arms, ok := caseArms(w.s, x)
		if !ok || depth > maxCaseDepth {
			all = false
			return true
		}
		for _, arm := range arms {
			name, text, is := w.fixedIn(x, arm)
			old, had := fixed[name]
			if is {
				fixed[name] = text
			}
			if !w.armPrints(arm.list, fixed, setAt, func(y *Compound) bool { return read(y, depth+1) }, &out, &all) {
				return false
			}
			if is {
				delete(fixed, name)
				if had {
					fixed[name] = old
				}
			}
		}
		return true
	}
	if !read(c, 1) {
		return nil, false
	}
	return out, all
}

// armPrints adds to out the casePrints of cs, commands of an arm, and is
// false where they hold an exec or a function.
func (w *writer) armPrints(cs []Command, fixed map[VarName]string, setAt func(VarName) int, inner func(*Compound) bool, out *[]casePrint, all *bool) bool {
	ok := true
	redirected := 0 // how many compound commands with redirects are around
	Walk(w.s, cs, Enclosing{}, Visitor{
		Descriptors: &DescriptorReading{},
		Command: func(y Command, at Enclosing) bool {
			if substituted(at.Env) {
				return false // read with the word that holds it
			}
			switch y := y.(type) {
			case *FuncDef:
				ok = false
			case *Compound:
				if len(y.Redirects) > 0 {
					redirected++
				}
				if y.Kind == CompoundCase {
					if redirected > 0 || at.Stdout != StdoutLog {
						*all = false
					} else {
						ok = inner(y) && ok
					}
				}
			case *Simple:
				if len(y.Words) == 0 {
					break // an assignment
				}
				n, is := w.literal(y.Words[0])
				switch {
				case is && w.defines(n):
					*all = false // it may run the function
				case is && n == "exec":
					ok = false
				case is && slices.Contains([]string{":", "true", "false", "exit", "break", "continue"}, n):
				default:
					p, is := w.casePrintOf(y, fixed, setAt)
					if is && redirected == 0 && at.Stdout == StdoutLog {
						*out = append(*out, p)
					} else {
						*all = false
					}
				}
			}
			return true
		},
		Leave: func(y Command, _ Enclosing) {
			if x, is := y.(*Compound); is && len(x.Redirects) > 0 {
				redirected--
			}
		},
	})
	return ok
}

// casePrintOf is the casePrint of the simple command x of an arm. setAt is
// where the case may first set a variable.
func (w *writer) casePrintOf(x *Simple, fixed map[VarName]string, setAt func(VarName) int) (casePrint, bool) {
	p := casePrint{x: x}
	for _, r := range x.Redirects {
		if t, ok := w.literal(r.Target); !ok || r.Op != RedirDupOut || t != "2" || r.Fd > 1 {
			return p, false
		}
		p.stderr = true
	}
	if n, ok := w.literal(x.Words[0]); !ok || n != "echo" && n != "printf" {
		return p, false
	}
	p.out = w.simple(x)
	if len(p.out) == 0 || p.out[len(p.out)-1].Kind != OutLit || !strings.HasSuffix(p.out[len(p.out)-1].Text, "\n") {
		return p, false // not known, or the line goes on with what is written after
	}
	for i := range p.out {
		o := &p.out[i]
		if o.Part == nil {
			continue
		}
		for _, q := range PartParams([]Part{*o.Part}) {
			if setAt(q.Name) < x.span.Start {
				return p, false // it may be set again
			}
		}
		if text, ok := fixed[o.Part.Name]; ok && o.Kind == OutParam && o.Part.Kind == PartParam {
			*o = Out{Kind: OutLit, Span: o.Span, Text: text, By: o.By, Word: o.Word, Quote: o.Quote}
		}
	}
	return p, true
}

// fixedIn is the variable that is the subject of the case c, and the text
// it holds in arm: the first of the arm's patterns, all of them plain text.
// There is none where the arm before may run into arm.
func (w *writer) fixedIn(c *Compound, arm caseArm) (VarName, string, bool) {
	ps := c.Subject.Parts
	if arm.entered || len(ps) != 1 || ps[0].Kind != PartParam || len(arm.patterns) == 0 {
		return VarName{}, "", false
	}
	first := ""
	for i, p := range arm.patterns {
		for _, q := range p.Parts {
			if q.Quote == QuoteNone && strings.ContainsAny(w.s[q.Span.Start:q.Span.End], `*?[\~(`) {
				return VarName{}, "", false
			}
		}
		text, ok := w.literal(p)
		if !ok || strings.Contains(text, "\n") {
			return VarName{}, "", false
		}
		if i == 0 {
			first = text
		}
	}
	return ps[0].Name, first, true
}

// defines is whether the script defines a function of the name n, or one
// whose name is not known, in the tree or in an arm of a case. It does not
// ask whether the definition reaches the command: the readings that know
// do not hold the commands in the arms of cases.
func (w *writer) defines(n string) bool {
	if w.defined == nil {
		w.defined = map[string]bool{}
		var read func(cs []Command, depth int)
		read = func(cs []Command, depth int) {
			Walk(w.s, cs, Enclosing{}, Visitor{Command: func(c Command, _ Enclosing) bool {
				switch x := c.(type) {
				case *FuncDef:
					name, ok := literalOf(w.s, x.Name)
					w.defined[name] = true
					w.definesUnknown = w.definesUnknown || !ok
				case *Compound:
					if x.Kind == CompoundCase && depth < maxCaseDepth {
						arms, _ := caseArms(w.s, x)
						for _, arm := range arms {
							read(arm.list, depth+1)
						}
					}
				}
				return true
			}})
		}
		read(w.script.List, 0)
	}
	return w.definesUnknown || w.defined[n]
}
