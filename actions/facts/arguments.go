package facts

import (
	"context"
	"fmt"
)

// Arguments answers the facts given one by one on the command line
// (--fact): each found, with the source argument. A fact given twice, an
// answer that is not found, and a value that does not fit its kind are
// errors. Unlike a file of facts (Store), it derives nothing: the
// git.commit-ref of a git.ref-commit given is not known unless given too.
func Arguments(entries []Entry) (Resolver, error) {
	a := arguments{m: map[Query]RawAnswer{}, names: spellings{}}
	for _, e := range entries {
		key, err := EncodeQuery(e.Query)
		if err != nil {
			return nil, err
		}
		if _, dup := a.m[e.Query]; dup {
			return nil, fmt.Errorf("the fact %s is given twice", key)
		}
		if e.RawAnswer.State != StateFound {
			return nil, fmt.Errorf("the fact %s: only a value may be given", key)
		}
		c := Checked(e.Query, e.RawAnswer)
		if c.State != StateFound {
			return nil, fmt.Errorf("the fact %s: %s", key, c.Reason)
		}
		c.Source = SourceArgument
		a.m[e.Query] = c
		a.names.add(e.Query)
	}
	return a, nil
}

type arguments struct {
	m     map[Query]RawAnswer
	names spellings
}

func (a arguments) Resolve(_ context.Context, q Query) RawAnswer {
	if r, ok := a.m[q]; ok {
		return r
	}
	if w, ok := a.names.other(q); ok {
		return a.m[w]
	}
	return RawAnswer{State: StateUnknown, Reason: "not given by an argument"}
}
