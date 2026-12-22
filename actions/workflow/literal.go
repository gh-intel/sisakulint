package workflow

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/gh-intel/sisakulint/actions/expr"
	cst "github.com/gh-intel/sisakulint/yaml/cst/v1"
	"github.com/gh-intel/sisakulint/yaml/cst/v1/scalar"
)

// maxCombinations bounds the combinations of matrix values MatrixValues
// tries: past it, the value stays inconclusive.
const maxCombinations = 256

// MatrixValues are the values tree, an expression of j, a job of w, gives:
// tree reads no context but matrix.<key> and matrix.<key>.<property>...,
// and is evaluated (expr.Partial) for each combination of the values
// written for the keys it reads, at most maxCombinations of them. The
// values of a key are the items of its sequence and its values in the
// entries of include; exclude only takes combinations away, and a ${{ }}
// written for another key is not read. The values are in the order of the
// combinations, each once. The key's value may also be one ${{ }} whose
// values are known from the workflow (exprValues): fromJSON of a string
// written in the expression, or such values chosen by && and ||. ok is
// false when tree reads anything else, a combination gives a value not
// known, or a value read is not written out: strategy.matrix, include, or
// the key's value in an entry of include is a ${{ }}, the key's value is a
// ${{ }} whose values are not known (or an alias, or a mapping where a
// scalar or an array is read).
func MatrixValues(w *Workflow, j Job, tree expr.Node) (values []expr.Value, ok bool) {
	if tree == nil || j.Matrix.Status != Present {
		return nil, false
	}
	m, ok := j.Matrix.Value.Mapping()
	if !ok {
		return nil, false
	}
	dirs := scalar.DirectivesOf(documentOf(j.Matrix.Value))
	// the keys s reads, each with the nodes of its values
	var keys []string
	var nodes [][]matrixItem
	readsOther := false
	expr.Partial(tree, func(path []expr.PathElem) (expr.Value, bool) {
		if len(path) < 2 || !expr.HasPrefix(path, "matrix") || path[1].Name == "" {
			readsOther = true
			return expr.Value{}, false
		}
		for _, k := range keys {
			if expr.EqualName(k, path[1].Name) {
				return expr.Value{}, false
			}
		}
		ns, ok := matrixNodes(m, path[1].Name)
		if !ok {
			readsOther = true
			return expr.Value{}, false
		}
		keys, nodes = append(keys, path[1].Name), append(nodes, ns)
		return expr.Value{}, false
	})
	if readsOther || len(keys) == 0 {
		return nil, false
	}
	n := 1
	for _, ns := range nodes {
		n *= len(ns)
		if n > maxCombinations || n == 0 {
			return nil, false
		}
	}
	seen := map[string]bool{}
	pick := make([]int, len(keys))
	for c := 0; c < n; c++ {
		k := c
		for i := range pick {
			pick[i] = k % len(nodes[i])
			k /= len(nodes[i])
		}
		failed := false
		v := expr.Partial(tree, func(path []expr.PathElem) (expr.Value, bool) {
			for i, key := range keys {
				if len(path) >= 2 && expr.EqualName(key, path[1].Name) {
					v, ok := nodes[i][pick[i]].value(path[2:], dirs)
					if !ok {
						failed = true
					}
					return v, ok
				}
			}
			return expr.Value{}, false
		})
		if failed || !v.Known() {
			return nil, false
		}
		id := fmt.Sprintf("%#v", v)
		if seen[id] {
			continue // another combination gave the same value
		}
		seen[id] = true
		values = append(values, v)
	}
	return values, true
}

// matrixItem is a value of a key of a matrix: a node written in the
// matrix, or, when the key's value is a ${{ }}, a value the ${{ }} gives
// (fromExpr).
type matrixItem struct {
	node     cst.Node
	expr     expr.Value
	fromExpr bool
}

// value is the value of the properties path of i, as an expression reads
// it: a property of a string, a number, a boolean or null is null; a value
// a ${{ }} gives is not read past such a property.
func (i matrixItem) value(path []expr.PathElem, dirs scalar.Directives) (expr.Value, bool) {
	if !i.fromExpr {
		return nodeValue(i.node, path, dirs)
	}
	if len(path) == 0 {
		return i.expr, true
	}
	switch i.expr.Type() {
	case expr.ValueString, expr.ValueNumber, expr.ValueBoolean, expr.ValueNull:
		return expr.Null(), true
	}
	return expr.Value{}, false
}

// matrixNodes are the values of key in m, a matrix: the items of its
// sequence, or the items of each array that its ${{ }} gives, and its
// values in the entries of include. ok is false when one is not written
// out, or none is written.
func matrixNodes(m cst.Mapping, key string) ([]matrixItem, bool) {
	var out []matrixItem
	for e := range m.Entries() {
		name, ok := keyName(e.Key)
		if !ok {
			continue // a ${{ }} key gives no value GitHub keeps
		}
		switch name {
		case "exclude":
		case "include":
			seq, ok := e.Value.Sequence()
			if !ok {
				return nil, false
			}
			for item := range seq.Items() {
				im, ok := item.Mapping()
				if !ok {
					return nil, false
				}
				for x := range im.Entries() {
					xn, ok := keyName(x.Key)
					if !ok {
						return nil, false // the key may be key
					}
					if expr.EqualName(xn, key) {
						out = append(out, matrixItem{node: x.Value})
					}
				}
			}
		default:
			if !expr.EqualName(name, key) {
				continue
			}
			seq, ok := e.Value.Sequence()
			if !ok {
				vals, ok := wholeExprValues(e.Value)
				if !ok {
					return nil, false
				}
				for _, v := range vals {
					elems, ok := v.Elems()
					if !ok {
						return nil, false // GitHub fails the job on a value that is no array
					}
					for _, x := range elems {
						out = append(out, matrixItem{expr: x, fromExpr: true})
					}
				}
				continue
			}
			for item := range seq.Items() {
				out = append(out, matrixItem{node: item})
			}
		}
	}
	return out, len(out) > 0
}

// wholeExprValues are the values of n, a scalar that is one ${{ }} and
// nothing else (exprValues).
func wholeExprValues(n cst.Node) ([]expr.Value, bool) {
	sv, ok := scalar.Decode(n)
	if !ok || n.Kind() != cst.NodeScalar {
		return nil, false
	}
	text := sv.String()
	segs, errs := expr.Scan(text)
	if len(errs) > 0 || len(segs) != 1 || !segs[0].Expr {
		return nil, false
	}
	tree, errs := expr.Parse(text[segs[0].Inner.Start:segs[0].Inner.End])
	if len(errs) > 0 {
		return nil, false
	}
	return exprValues(tree)
}

// noLookup knows no context.
func noLookup([]expr.PathElem) (expr.Value, bool) { return expr.Value{}, false }

// exprValues are the values n may give, each known from the workflow:
// a value known before the run (expr.Partial), fromJSON of such strings,
// or, of && and ||, the values of the operands that the operator may give
// (of ||, the truthy values of an operand before the last, and the values
// of the last; of &&, the falsy ones before the last, and those of the
// last). An operand before the last whose value is not known gives true
// and false when it is a comparison, a ! or a function that gives a
// boolean. ok is false when a value is not known.
func exprValues(n expr.Node) ([]expr.Value, bool) {
	switch x := n.(type) {
	case *expr.Group:
		return exprValues(x.X)
	case *expr.Logical:
		var out []expr.Value
		for i, op := range x.Xs {
			last := i == len(x.Xs)-1
			vals, ok := exprValues(op)
			if !ok {
				if last || !booleanOnly(op) {
					return nil, false
				}
				vals = []expr.Value{expr.Bool(true), expr.Bool(false)}
			}
			for _, v := range vals {
				t := v.Truthy()
				switch {
				case last:
					out = append(out, v)
				case t == expr.TruthUnknown:
					return nil, false
				case x.Op == expr.OpOr && t == expr.TruthTrue, x.Op == expr.OpAnd && t == expr.TruthFalse:
					out = append(out, v)
				}
			}
		}
		return out, true
	case *expr.Call:
		if expr.EqualName(x.Name, "fromJSON") && len(x.Args) == 1 {
			args, ok := exprValues(x.Args[0])
			if !ok {
				return nil, false
			}
			var out []expr.Value
			for _, a := range args {
				s, ok := a.Str()
				if !ok {
					return nil, false
				}
				v := expr.Partial(&expr.Call{Name: x.Name, Args: []expr.Node{&expr.Literal{Kind: expr.LitString, Str: s}}}, noLookup)
				if !v.Known() {
					return nil, false
				}
				out = append(out, v)
			}
			return out, true
		}
	}
	v := expr.Partial(n, noLookup)
	if !v.Known() {
		return nil, false
	}
	return []expr.Value{v}, true
}

// booleanOnly is whether n gives only true or false: a comparison, a !, or
// a function that gives a boolean.
func booleanOnly(n expr.Node) bool {
	switch x := n.(type) {
	case *expr.Group:
		return booleanOnly(x.X)
	case *expr.Compare, *expr.Not:
		return true
	case *expr.Call:
		for _, b := range []string{"contains", "startsWith", "endsWith", "success", "always", "cancelled", "failure"} {
			if expr.EqualName(x.Name, b) {
				return true
			}
		}
	}
	return false
}

// keyName is the name of k, a key; ok is false when it is no plain scalar
// written out, or a merge key.
func keyName(k cst.Node) (string, bool) {
	v, ok := scalar.Decode(k)
	if !ok || strings.Contains(v.String(), "${{") || v.String() == "<<" && k.Style() == cst.Plain {
		return "", false
	}
	return v.String(), true
}

// nodeValue is the value of the properties path of n, a value of the
// matrix, as an expression reads it: a property no mapping has is null.
func nodeValue(n cst.Node, path []expr.PathElem, dirs scalar.Directives) (expr.Value, bool) {
	for _, p := range path {
		if p.Name == "" {
			return expr.Value{}, false
		}
		m, ok := n.Mapping()
		if !ok {
			if n.Kind() == cst.NodeScalar {
				return expr.Null(), true // a property of a scalar
			}
			return expr.Value{}, false
		}
		found := false
		for e := range m.Entries() {
			name, ok := keyName(e.Key)
			if !ok {
				return expr.Value{}, false
			}
			if expr.EqualName(name, p.Name) {
				n, found = e.Value, true
			}
		}
		if !found {
			return expr.Null(), true
		}
	}
	return literalValue(n, dirs)
}

// literalValue is the value of n, a scalar written out or a sequence of
// them.
func literalValue(n cst.Node, dirs scalar.Directives) (expr.Value, bool) {
	if seq, ok := n.Sequence(); ok {
		var elems []expr.Value
		for item := range seq.Items() {
			v, ok := literalValue(item, dirs)
			if !ok {
				return expr.Value{}, false
			}
			elems = append(elems, v)
		}
		return expr.Array(elems...), true
	}
	sv, ok := scalar.Decode(n)
	if !ok || strings.Contains(sv.String(), "${{") {
		return expr.Value{}, false
	}
	text := sv.String()
	switch scalar.Resolve(n, dirs) {
	case scalar.TagNull:
		return expr.Null(), true
	case scalar.TagBool:
		b, err := strconv.ParseBool(strings.ToLower(text))
		if err != nil {
			return expr.Value{}, false
		}
		return expr.Bool(b), true
	case scalar.TagInt, scalar.TagFloat:
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return expr.Value{}, false
		}
		return expr.Number(f), true
	case scalar.TagStr:
		return expr.String(text), true
	}
	return expr.Value{}, false
}

// documentOf is the document n is in.
func documentOf(n cst.Node) cst.Node {
	for n.Kind() != cst.NodeDocument {
		p, ok := n.Parent()
		if !ok {
			return n
		}
		n = p
	}
	return n
}
