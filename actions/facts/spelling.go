package facts

// spellings finds, for a package.advisories of a package written in one
// case, the one that has an answer for the same package written in another:
// a file of facts and --fact may write owner and repo in any case. Two
// spellings with an answer of their own each keep it, because GitHub can
// answer them differently (PackageName); any further spelling gets the
// answer written first.
type spellings map[PackageAdvisories]PackageAdvisories // by the folded name

func (s spellings) add(q Query) {
	if p, ok := q.(PackageAdvisories); ok {
		k := p.folded()
		if _, ok := s[k]; !ok {
			s[k] = p
		}
	}
}

// other is the query with an answer for the package of q, if any.
func (s spellings) other(q Query) (Query, bool) {
	p, ok := q.(PackageAdvisories)
	if !ok {
		return nil, false
	}
	w, ok := s[p.folded()]
	return w, ok
}

func (q PackageAdvisories) folded() PackageAdvisories {
	q.Package = q.Package.folded()
	return q
}
