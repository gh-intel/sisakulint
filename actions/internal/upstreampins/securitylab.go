package upstreampins

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
)

// securityLabFeed is the Atom feed of GitHub Security Lab's advisories: the
// latest entries only.
const securityLabFeed = "https://securitylab.github.com/advisories/feed.xml"

// SecurityLabAdvisoryName names an advisory of GitHub Security Lab: the last
// segment of the id of its entry in the feed, which is also the path of its
// page (GHSL-2026-229_ipdxco_unified-github-workflows). The zero
// SecurityLabAdvisoryName is none.
type SecurityLabAdvisoryName struct{ s string }

// ParseSecurityLabAdvisoryName checks s and makes the SecurityLabAdvisoryName:
// GHSL- and then letters, digits, _, . and - only.
func ParseSecurityLabAdvisoryName(s string) (SecurityLabAdvisoryName, error) {
	rest, ok := strings.CutPrefix(s, "GHSL-")
	ok = ok && rest != ""
	for _, r := range rest {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-') {
			ok = false
		}
	}
	if !ok {
		return SecurityLabAdvisoryName{}, fmt.Errorf("%q is not the name of an advisory of GitHub Security Lab (GHSL- and then letters, digits, _, . and -)", s)
	}
	return SecurityLabAdvisoryName{s}, nil
}

func (n SecurityLabAdvisoryName) String() string { return n.s }

// SecurityLabAdvisory is an entry of the feed of GitHub Security Lab's
// advisories. Published has the precision of a day.
type SecurityLabAdvisory struct {
	Name      SecurityLabAdvisoryName
	Published time.Time
	Title     string
	URL       string
}

// SecurityLabAdvisories are the entries of the feed of GitHub Security Lab's
// advisories, in the order of the feed. A feed with no entry is an error:
// the feed moved or broke.
func (c *Client) SecurityLabAdvisories(ctx context.Context) ([]SecurityLabAdvisory, error) {
	b, err := c.get(ctx, c.securityLab, "application/atom+xml")
	if err != nil {
		return nil, err
	}
	var feed struct {
		Entries []struct {
			Title string `xml:"title"`
			Links []struct {
				Href string `xml:"href,attr"`
				Rel  string `xml:"rel,attr"`
			} `xml:"link"`
			Published string `xml:"published"`
			ID        string `xml:"id"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(b, &feed); err != nil {
		return nil, err
	}
	if len(feed.Entries) == 0 {
		return nil, fmt.Errorf("%s has no entry", c.securityLab)
	}
	var out []SecurityLabAdvisory
	for _, e := range feed.Entries {
		id := strings.TrimSuffix(e.ID, "/")
		name, err := ParseSecurityLabAdvisoryName(id[strings.LastIndex(id, "/")+1:])
		if err != nil {
			return nil, fmt.Errorf("the entry %q: %w", e.ID, err)
		}
		t, err := time.Parse(time.RFC3339, e.Published)
		if err != nil {
			return nil, fmt.Errorf("the entry %s: %w", name, err)
		}
		a := SecurityLabAdvisory{Name: name, Published: t, Title: e.Title}
		for _, l := range e.Links {
			if l.Rel == "alternate" {
				a.URL = l.Href
			}
		}
		out = append(out, a)
	}
	return out, nil
}
