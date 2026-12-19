package upstreampins

import (
	"context"
	"strings"
	"testing"
	"time"
)

func labEntry(name, title, published string) string {
	return `<entry><title type="html">` + title + `</title>` +
		`<link href="https://securitylab.github.com/advisories/` + name + `/" rel="alternate" type="text/html" title="` + title + `"/>` +
		`<published>` + published + `</published><updated>` + published + `</updated>` +
		`<id>https://securitylab.github.com/advisories/` + name + `</id></entry>`
}

const labHead = `<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">` +
	`<link href="https://securitylab.github.com/advisories/feed.xml" rel="self" type="application/atom+xml"/>` +
	`<updated>2026-10-30T16:29:08+00:00</updated><id>https://securitylab.github.com/advisories/feed.xml</id>`

var labFeed = labHead +
	labEntry("GHSL-2026-229_x", "GHSL-2026-229: a", "2026-10-22T00:00:00+00:00") +
	labEntry("GHSL-2026-101_y", "GHSL-2026-101: b", "2026-10-01T00:00:00+00:00") +
	`</feed>`

func TestSecurityLabAdvisories(t *testing.T) {
	_, c := newFake(t, map[string]string{"/advisories/feed.xml": labFeed})
	got, err := c.SecurityLabAdvisories(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("SecurityLabAdvisories = %+v, %v; want 2 entries", got, err)
	}
	a := got[0]
	if a.Name.String() != "GHSL-2026-229_x" || a.Title != "GHSL-2026-229: a" ||
		a.URL != "https://securitylab.github.com/advisories/GHSL-2026-229_x/" ||
		!a.Published.Equal(time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first entry = %+v", a)
	}
	if got[1].Name.String() != "GHSL-2026-101_y" {
		t.Errorf("second entry = %+v; want the order of the feed", got[1])
	}
}

// TestSecurityLabAdvisoriesEmpty: a feed with no entry is an error: the
// feed moved or broke.
func TestSecurityLabAdvisoriesEmpty(t *testing.T) {
	_, c := newFake(t, map[string]string{"/advisories/feed.xml": labHead + `</feed>`})
	if got, err := c.SecurityLabAdvisories(context.Background()); err == nil {
		t.Errorf("an empty feed = %+v, no error", got)
	}
}

// TestSecurityLabAdvisoriesBadName: an entry whose id does not end in a
// name of GitHub Security Lab is an error, not an entry left out.
func TestSecurityLabAdvisoriesBadName(t *testing.T) {
	bad := labHead + labEntry("feed", "x", "2026-10-22T00:00:00+00:00") + `</feed>`
	_, c := newFake(t, map[string]string{"/advisories/feed.xml": bad})
	if _, err := c.SecurityLabAdvisories(context.Background()); err == nil || !strings.Contains(err.Error(), "feed") {
		t.Errorf("an entry named feed: err = %v", err)
	}
}

func TestSecurityLabAdvisoriesBadTime(t *testing.T) {
	bad := labHead + labEntry("GHSL-2026-229_x", "a", "2026-10-22") + `</feed>`
	_, c := newFake(t, map[string]string{"/advisories/feed.xml": bad})
	if _, err := c.SecurityLabAdvisories(context.Background()); err == nil {
		t.Error("a published day without a time: no error")
	}
}

func TestParseSecurityLabAdvisoryName(t *testing.T) {
	for _, s := range []string{"GHSL-2026-229_ipdxco_unified-github-workflows", "GHSL-2024-124_GHSL-2024-125_quarkus", "GHSL-2020-171-ArduinoCli-workflow"} {
		if n, err := ParseSecurityLabAdvisoryName(s); err != nil || n.String() != s {
			t.Errorf("%q = %v, %v", s, n, err)
		}
	}
	for _, s := range []string{"", "GHSA-xxxx", "GHSL-", "GHSL-2026-229/x", "GHSL-2026 229"} {
		if _, err := ParseSecurityLabAdvisoryName(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}

func labCheck(t *testing.T, checked ...string) Check {
	t.Helper()
	c := Check{ID: mustID("security-lab-advisories"), Method: MethodSecurityLabAdvisories}
	for _, s := range checked {
		n, err := ParseSecurityLabAdvisoryName(s)
		if err != nil {
			t.Fatal(err)
		}
		c.CheckedAdvisories = append(c.CheckedAdvisories, n)
	}
	return c
}

// TestFindSecurityLabAdvisories: an entry not in checked is new; when no
// entry of the feed is in checked, entries may have gone by unseen.
func TestFindSecurityLabAdvisories(t *testing.T) {
	_, c := newFake(t, map[string]string{"/advisories/feed.xml": labFeed})
	ctx := context.Background()
	if d, err := Find(ctx, c, labCheck(t, "GHSL-2026-229_x", "GHSL-2026-101_y")); err != nil || d != nil {
		t.Errorf("all checked = %v, %v; want no drift", d, err)
	}
	d, err := Find(ctx, c, labCheck(t, "GHSL-2026-101_y"))
	if err != nil || d == nil || d.Latest != "2026-10-22" {
		t.Fatalf("one new = %v, %v; want a drift", d, err)
	}
	for _, want := range []string{"2026-10-22 GHSL-2026-229: a https://securitylab.github.com/advisories/GHSL-2026-229_x/", `"GHSL-2026-229_x", "GHSL-2026-101_y"`} {
		if !strings.Contains(d.Detail, want) {
			t.Errorf("detail %q has no %q", d.Detail, want)
		}
	}
	if strings.Contains(d.Detail, "2026-10-01 GHSL-2026-101") {
		t.Errorf("detail %q lists the entry checked", d.Detail)
	}
	if _, err := Find(ctx, c, labCheck(t, "GHSL-2026-001_z")); err == nil || !strings.Contains(err.Error(), "none of the entries of the feed is in checked") {
		t.Errorf("none checked: err = %v", err)
	}
}
