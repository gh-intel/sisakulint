package upstreampins

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gh-intel/sisakulint/actions/facts"
)

func check(t *testing.T, m Method, repo string, paths []string, checked string) Check {
	t.Helper()
	c := Check{ID: mustID("x"), Method: m}
	if repo != "" {
		c.Repo, _ = facts.ParseRepo(repo)
	}
	for _, p := range paths {
		pp, err := ParsePath(p)
		if err != nil {
			t.Fatal(err)
		}
		c.Paths = append(c.Paths, pp)
	}
	if checked != "" {
		c.Checked, _ = ParseVersion(checked)
	}
	return c
}

func TestFindReleaseFile(t *testing.T) {
	routes := map[string]string{
		"/repos/o/r/releases/latest":        `{"tag_name":"v2"}`,
		"/repos/o/r/contents/s.json?ref=v1": "same",
		"/repos/o/r/contents/s.json?ref=v2": "same",
	}
	_, c := newFake(t, routes)
	ctx := context.Background()
	// the copy is of v1, whose file is "same"
	rf := func(checked string) Check {
		ch := check(t, MethodReleaseFile, "o/r", []string{"s.json"}, checked)
		ch.Pinned, _ = ParseVersion("v1")
		ch.Digest = DigestOf([]byte("same"))
		return ch
	}
	if d, err := Find(ctx, c, rf("v1")); err != nil || d != nil {
		t.Errorf("same file = %v, %v; want no drift", d, err)
	}
	if d, err := Find(ctx, c, rf("v2")); err != nil || d != nil {
		t.Errorf("checked latest = %v, %v; want no drift", d, err)
	}
	routes["/repos/o/r/contents/s.json?ref=v2"] = "changed"
	d, err := Find(ctx, c, rf("v1"))
	if err != nil || d == nil || d.Latest != "v2" {
		t.Errorf("changed file = %v, %v; want a drift to v2", d, err)
	}
}

func files(names ...string) string {
	var b strings.Builder
	b.WriteString(`{"files":[`)
	for i, n := range names {
		if i > 0 {
			b.WriteString(",")
		}
		old, n, renamed := strings.Cut(n, "->")
		if renamed {
			fmt.Fprintf(&b, `{"filename":%q,"previous_filename":%q}`, n, old)
		} else {
			fmt.Fprintf(&b, `{"filename":%q}`, old)
		}
	}
	b.WriteString(`]}`)
	return b.String()
}

func TestFindReleasePaths(t *testing.T) {
	routes := map[string]string{
		"/repos/o/r/releases/latest":                     `{"tag_name":"v2"}`,
		"/repos/o/r/contents/src/Sdk/Expressions?ref=v1": `[]`,
		"/repos/o/r/contents/src/a.cs?ref=v1":            `{}`,
		"/repos/o/r/contents/src/a.cs?ref=v2":            `{}`,
	}
	_, c := newFake(t, routes)
	ctx := context.Background()
	ch := check(t, MethodReleasePaths, "o/r", []string{"src/Sdk/Expressions", "src/a.cs"}, "v1")
	for name, cs := range map[string]struct {
		body  string
		drift bool
	}{
		"untouched":         {files("src/Sdk/Expressions2/x.cs", "README.md"), false},
		"under a directory": {files("src/Sdk/Expressions/Lexer.cs"), true},
		"a file":            {files("src/a.cs"), true},
		"renamed away":      {files("src/Sdk/Expressions/Old.cs->src/Other/New.cs"), true},
		"too many to tell":  {files(manyFiles(MaxCompareFiles)...), true},
	} {
		routes["/repos/o/r/compare/v1...v2"] = cs.body
		d, err := Find(ctx, c, ch)
		if err != nil || (d != nil) != cs.drift {
			t.Errorf("%s: %v, %v; want drift %v", name, d, err, cs.drift)
		}
	}
	if d, err := Find(ctx, c, check(t, MethodReleasePaths, "o/r", []string{"src/a.cs"}, "v2")); err != nil || d != nil {
		t.Errorf("checked latest = %v, %v", d, err)
	}
	// a path the repository does not have at checked is a typo in the
	// ledger, not "nothing changed"
	if _, err := Find(ctx, c, check(t, MethodReleasePaths, "o/r", []string{"src/typo.cs"}, "v2")); err == nil {
		t.Error("a path that is not there read as no drift")
	}
}

// TestFindTagPaths: a tag that moves (a floating major tag such as v1)
// drifts when the commit it names differs from the one checked and the
// compare changes a file under the paths.
func TestFindTagPaths(t *testing.T) {
	old, now := strings.Repeat("1", 40), strings.Repeat("2", 40)
	routes := map[string]string{
		"/repos/o/r/commits/v1":                     `{"sha":"` + now + `"}`,
		"/repos/o/r/contents/action.yml?ref=" + old: `{}`,
		"/repos/o/r/contents/src/modes?ref=" + old:  `[]`,
		"/repos/o/r/contents/action.yml?ref=" + now: `{}`,
		"/repos/o/r/contents/src/modes?ref=" + now:  `[]`,
	}
	_, c := newFake(t, routes)
	ctx := context.Background()
	ch := check(t, MethodTagPaths, "o/r", []string{"action.yml", "src/modes"}, old)
	ch.Pinned, _ = ParseVersion("v1")
	for name, cs := range map[string]struct {
		body  string
		drift bool
	}{
		"untouched":         {files("README.md", "src/other.ts"), false},
		"a file":            {files("action.yml"), true},
		"under a directory": {files("src/modes/tag/index.ts"), true},
		"too many to tell":  {files(manyFiles(MaxCompareFiles)...), true},
	} {
		routes["/repos/o/r/compare/"+old+"..."+now] = cs.body
		d, err := Find(ctx, c, ch)
		if err != nil || (d != nil) != cs.drift {
			t.Errorf("%s: %v, %v; want drift %v", name, d, err, cs.drift)
		}
		if d != nil && d.Latest != now {
			t.Errorf("%s: latest %s, want the tag's commit", name, d.Latest)
		}
	}
	at := check(t, MethodTagPaths, "o/r", []string{"action.yml"}, now)
	at.Pinned, _ = ParseVersion("v1")
	if d, err := Find(ctx, c, at); err != nil || d != nil {
		t.Errorf("the tag at the commit checked = %v, %v", d, err)
	}
	typo := check(t, MethodTagPaths, "o/r", []string{"src/typo.ts"}, old)
	typo.Pinned, _ = ParseVersion("v1")
	if _, err := Find(ctx, c, typo); err == nil {
		t.Error("a path that is not there read as no drift")
	}
}

func manyFiles(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("other/%d.cs", i)
	}
	return out
}

// TestFindRelease: a release published after checked-on is a drift, even
// when the latest release keeps its name (a floating major tag such as v3
// moved to a new commit).
func TestFindRelease(t *testing.T) {
	_, c := newFake(t, map[string]string{
		"/repos/o/r/releases?page=1&per_page=100": `[{"tag_name":"v3","published_at":"2025-09-03T00:00:00Z"},{"tag_name":"v3.0.1","published_at":"2026-10-07T00:00:00Z"}]`,
		"/repos/o/r/commits/refs/tags/v3.0.1":     `{"sha":"2222222222222222222222222222222222222222"}`,
	})
	ctx := context.Background()
	ch := check(t, MethodRelease, "o/r", nil, "v3")
	ch.CheckedOn = time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	if d, err := Find(ctx, c, ch); err != nil || d != nil {
		t.Errorf("nothing after = %v, %v", d, err)
	}
	ch.CheckedOn = time.Date(2026, 10, 6, 1, 47, 0, 0, time.UTC)
	if d, err := Find(ctx, c, ch); err != nil || d == nil || d.Latest != "v3.0.1" {
		t.Errorf("v3.0.1 after checked-on, the latest still named v3 = %v, %v", d, err)
	}
}

func day(s string) time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return d
}

func TestAdvisoriesSince(t *testing.T) {
	f, c := newFake(t, map[string]string{
		"/advisories?ecosystem=actions&per_page=100&published=%3E%3D2026-10-06": `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","published_at":"2026-10-07T01:00:00Z","summary":"x is injectable"},{"ghsa_id":"GHSA-dddd-eeee-ffff","published_at":"2026-10-06T01:00:00Z","summary":"checked already"}]`,
	})
	// since is an instant: the advisory earlier on the day of since is left
	// out
	got, err := c.AdvisoriesSince(context.Background(), time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC))
	if err != nil || len(got) != 1 || !strings.Contains(got[0].Text, "GHSA-aaaa-bbbb-cccc") {
		t.Errorf("AdvisoriesSince = %+v, %v (asked %v)", got, err, f.asked)
	}
	ch := Check{ID: mustID("incidents-advisories"), Method: MethodAdvisories, CheckedOn: day("2026-10-06")}
	if d, err := Find(context.Background(), c, ch); err != nil || d == nil {
		t.Errorf("Find = %v, %v", d, err)
	}
}

const feedHead = `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>x</title>`

func feedItem(title, date string) string {
	return labelledItem(title, date, "Actions")
}

// labelledItem is an item of the changelog feed with the labels given.
func labelledItem(title, date string, labels ...string) string {
	s := "<item><title>" + title + "</title><link>https://blog.github.com/changelog/" + title + "</link><pubDate>" + date + "</pubDate>"
	s += `<category domain="changelog-type"><![CDATA[Release]]></category>`
	for _, l := range labels {
		s += `<category domain="changelog-label"><![CDATA[` + l + `]]></category>`
	}
	return s + "</item>"
}

func TestChangelogSince(t *testing.T) {
	_, c := newFake(t, map[string]string{
		"/changelog/feed/":         feedHead + feedItem("c", "Thu, 08 Oct 2026 10:00:00 +0000") + feedItem("b", "Wed, 07 Oct 2026 10:00:00 +0000") + "</channel></rss>",
		"/changelog/feed/?paged=2": feedHead + feedItem("a", "Wed, 07 Oct 2026 01:00:00 +0000") + feedItem("old", "Mon, 05 Oct 2026 10:00:00 +0000") + "</channel></rss>",
	})
	got, err := c.ChangelogSince(context.Background(), day("2026-10-06"))
	if err != nil || len(got) != 3 {
		t.Fatalf("ChangelogSince = %+v, %v; want c, b, a", got, err)
	}
	// a page that is not there (404) before since is an error, not the end
	// of the changelog
	got, err = c.ChangelogSince(context.Background(), day("2026-01-01"))
	if err == nil {
		t.Errorf("404 before since = %+v, no error", got)
	}
	// checked-on is an instant: an item later on the same day counts
	got, err = c.ChangelogSince(context.Background(), day("2026-10-08"))
	if err != nil || len(got) != 1 {
		t.Errorf("later the same day = %+v, %v", got, err)
	}
	got, err = c.ChangelogSince(context.Background(), time.Date(2026, 10, 8, 10, 0, 0, 0, time.UTC))
	if err != nil || len(got) != 0 {
		t.Errorf("nothing after = %+v, %v", got, err)
	}
}

// TestChangelogEmpty: a first page with no item is an error, not "nothing
// new": the feed moved or broke.
func TestChangelogEmpty(t *testing.T) {
	_, c := newFake(t, map[string]string{"/changelog/feed/": feedHead + "</channel></rss>"})
	if got, err := c.ChangelogSince(context.Background(), day("2026-10-06")); err == nil {
		t.Errorf("an empty feed = %+v, no error", got)
	}
}

func TestReleasesSince(t *testing.T) {
	_, c := newFake(t, map[string]string{
		"/repos/o/r/releases?page=1&per_page=100": fullPage(),
		"/repos/o/r/releases?page=2&per_page=100": `[{"tag_name":"v2","published_at":"2026-10-07T00:00:00Z"},{"tag_name":"v2-rc","draft":true,"published_at":"2026-10-08T00:00:00Z"},{"tag_name":"v1","published_at":"2026-09-01T00:00:00Z"}]`,
	})
	repo, _ := facts.ParseRepo("o/r")
	got, err := c.ReleasesSince(context.Background(), repo, day("2026-10-06"))
	// the full first page is older; the second page has v2, a draft
	// published later, and v1, which is older
	if err != nil || len(got) != 1 || got[0].Tag.String() != "v2" {
		t.Errorf("ReleasesSince = %+v, %v", got, err)
	}
}

// TestFindErrors: an upstream that answers 404 is an error, not "no drift".
func TestFindErrors(t *testing.T) {
	_, c := newFake(t, nil)
	if _, err := Find(context.Background(), c, check(t, MethodRelease, "o/gone", nil, "v1")); err == nil {
		t.Error("404 read as no drift")
	}
	if _, err := Find(context.Background(), c, Check{ID: mustID("x")}); err == nil {
		t.Error("a check with no method was compared")
	}
}

func mustID(s string) ID {
	id, err := ParseID(s)
	if err != nil {
		panic(err)
	}
	return id
}

// TestChangelogLabel: only the items with the label Actions are items of
// the Actions changelog; an item of another label in between is left out,
// and reading goes on past it.
func TestChangelogLabel(t *testing.T) {
	_, c := newFake(t, map[string]string{
		"/changelog/feed/": feedHead + labelledItem("c", "Thu, 08 Oct 2026 10:00:00 +0000", "Copilot", "Actions") +
			labelledItem("copilot", "Thu, 08 Oct 2026 09:00:00 +0000", "Copilot") +
			labelledItem("b", "Wed, 07 Oct 2026 10:00:00 +0000", "Actions") +
			labelledItem("old", "Mon, 05 Oct 2026 10:00:00 +0000", "Actions") + "</channel></rss>",
	})
	got, err := c.ChangelogSince(context.Background(), day("2026-10-06"))
	if err != nil || len(got) != 2 || !strings.HasPrefix(got[0].Text, "c ") || !strings.HasPrefix(got[1].Text, "b ") {
		t.Errorf("ChangelogSince = %+v, %v; want c and b", got, err)
	}
}

// TestChangelogRepeatedPage: a feed that answers every page number with the
// first page (a redirect that drops the page number) is an error, not 50
// pages of the same items.
func TestChangelogRepeatedPage(t *testing.T) {
	page := feedHead + feedItem("b", "Wed, 07 Oct 2026 10:00:00 +0000") + "</channel></rss>"
	_, c := newFake(t, map[string]string{"/changelog/feed/": page, "/changelog/feed/?paged=2": page})
	if got, err := c.ChangelogSince(context.Background(), day("2026-01-01")); err == nil || !strings.Contains(err.Error(), "repeats") {
		t.Errorf("a repeated page = %+v, %v", got, err)
	}
}

// fullPage is a page of 100 releases published long before the tests'
// since.
func fullPage() string {
	var b strings.Builder
	b.WriteString("[")
	for i := range 100 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"tag_name":"v0.%d","published_at":"2025-01-01T00:00:00Z"}`, i)
	}
	b.WriteString("]")
	return b.String()
}

// TestAdvisoriesCap: 100 advisories or more are an error, as the API gives
// one page of them.
func TestAdvisoriesCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := range 100 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"ghsa_id":"GHSA-%d","published_at":"2026-10-07T01:00:00Z","summary":"x"}`, i)
	}
	b.WriteString("]")
	_, c := newFake(t, map[string]string{"/advisories?ecosystem=actions&per_page=100&published=%3E%3D2026-10-06": b.String()})
	if got, err := c.AdvisoriesSince(context.Background(), day("2026-10-06")); err == nil {
		t.Errorf("100 advisories = %d items, no error", len(got))
	}
}

// TestFindReleaseFilePinned: a release-file check whose sha256 is not the
// sha256 of the file at pinned is an error, even when nothing is newer.
func TestFindReleaseFilePinned(t *testing.T) {
	_, c := newFake(t, map[string]string{
		"/repos/o/r/releases/latest":        `{"tag_name":"v1"}`,
		"/repos/o/r/contents/s.json?ref=v1": "same",
	})
	ch := check(t, MethodReleaseFile, "o/r", []string{"s.json"}, "v1")
	ch.Pinned, _ = ParseVersion("v1")
	ch.Digest = DigestOf([]byte("same"))
	if d, err := Find(context.Background(), c, ch); err != nil || d != nil {
		t.Errorf("the digest of pinned = %v, %v", d, err)
	}
	ch.Digest = DigestOf([]byte("other"))
	if _, err := Find(context.Background(), c, ch); err == nil {
		t.Error("a digest that is not of the file at pinned: no error")
	}
}
