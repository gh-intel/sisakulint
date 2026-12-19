package upstreampins

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const root = "../../.."

func TestPinsNameFilesWithTheirDigest(t *testing.T) {
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Copies) == 0 {
		t.Fatal("no copy is pinned")
	}
	for _, cp := range p.Copies {
		if msg := CheckCopy(root, cp); msg != "" {
			t.Error(msg)
		}
	}
	used := func(list []string, who string) {
		for _, f := range list {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(f))); err != nil {
				t.Errorf("%s names %s: %v", who, f, err)
			}
		}
	}
	for _, x := range p.Paths {
		used(x.UsedBy, x.Repo)
	}
	for _, x := range p.Releases {
		used(x.UsedBy, x.Repo)
	}
	for _, x := range p.Tags {
		used(x.UsedBy, x.Repo)
	}
}

func TestCheckCopyFindsAChange(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600)
	const sumX = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
	if msg := CheckCopy(dir, CopyPin{Path: "f", SHA256: sumX}); msg != "" {
		t.Errorf("same file: %s", msg)
	}
	if msg := CheckCopy(dir, CopyPin{Path: "f", SHA256: strings.Repeat("0", 64)}); msg == "" {
		t.Error("a changed file passes")
	}
	if msg := CheckCopy(dir, CopyPin{Path: "missing", SHA256: sumX}); msg == "" {
		t.Error("a missing file passes")
	}
}

// serve answers each path of routes with its body; mutate the map to change it.
func serve(t *testing.T, routes map[string]string) Source {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return Source{API: u, HTTP: srv.Client()}
}

var day = time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)

func TestPathChanges(t *testing.T) {
	routes := map[string]string{"/repos/o/r/commits": `[]`}
	s := serve(t, routes)
	p := PathPin{Repo: "o/r", Ref: "main", VerifiedAt: day, Paths: []string{"a"}}
	if got, err := s.PathChanges(context.Background(), p); err != nil || len(got) != 0 {
		t.Errorf("no commit: %q, %v", got, err)
	}
	routes["/repos/o/r/commits"] = `[{"sha":"abc","commit":{"message":"fix\n\nbody"}}]`
	got, err := s.PathChanges(context.Background(), p)
	if err != nil || len(got) != 1 || !strings.Contains(got[0], "abc") {
		t.Errorf("a commit: %q, %v", got, err)
	}
}

func TestReleaseChanges(t *testing.T) {
	routes := map[string]string{"/repos/o/r/releases": `[{"tag_name":"v1","published_at":"2026-12-01T00:00:00Z"},{"tag_name":"v3","draft":true,"published_at":"2026-12-25T00:00:00Z"}]`}
	s := serve(t, routes)
	p := ReleasePin{Repo: "o/r", VerifiedAt: day}
	if got, err := s.ReleaseChanges(context.Background(), p); err != nil || len(got) != 0 {
		t.Errorf("old and draft: %q, %v", got, err)
	}
	routes["/repos/o/r/releases"] = `[{"tag_name":"v2","published_at":"2026-12-20T00:00:00Z"}]`
	if got, err := s.ReleaseChanges(context.Background(), p); err != nil || len(got) != 1 || !strings.Contains(got[0], "v2") {
		t.Errorf("new: %q, %v", got, err)
	}
}

func TestTagChanges(t *testing.T) {
	routes := map[string]string{"/repos/o/r/commits/refs/tags/v1": `{"sha":"aaa"}`}
	s := serve(t, routes)
	p := TagPin{Repo: "o/r", Tag: "v1", Commit: "aaa"}
	if got, err := s.TagChanges(context.Background(), p); err != nil || len(got) != 0 {
		t.Errorf("same: %q, %v", got, err)
	}
	routes["/repos/o/r/commits/refs/tags/v1"] = `{"sha":"bbb"}`
	if got, err := s.TagChanges(context.Background(), p); err != nil || len(got) != 1 || !strings.Contains(got[0], "bbb") {
		t.Errorf("moved: %q, %v", got, err)
	}
}

func TestFeedChanges(t *testing.T) {
	routes := map[string]string{
		"/advisories": `[{"ghsa_id":"GHSA-1","summary":"s","published_at":"2026-12-01T00:00:00Z"}]`,
		"/rss":        `<rss><channel><item><title>old</title><pubDate>Mon, 01 Dec 2026 00:00:00 +0000</pubDate></item></channel></rss>`,
	}
	s := serve(t, routes)
	base := s.API.String()
	adv := FeedPin{Name: "adv", Kind: "advisories", URL: base + "/advisories", VerifiedAt: day}
	rss := FeedPin{Name: "rss", Kind: "rss", URL: base + "/rss", VerifiedAt: day}
	for _, f := range []FeedPin{adv, rss} {
		if got, err := s.FeedChanges(context.Background(), f); err != nil || len(got) != 0 {
			t.Errorf("%s old: %q, %v", f.Name, got, err)
		}
	}
	routes["/advisories"] = `[{"ghsa_id":"GHSA-2","summary":"s","published_at":"2026-12-22T00:00:00Z"}]`
	routes["/rss"] = `<rss><channel><item><title>new</title><pubDate>Tue, 22 Dec 2026 00:00:00 +0000</pubDate></item></channel></rss>`
	for _, f := range []FeedPin{adv, rss} {
		if got, err := s.FeedChanges(context.Background(), f); err != nil || len(got) != 1 {
			t.Errorf("%s new: %q, %v", f.Name, got, err)
		}
	}
}

// TestUpstreamPins asks the network (ACTIONS_UPSTREAM=1): see the package
// comment for what to do when it fails.
func TestUpstreamPins(t *testing.T) {
	if os.Getenv("ACTIONS_UPSTREAM") != "1" {
		t.Skip("ACTIONS_UPSTREAM=1 asks the network for what changed")
	}
	p, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	api, _ := url.Parse("https://api.github.com")
	tok := os.Getenv("GH_TOKEN")
	if tok == "" {
		tok = os.Getenv("GITHUB_TOKEN")
	}
	s := Source{API: api, Token: tok}
	ctx := context.Background()
	report := func(name string, got []string, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, c := range got {
			t.Error(c)
		}
	}
	for _, x := range p.Paths {
		got, err := s.PathChanges(ctx, x)
		report(x.Repo, got, err)
	}
	for _, x := range p.Releases {
		got, err := s.ReleaseChanges(ctx, x)
		report(x.Repo, got, err)
	}
	for _, x := range p.Tags {
		got, err := s.TagChanges(ctx, x)
		report(x.Repo, got, err)
	}
	for _, x := range p.Feeds {
		got, err := s.FeedChanges(ctx, x)
		report(x.Name, got, err)
	}
}
