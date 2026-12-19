package upstreampins

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gh-intel/sisakulint/actions/internal/githubapi"
)

const maxBody = 32 << 20

// Source asks the network. API is the root of the REST API.
type Source struct {
	API   *url.URL
	Token string
	HTTP  *http.Client
}

func (s Source) gh() *githubapi.Client {
	return githubapi.New(githubapi.Options{Token: s.Token, BaseURL: s.API, HTTP: s.HTTP})
}

func (s Source) getJSON(ctx context.Context, u string, v any) error {
	resp, err := s.gh().Get(ctx, u, "application/vnd.github+json", maxBody)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.Status)
	}
	return json.Unmarshal(resp.Body, v)
}

func (s Source) api(path string, q url.Values) string {
	return strings.TrimSuffix(s.API.String(), "/") + path + "?" + q.Encode()
}

// Changes are the changes of a pin after the day it was checked, one
// sentence each; none is a pin that holds.

// PathChanges are the commits after p.VerifiedAt that change a file under
// one of p.Paths.
func (s Source) PathChanges(ctx context.Context, p PathPin) ([]string, error) {
	var out []string
	for _, path := range p.Paths {
		var cs []struct {
			SHA    string `json:"sha"`
			Commit struct {
				Message string `json:"message"`
			} `json:"commit"`
		}
		q := url.Values{"sha": {p.Ref}, "path": {path}, "since": {p.VerifiedAt.UTC().Format(time.RFC3339)}, "per_page": {"20"}}
		if err := s.getJSON(ctx, s.api("/repos/"+p.Repo+"/commits", q), &cs); err != nil {
			return nil, err
		}
		for _, c := range cs {
			title, _, _ := strings.Cut(c.Commit.Message, "\n")
			out = append(out, fmt.Sprintf("%s: %s changed %s since %s (%s)", p.Repo, c.SHA, path, p.VerifiedAt.Format(time.DateOnly), title))
		}
	}
	return out, nil
}

// ReleaseChanges are the releases after p.VerifiedAt, drafts left out.
func (s Source) ReleaseChanges(ctx context.Context, p ReleasePin) ([]string, error) {
	var rs []struct {
		TagName     string     `json:"tag_name"`
		Draft       bool       `json:"draft"`
		PublishedAt *time.Time `json:"published_at"`
	}
	if err := s.getJSON(ctx, s.api("/repos/"+p.Repo+"/releases", url.Values{"per_page": {"100"}}), &rs); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rs {
		if !r.Draft && r.PublishedAt != nil && r.PublishedAt.After(p.VerifiedAt) {
			out = append(out, fmt.Sprintf("%s: the release %s was published %s, after %s", p.Repo, r.TagName, r.PublishedAt.Format(time.DateOnly), p.VerifiedAt.Format(time.DateOnly)))
		}
	}
	return out, nil
}

// TagChanges is a sentence when the tag points to another commit.
func (s Source) TagChanges(ctx context.Context, p TagPin) ([]string, error) {
	var cm struct {
		SHA string `json:"sha"`
	}
	if err := s.getJSON(ctx, s.api("/repos/"+p.Repo+"/commits/refs/tags/"+p.Tag, nil), &cm); err != nil {
		return nil, err
	}
	if cm.SHA != p.Commit {
		return []string{fmt.Sprintf("%s: the tag %s points to %s, pins.json has %s", p.Repo, p.Tag, cm.SHA, p.Commit)}, nil
	}
	return nil, nil
}

// FeedChanges are the items of the feed published after p.VerifiedAt.
func (s Source) FeedChanges(ctx context.Context, p FeedPin) ([]string, error) {
	switch p.Kind {
	case "advisories":
		var as []struct {
			GHSA        string     `json:"ghsa_id"`
			Summary     string     `json:"summary"`
			PublishedAt *time.Time `json:"published_at"`
		}
		if err := s.getJSON(ctx, p.URL, &as); err != nil {
			return nil, err
		}
		var out []string
		for _, a := range as {
			if a.PublishedAt != nil && a.PublishedAt.After(p.VerifiedAt) {
				out = append(out, fmt.Sprintf("%s: %s (%s) was published %s", p.Name, a.GHSA, a.Summary, a.PublishedAt.Format(time.DateOnly)))
			}
		}
		return out, nil
	case "rss":
		return s.rssChanges(ctx, p)
	}
	return nil, fmt.Errorf("the feed %q has the unknown kind %q", p.Name, p.Kind)
}

func (s Source) rssChanges(ctx context.Context, p FeedPin) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return nil, err
	}
	h := s.HTTP
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := h.Do(req) // no token: the feed is another host's
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", p.URL, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Items []struct {
			Title   string `xml:"title"`
			PubDate string `xml:"pubDate"`
		} `xml:"channel>item"`
		Entries []struct {
			Title     string `xml:"title"`
			Published string `xml:"published"`
			Updated   string `xml:"updated"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", p.URL, err)
	}
	var out []string
	add := func(title string, at time.Time, err error) {
		if err == nil && at.After(p.VerifiedAt) {
			out = append(out, fmt.Sprintf("%s: %q was published %s", p.Name, title, at.Format(time.DateOnly)))
		}
	}
	for _, it := range doc.Items {
		at, err := time.Parse(time.RFC1123Z, strings.TrimSpace(it.PubDate))
		if err != nil {
			at, err = time.Parse(time.RFC1123, strings.TrimSpace(it.PubDate))
		}
		add(it.Title, at, err)
	}
	for _, e := range doc.Entries {
		d := e.Published
		if d == "" {
			d = e.Updated
		}
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(d))
		add(e.Title, at, err)
	}
	return out, nil
}
