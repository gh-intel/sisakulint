package upstreampins

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gh-intel/sisakulint/actions/facts"
)

// EnvVar turns the drift check on: it asks the network.
const EnvVar = "ACTIONS_UPSTREAM"

// MaxCompareFiles is the most files the compare API lists: with more, it
// cannot tell which paths changed.
const MaxCompareFiles = 300

// Token is the GitHub token of the environment: GH_TOKEN, else
// GITHUB_TOKEN, else none.
func Token() string {
	if t := os.Getenv("GH_TOKEN"); t != "" {
		return t
	}
	return os.Getenv("GITHUB_TOKEN")
}

// Client asks the GitHub REST API, the changelog feed and the feed of
// GitHub Security Lab's advisories.
type Client struct {
	api, feed, securityLab *url.URL
	token                  string
	http                   *http.Client
}

// changelogFeed is the RSS feed of the whole GitHub changelog. The feed of
// the label Actions (https://github.blog/changelog/label/actions/feed/)
// now redirects to this feed and drops the page number, so the items of
// Actions are the items of this feed that have the label.
const changelogFeed = "https://blog.github.com/changelog/feed/"

// changelogLabel is the label of the items of the Actions changelog: a
// category of the domain changelog-label.
const changelogLabel = "Actions"

// NewClient asks api.github.com, the feed of the changelog and the feed of
// GitHub Security Lab's advisories.
func NewClient(token string) *Client {
	return newClient("https://api.github.com", changelogFeed, securityLabFeed, token)
}

func newClient(api, feed, securityLab, token string) *Client {
	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			panic(err)
		}
		return u
	}
	return &Client{api: parse(api), feed: parse(feed), securityLab: parse(securityLab), token: token, http: &http.Client{Timeout: 60 * time.Second}}
}

// statusError is an answer that is not 200.
type statusError struct {
	url    string
	status int
}

func (e *statusError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.url, e.status) }

func (c *Client) get(ctx context.Context, u *url.URL, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	if c.token != "" && u.Host == c.api.Host {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{u.String(), resp.StatusCode}
	}
	return body, nil
}

func (c *Client) apiURL(path string, q url.Values) *url.URL {
	u := *c.api
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawQuery = q.Encode()
	return &u
}

func (c *Client) getJSON(ctx context.Context, path string, q url.Values, v any) error {
	b, err := c.get(ctx, c.apiURL(path, q), "application/vnd.github+json")
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// LatestRelease is the tag of the latest release of repo.
func (c *Client) LatestRelease(ctx context.Context, repo facts.Repo) (Version, error) {
	var r struct {
		TagName string `json:"tag_name"`
	}
	if err := c.getJSON(ctx, "/repos/"+repo.String()+"/releases/latest", nil, &r); err != nil {
		return Version{}, err
	}
	return ParseVersion(r.TagName)
}

// Commit is the commit ref names in repo now, a tag that moves too.
func (c *Client) Commit(ctx context.Context, repo facts.Repo, ref Version) (Version, error) {
	return c.commitOf(ctx, repo, ref.String())
}

// commitOf is the commit the ref named name is in repo now.
func (c *Client) commitOf(ctx context.Context, repo facts.Repo, name string) (Version, error) {
	var r struct {
		SHA string `json:"sha"`
	}
	if err := c.getJSON(ctx, "/repos/"+repo.String()+"/commits/"+name, nil, &r); err != nil {
		return Version{}, err
	}
	return ParseVersion(r.SHA)
}

// File is the content of path at ref; at the default branch when ref is
// zero.
func (c *Client) File(ctx context.Context, repo facts.Repo, ref Version, path Path) ([]byte, error) {
	var q url.Values
	if !ref.IsZero() {
		q = url.Values{"ref": {ref.String()}}
	}
	return c.get(ctx, c.apiURL("/repos/"+repo.String()+"/contents/"+path.String(), q), "application/vnd.github.raw")
}

// Exists is nil when repo has path, a file or a directory, at ref.
func (c *Client) Exists(ctx context.Context, repo facts.Repo, ref Version, path Path) error {
	_, err := c.get(ctx, c.apiURL("/repos/"+repo.String()+"/contents/"+path.String(), url.Values{"ref": {ref.String()}}), "application/vnd.github+json")
	if err != nil {
		return fmt.Errorf("%s has no %s at %s: %w", repo, path, ref, err)
	}
	return nil
}

// ChangedFiles are the files that differ between base and head, a renamed
// file by both its names, and how many files the API listed: it lists
// MaxCompareFiles at most, so with that many it cannot tell the rest.
func (c *Client) ChangedFiles(ctx context.Context, repo facts.Repo, base, head Version) ([]string, int, error) {
	var r struct {
		Files []struct {
			Filename         string `json:"filename"`
			PreviousFilename string `json:"previous_filename"`
		} `json:"files"`
	}
	if err := c.getJSON(ctx, "/repos/"+repo.String()+"/compare/"+base.String()+"..."+head.String(), nil, &r); err != nil {
		return nil, 0, err
	}
	var out []string
	for _, f := range r.Files {
		out = append(out, f.Filename)
		if f.PreviousFilename != "" {
			out = append(out, f.PreviousFilename)
		}
	}
	return out, len(r.Files), nil
}

// Item is an advisory or an item of the changelog: when it was published,
// and a line that names it.
type Item struct {
	Published time.Time
	Text      string
}

// AdvisoriesSince are the advisories of the actions ecosystem published
// after since. The API takes a day, so it asks from the day of since and
// leaves out the earlier ones itself.
func (c *Client) AdvisoriesSince(ctx context.Context, since time.Time) ([]Item, error) {
	q := url.Values{"ecosystem": {"actions"}, "published": {">=" + since.UTC().Format(time.DateOnly)}, "per_page": {"100"}}
	var rs []struct {
		GHSAID      string    `json:"ghsa_id"`
		PublishedAt time.Time `json:"published_at"`
		Summary     string    `json:"summary"`
	}
	if err := c.getJSON(ctx, "/advisories", q, &rs); err != nil {
		return nil, err
	}
	if len(rs) == 100 {
		return nil, errors.New("100 advisories or more: read them by hand and move checked-on")
	}
	var out []Item
	for _, r := range rs {
		if r.PublishedAt.After(since) {
			out = append(out, Item{r.PublishedAt, r.GHSAID + " " + r.Summary})
		}
	}
	return out, nil
}

// maxFeedPages bounds the pages of the feed read at once.
const maxFeedPages = 50

// ChangelogSince are the items of the Actions changelog published after
// since, the newest first: the items of the changelog feed with the label
// Actions. It reads the pages of the feed until one reaches since; a page
// that is not there (404) before that is an error, as the whole changelog
// does not end after a recent since. A first page with no item is an
// error: the feed has moved or broken, not gone quiet. A page whose first
// item is the first item of the page before is an error too: the feed has
// moved to a place that does not take the page number.
func (c *Client) ChangelogSince(ctx context.Context, since time.Time) ([]Item, error) {
	var out []Item
	first := ""
	for page := 1; page <= maxFeedPages; page++ {
		u := *c.feed
		if page > 1 {
			u.RawQuery = url.Values{"paged": {strconv.Itoa(page)}}.Encode()
		}
		b, err := c.get(ctx, &u, "application/rss+xml")
		var se *statusError
		if page > 1 && errors.As(err, &se) && se.status == http.StatusNotFound {
			// the whole changelog does not end after a recent since: the
			// feed moved or does not take the page number
			return nil, fmt.Errorf("%s: HTTP 404 before an item published on or before %s", u.String(), since.Format(time.RFC3339))
		}
		if err != nil {
			return nil, err
		}
		var feed struct {
			Items []struct {
				Title      string `xml:"title"`
				Link       string `xml:"link"`
				PubDate    string `xml:"pubDate"`
				Categories []struct {
					Domain string `xml:"domain,attr"`
					Text   string `xml:",chardata"`
				} `xml:"category"`
			} `xml:"channel>item"`
		}
		if err := xml.Unmarshal(b, &feed); err != nil {
			return nil, err
		}
		if len(feed.Items) == 0 {
			if page == 1 {
				return nil, fmt.Errorf("%s has no item", u.String())
			}
			return out, nil
		}
		key := feed.Items[0].Link + " " + feed.Items[0].PubDate
		if key == first {
			return nil, fmt.Errorf("%s repeats the page before: the feed does not take the page number", u.String())
		}
		first = key
		for _, it := range feed.Items {
			t, err := time.Parse(time.RFC1123Z, it.PubDate)
			if err != nil {
				return nil, fmt.Errorf("the item %q: %w", it.Title, err)
			}
			if !t.After(since) {
				return out, nil
			}
			for _, cat := range it.Categories {
				if cat.Domain == "changelog-label" && strings.TrimSpace(cat.Text) == changelogLabel {
					out = append(out, Item{t, it.Title + " " + it.Link})
					break
				}
			}
		}
	}
	return nil, fmt.Errorf("the feed has more than %d pages after %s", maxFeedPages, since.Format(time.DateOnly))
}

// Release is a release of a repository: its tag and when it was published.
type Release struct {
	Tag       Version
	Published time.Time
}

// ReleasesSince are the releases of repo published at since or later,
// drafts left out.
func (c *Client) ReleasesSince(ctx context.Context, repo facts.Repo, since time.Time) ([]Release, error) {
	var out []Release
	for page := 1; ; page++ {
		var rs []struct {
			TagName     string     `json:"tag_name"`
			Draft       bool       `json:"draft"`
			PublishedAt *time.Time `json:"published_at"`
		}
		q := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}}
		if err := c.getJSON(ctx, "/repos/"+repo.String()+"/releases", q, &rs); err != nil {
			return nil, err
		}
		for _, r := range rs {
			if r.Draft || r.PublishedAt == nil || r.PublishedAt.UTC().Before(since) {
				continue
			}
			tag, err := ParseVersion(r.TagName)
			if err != nil {
				return nil, err
			}
			out = append(out, Release{tag, *r.PublishedAt})
		}
		if len(rs) < 100 {
			return out, nil
		}
	}
}
