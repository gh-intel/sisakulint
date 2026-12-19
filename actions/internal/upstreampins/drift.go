package upstreampins

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Drift is a check whose upstream moved past what pins.json checked.
// Latest is the upstream's latest: a tag, a sha256 or a list of items.
type Drift struct {
	Check  ID
	Latest string
	Detail string
}

func (d Drift) String() string {
	return fmt.Sprintf("%s: %s (latest %s)", d.Check, d.Detail, d.Latest)
}

// pathsDrift is the drift of ch, whose upstream moved from Checked to
// latest, when the compare changes a file under its paths.
func pathsDrift(ctx context.Context, c *Client, ch Check, latest Version) (*Drift, error) {
	names, n, err := c.ChangedFiles(ctx, ch.Repo, ch.Checked, latest)
	if err != nil {
		return nil, err
	}
	if n >= MaxCompareFiles {
		return &Drift{ch.ID, latest.String(), fmt.Sprintf("%s...%s of %s changes %d files or more, so the compare cannot tell the paths: look at them by hand", ch.Checked, latest, ch.Repo, MaxCompareFiles)}, nil
	}
	var hit []string
	for _, f := range names {
		for _, p := range ch.Paths {
			if p.Contains(f) {
				hit = append(hit, f)
				break
			}
		}
	}
	if hit == nil {
		return nil, nil
	}
	return &Drift{ch.ID, latest.String(), fmt.Sprintf("%s...%s of %s changes %s", ch.Checked, latest, ch.Repo, strings.Join(hit, ", "))}, nil
}

// Find compares ch with its upstream: nil when the upstream has not moved
// past what pins.json checked.
func Find(ctx context.Context, c *Client, ch Check) (*Drift, error) {
	switch ch.Method {
	case MethodReleaseFile:
		// the copy is of the file at pinned: a digest of another release
		// would be compared with nothing
		pinned, err := c.File(ctx, ch.Repo, ch.Pinned, ch.Paths[0])
		if err != nil {
			return nil, err
		}
		if d := DigestOf(pinned); d != ch.Digest {
			return nil, fmt.Errorf("check %s: %s of %s at %s has sha256 %s, not the sha256 of pins.json", ch.ID, ch.Paths[0], ch.Repo, ch.Pinned, d)
		}
		latest, err := c.LatestRelease(ctx, ch.Repo)
		if err != nil || latest == ch.Checked {
			return nil, err
		}
		now, err := c.File(ctx, ch.Repo, latest, ch.Paths[0])
		if err != nil {
			return nil, err
		}
		seen, err := c.File(ctx, ch.Repo, ch.Checked, ch.Paths[0])
		if err != nil {
			return nil, err
		}
		if DigestOf(now) == DigestOf(seen) {
			return nil, nil
		}
		return &Drift{ch.ID, latest.String(), fmt.Sprintf("%s of %s differs between %s and %s", ch.Paths[0], ch.Repo, ch.Checked, latest)}, nil
	case MethodReleasePaths, MethodTagPaths:
		// a path the repository does not have is a typo in pins.json,
		// which would never drift
		for _, p := range ch.Paths {
			if err := c.Exists(ctx, ch.Repo, ch.Checked, p); err != nil {
				return nil, fmt.Errorf("check %s: %w", ch.ID, err)
			}
		}
		var latest Version
		var err error
		if ch.Method == MethodTagPaths {
			latest, err = c.Commit(ctx, ch.Repo, ch.Pinned)
		} else {
			latest, err = c.LatestRelease(ctx, ch.Repo)
		}
		if err != nil || latest == ch.Checked {
			return nil, err
		}
		return pathsDrift(ctx, c, ch, latest)
	case MethodRelease:
		// by when, not by the latest's name: a floating major tag (v3) may
		// stay the latest release while it moves to new commits
		rs, err := c.ReleasesSince(ctx, ch.Repo, ch.CheckedOn)
		if err != nil {
			return nil, err
		}
		var tags []string
		for _, r := range rs {
			if r.Published.After(ch.CheckedOn) {
				tags = append(tags, r.Tag.String())
			}
		}
		if tags == nil {
			return nil, nil
		}
		return &Drift{ch.ID, tags[0], fmt.Sprintf("%s has releases after %s (checked %s): %s", ch.Repo, ch.CheckedOn.Format(time.RFC3339), ch.Checked, strings.Join(tags, ", "))}, nil
	case MethodAdvisories, MethodChangelog:
		ask := c.AdvisoriesSince
		if ch.Method == MethodChangelog {
			ask = c.ChangelogSince
		}
		items, err := ask(ctx, ch.CheckedOn)
		if err != nil || len(items) == 0 {
			return nil, err
		}
		var lines []string
		for _, it := range items {
			lines = append(lines, it.Published.Format(time.DateOnly)+" "+it.Text)
		}
		return &Drift{ch.ID, items[0].Published.Format(time.DateOnly), fmt.Sprintf("%d new after %s:\n  %s", len(items), ch.CheckedOn.Format(time.DateOnly), strings.Join(lines, "\n  "))}, nil
	case MethodSecurityLabAdvisories:
		return securityLabDrift(ctx, c, ch)
	}
	return nil, fmt.Errorf("check %s: %s is not compared by Find", ch.ID, ch.Method)
}

// securityLabDrift is the drift of ch when the feed has entries that are
// not among the names checked. When none of the entries is among them,
// more entries than the feed holds may have come since the check: an error,
// so that the list is read by hand.
func securityLabDrift(ctx context.Context, c *Client, ch Check) (*Drift, error) {
	entries, err := c.SecurityLabAdvisories(ctx)
	if err != nil {
		return nil, err
	}
	var lines, names []string
	latest := ""
	for _, e := range entries {
		names = append(names, fmt.Sprintf("%q", e.Name.String()))
		if slices.Contains(ch.CheckedAdvisories, e.Name) {
			continue
		}
		if day := e.Published.Format(time.DateOnly); day > latest {
			latest = day
		}
		lines = append(lines, e.Published.Format(time.DateOnly)+" "+e.Title+" "+e.URL)
	}
	if len(lines) == 0 {
		return nil, nil
	}
	if len(lines) == len(entries) {
		return nil, fmt.Errorf("check %s: none of the entries of the feed is in checked, so entries may have come and gone unseen: read https://securitylab.github.com/advisories/ by hand, then write the names of the feed in checked_advisories", ch.ID)
	}
	return &Drift{ch.ID, latest, fmt.Sprintf("%d new entries of the feed:\n  %s\n  checked_advisories to write: %s", len(lines), strings.Join(lines, "\n  "), strings.Join(names, ", "))}, nil
}
