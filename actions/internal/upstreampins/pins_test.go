package upstreampins

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// root is the root of this repository, from the directory of this package.
const root = "../../.."

// TestPins: pins.json reads, each used_by path is in this repository, and
// each copy of a release-file check has the sha256 of its pin, so that a
// copy changed without its pin (or a pin moved without its copy) fails
// without the network.
func TestPins(t *testing.T) {
	checks, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) == 0 {
		t.Fatal("pins.json has no check")
	}
	for _, c := range checks {
		// a checked_on in the future would leave out every release,
		// advisory and changelog item until then
		if c.CheckedOn.After(time.Now()) {
			t.Errorf("%s: checked_on %s is in the future", c.ID, c.CheckedOn.Format(time.RFC3339))
		}
		for _, p := range c.UsedBy {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p.String()))); err != nil {
				t.Errorf("%s: used_by %s: %v", c.ID, p, err)
			}
		}
		if c.Method != MethodReleaseFile {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(c.Copy.String())))
		if err != nil {
			t.Errorf("%s: %v", c.ID, err)
			continue
		}
		if strings.HasSuffix(c.Copy.String(), ".gz") {
			zr, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				t.Errorf("%s: %v", c.ID, err)
				continue
			}
			if b, err = io.ReadAll(zr); err != nil {
				t.Errorf("%s: %v", c.ID, err)
				continue
			}
		}
		if d := DigestOf(b); d != c.Digest {
			t.Errorf("%s: %s has sha256 %s, but pins.json says %s for %s of %s at %s", c.ID, c.Copy, d, c.Digest, c.Paths[0], c.Repo, c.Pinned)
		}
	}
}

// TestParse: an entry that lacks what its method compares, or that has
// what its method does not read, is an error, not a check that never
// drifts.
func TestParse(t *testing.T) {
	const ok = `[{"id": "x", "method": "release", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`
	if cs, err := parse([]byte(ok)); err != nil || len(cs) != 1 || cs[0].Method != MethodRelease {
		t.Fatalf("parse(ok) = %+v, %v", cs, err)
	}
	for name, s := range map[string]string{
		"unknown field":    `[{"id": "x", "method": "release", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"], "note": "y"}]`,
		"bad id":           `[{"id": "X", "method": "release", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"bad method":       `[{"id": "x", "method": "branch-file", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"not UTC":          `[{"id": "x", "method": "release", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T09:00:00+09:00", "used_by": ["actions"]}]`,
		"day only":         `[{"id": "x", "method": "release", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06", "used_by": ["actions"]}]`,
		"no used_by":       `[{"id": "x", "method": "release", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z"}]`,
		"no checked":       `[{"id": "x", "method": "release", "repo": "o/r", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"twice":            `[` + ok[1:len(ok)-1] + `,` + ok[1:len(ok)-1] + `]`,
		"file no copy":     `[{"id": "x", "method": "release-file", "repo": "o/r", "paths": ["a.json"], "pinned": "v1", "sha256": "` + strings.Repeat("a", 64) + `", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"paths no paths":   `[{"id": "x", "method": "release-paths", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"tag not a commit": `[{"id": "x", "method": "tag-paths", "repo": "o/r", "paths": ["a"], "pinned": "v1", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"feed with repo":   `[{"id": "x", "method": "changelog", "repo": "o/r", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"lab no names":     `[{"id": "x", "method": "security-lab-advisories", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"lab bad name":     `[{"id": "x", "method": "security-lab-advisories", "checked_advisories": ["GHSA-x"], "checked_on": "2026-10-06T00:00:00Z", "used_by": ["actions"]}]`,
		"dot path":         `[{"id": "x", "method": "release", "repo": "o/r", "checked": "v1", "checked_on": "2026-10-06T00:00:00Z", "used_by": ["../x"]}]`,
	} {
		if _, err := parse([]byte(s)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestUpstreamPins is the drift check of pins.json against GitHub, the
// Actions changelog and the feed of GitHub Security Lab. It runs only with
// ACTIONS_UPSTREAM=1 (with GH_TOKEN). doc.go says how to follow or skip a
// drift.
func TestUpstreamPins(t *testing.T) {
	if os.Getenv(EnvVar) != "1" {
		t.Skip(EnvVar + "=1 asks GitHub, the changelog and GitHub Security Lab")
	}
	checks, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(Token())
	for _, ch := range checks {
		d, err := Find(context.Background(), c, ch)
		if err != nil {
			t.Errorf("%s: %v", ch.ID, err)
			continue
		}
		if d != nil {
			var used []string
			for _, p := range ch.UsedBy {
				used = append(used, p.String())
			}
			t.Errorf("drift %s\n  rests on it: %s\n  follow it or skip it as the doc comment of package upstreampins says, and change pins.json", d, strings.Join(used, ", "))
		}
	}
}
