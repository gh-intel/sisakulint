// Package upstreampins pins what the linter takes from other projects and
// finds, over the network, what changed there after it was checked. pins.json
// lists, with the version and the day it was checked and the files that
// depend on it: the paths of the actions/runner source, the releases of
// actions, the commit a tag points to, the copies of schemas (checked
// against their sha256 without the network) and the feeds of advisories and
// of the GitHub changelog.
//
// TestUpstreamPins (ACTIONS_UPSTREAM=1) fails for each change after the day
// a pin was checked. The weekly workflow upstream-drift.yaml runs it. When
// it fails, open a pull request in one of two ways:
//
//   - the change reaches the code: change the code and the data it reads to
//     match, then move verified_at (and commit, for a tag) of the pin;
//   - the change does not reach the code: move only verified_at (and commit)
//     of the pin to the day it was looked at, and say why in the description.
package upstreampins

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

//go:embed pins.json
var pinsJSON []byte

// Pins is the content of pins.json.
type Pins struct {
	Paths    []PathPin    `json:"paths"`
	Releases []ReleasePin `json:"releases"`
	Tags     []TagPin     `json:"tags"`
	Copies   []CopyPin    `json:"copies"`
	Feeds    []FeedPin    `json:"feeds"`
}

// PathPin pins the files of ref of Repo: a commit after VerifiedAt that
// changes a file under one of Paths is a change.
type PathPin struct {
	Repo       string    `json:"repo"`
	Ref        string    `json:"ref"`
	VerifiedAt time.Time `json:"verified_at"`
	Paths      []string  `json:"paths"`
	UsedBy     []string  `json:"used_by"`
}

// ReleasePin pins the releases of Repo: a release published after
// VerifiedAt is a change.
type ReleasePin struct {
	Repo       string    `json:"repo"`
	VerifiedAt time.Time `json:"verified_at"`
	UsedBy     []string  `json:"used_by"`
}

// TagPin pins the commit Tag of Repo points to.
type TagPin struct {
	Repo       string    `json:"repo"`
	Tag        string    `json:"tag"`
	Commit     string    `json:"commit"`
	VerifiedAt time.Time `json:"verified_at"`
	UsedBy     []string  `json:"used_by"`
}

// CopyPin pins a copy of a file of another project kept in this
// repository: Path, relative to the root of the module, has the digest
// SHA256.
type CopyPin struct {
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256"`
	Source     string    `json:"source"`
	VerifiedAt time.Time `json:"verified_at"`
}

// FeedPin pins a feed: an item published after VerifiedAt is a change.
// Kind is "advisories" (the GitHub REST API's list of advisories) or "rss".
type FeedPin struct {
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	URL        string    `json:"url"`
	VerifiedAt time.Time `json:"verified_at"`
}

// Load reads pins.json.
func Load() (Pins, error) {
	var p Pins
	if err := json.Unmarshal(pinsJSON, &p); err != nil {
		return Pins{}, fmt.Errorf("pins.json: %w", err)
	}
	return p, nil
}

// CheckCopy is why the copy cp is not what was checked, or "" when it is.
// root is the root of the module.
func CheckCopy(root string, cp CopyPin) string {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(cp.Path)))
	if err != nil {
		return fmt.Sprintf("%s: %v", cp.Path, err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != cp.SHA256 {
		return fmt.Sprintf("%s has the sha256 %s, pins.json has %s: change both together", cp.Path, got, cp.SHA256)
	}
	return ""
}
