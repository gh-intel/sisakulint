package upstreampins

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gh-intel/sisakulint/actions/facts"
)

// Method is how a check compares what was checked with its upstream.
type Method int

const (
	// MethodReleaseFile compares a file at the latest release with the file
	// at the release last checked.
	MethodReleaseFile Method = iota + 1
	// MethodReleasePaths looks for changes under paths between the release
	// last checked and the latest release.
	MethodReleasePaths
	// MethodRelease looks for releases published after checked_on.
	MethodRelease
	// MethodTagPaths looks for changes under paths between the commit last
	// checked and the commit that a tag that moves (a major tag such as v1)
	// names now. Pinned is the tag; Checked is the commit.
	MethodTagPaths
	// MethodAdvisories looks for advisories of the actions ecosystem
	// published after checked_on.
	MethodAdvisories
	// MethodChangelog looks for items of the Actions changelog published
	// after checked_on.
	MethodChangelog
	// MethodSecurityLabAdvisories looks for entries of the feed of the
	// advisories of GitHub Security Lab that are not among the names
	// checked.
	MethodSecurityLabAdvisories
)

const methodLast = MethodSecurityLabAdvisories

var methodNames = [...]string{
	MethodReleaseFile:           "release-file",
	MethodReleasePaths:          "release-paths",
	MethodRelease:               "release",
	MethodTagPaths:              "tag-paths",
	MethodAdvisories:            "advisories",
	MethodChangelog:             "changelog",
	MethodSecurityLabAdvisories: "security-lab-advisories",
}

func (m Method) String() string {
	if m < MethodReleaseFile || m > methodLast {
		return fmt.Sprintf("Method(%d)", int(m))
	}
	return methodNames[m]
}

// ParseMethod reads the name of a Method.
func ParseMethod(s string) (Method, error) {
	for m := MethodReleaseFile; m <= methodLast; m++ {
		if methodNames[m] == s {
			return m, nil
		}
	}
	return 0, fmt.Errorf("%q is not a method", s)
}

// ID names a check: lowercase letters and digits in words joined by one
// hyphen. The zero ID is none.
type ID struct{ s string }

// ParseID checks s and makes the ID.
func ParseID(s string) (ID, error) {
	ok := s != "" && s[0] != '-' && s[len(s)-1] != '-' && !strings.Contains(s, "--")
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			ok = false
		}
	}
	if !ok {
		return ID{}, fmt.Errorf("%q is not a kebab-case ID", s)
	}
	return ID{s}, nil
}

func (i ID) String() string { return i.s }

// Path is a file or a directory of a repository: elements joined by a
// slash, none of them empty, a dot or two dots, and no space.
type Path struct{ s string }

// ParsePath checks s and makes the Path.
func ParsePath(s string) (Path, error) {
	if s == "" {
		return Path{}, errors.New("an empty path")
	}
	if strings.ContainsAny(s, " \t") {
		return Path{}, fmt.Errorf("%q has a space", s)
	}
	for _, e := range strings.Split(s, "/") {
		if e == "" || e == "." || e == ".." {
			return Path{}, fmt.Errorf("%q has an empty, . or .. element", s)
		}
	}
	return Path{s}, nil
}

func (p Path) String() string { return p.s }

// Contains is whether the file named file is p or is under p.
func (p Path) Contains(file string) bool {
	return file == p.s || strings.HasPrefix(file, p.s+"/")
}

// Version is a tag name or a full commit SHA of a repository. The zero
// Version is none.
type Version struct{ s string }

// ParseVersion reads a commit SHA or a name that git allows for a tag.
func ParseVersion(s string) (Version, error) {
	if _, err := facts.ParseSHA(s); err == nil {
		return Version{s}, nil
	}
	if _, err := facts.ParseRefName("refs/tags/" + s); err == nil {
		return Version{s}, nil
	}
	return Version{}, fmt.Errorf("%q is neither a tag name nor a commit SHA", s)
}

func (v Version) String() string { return v.s }

// IsZero is whether v is none.
func (v Version) IsZero() bool { return v.s == "" }

// Digest is the sha256 of a file. The zero Digest is none.
type Digest struct{ hex string }

// ParseDigest reads 64 lowercase hexadecimal digits.
func ParseDigest(s string) (Digest, error) {
	ok := len(s) == 64
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			ok = false
		}
	}
	if !ok {
		return Digest{}, fmt.Errorf("%q is not a sha256: 64 lowercase hexadecimal digits", s)
	}
	return Digest{s}, nil
}

// DigestOf is the sha256 of b.
func DigestOf(b []byte) Digest {
	sum := sha256.Sum256(b)
	return Digest{hex.EncodeToString(sum[:])}
}

func (d Digest) String() string { return d.hex }

// IsZero is whether d is none.
func (d Digest) IsZero() bool { return d.hex == "" }

// Check is one comparison of something this repository follows with its
// upstream: an entry of pins.json.
//
// Checked is the release last checked (release-file, release-paths,
// release) or the commit last checked (tag-paths). Pinned is the release
// the copy was taken from (release-file), the tag that moves (tag-paths),
// or, for release-paths and release, the release the code was first
// written against, which no comparison reads. Digest is the sha256 of the file at Pinned, and Copy is the
// file of this repository that has those bytes (Copy may be gzip
// compressed). CheckedAdvisories are the entries of the feed last checked
// (security-lab-advisories). CheckedOn is when the check was last done:
// releases, advisories and changelog items published after it are new.
// UsedBy are the files and directories of this repository that rest on
// the check.
type Check struct {
	ID                ID
	Method            Method
	Repo              facts.Repo
	Paths             []Path
	Pinned            Version
	Digest            Digest
	Copy              Path
	Checked           Version
	CheckedAdvisories []SecurityLabAdvisoryName
	CheckedOn         time.Time
	UsedBy            []Path
}

//go:embed pins.json
var pinsJSON []byte

// Load reads pins.json and checks each entry.
func Load() ([]Check, error) { return parse(pinsJSON) }

type rawCheck struct {
	ID                string   `json:"id"`
	Method            string   `json:"method"`
	Repo              string   `json:"repo"`
	Paths             []string `json:"paths"`
	Pinned            string   `json:"pinned"`
	SHA256            string   `json:"sha256"`
	Copy              string   `json:"copy"`
	Checked           string   `json:"checked"`
	CheckedAdvisories []string `json:"checked_advisories"`
	CheckedOn         string   `json:"checked_on"`
	UsedBy            []string `json:"used_by"`
}

func parse(b []byte) ([]Check, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var raws []rawCheck
	if err := dec.Decode(&raws); err != nil {
		return nil, err
	}
	var out []Check
	seen := map[ID]bool{}
	for i, r := range raws {
		c, err := r.check()
		if err != nil {
			return nil, fmt.Errorf("entry %d (%q): %w", i, r.ID, err)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("entry %d: the id %s is used twice", i, c.ID)
		}
		seen[c.ID] = true
		out = append(out, c)
	}
	return out, nil
}

func (r rawCheck) check() (Check, error) {
	var c Check
	var err error
	if c.ID, err = ParseID(r.ID); err != nil {
		return c, err
	}
	if c.Method, err = ParseMethod(r.Method); err != nil {
		return c, err
	}
	if c.CheckedOn, err = time.Parse(time.RFC3339, r.CheckedOn); err != nil {
		return c, fmt.Errorf("checked_on: %w", err)
	}
	if !strings.HasSuffix(r.CheckedOn, "Z") {
		return c, fmt.Errorf("checked_on %s is not in UTC (Z)", r.CheckedOn)
	}
	if len(r.UsedBy) == 0 {
		return c, errors.New("used_by is empty: name the files that rest on the check")
	}
	if c.UsedBy, err = paths(r.UsedBy); err != nil {
		return c, fmt.Errorf("used_by: %w", err)
	}
	feed := c.Method == MethodAdvisories || c.Method == MethodChangelog || c.Method == MethodSecurityLabAdvisories
	if feed {
		if r.Repo != "" || r.Paths != nil || r.Pinned != "" || r.SHA256 != "" || r.Copy != "" || r.Checked != "" {
			return c, fmt.Errorf("a %s check has only checked_on and used_by", c.Method)
		}
		if c.Method == MethodSecurityLabAdvisories {
			if len(r.CheckedAdvisories) == 0 {
				return c, errors.New("checked_advisories is empty")
			}
			for _, s := range r.CheckedAdvisories {
				n, err := ParseSecurityLabAdvisoryName(s)
				if err != nil {
					return c, err
				}
				c.CheckedAdvisories = append(c.CheckedAdvisories, n)
			}
		} else if r.CheckedAdvisories != nil {
			return c, errors.New("only a security-lab-advisories check has checked_advisories")
		}
		return c, nil
	}
	if r.CheckedAdvisories != nil {
		return c, errors.New("only a security-lab-advisories check has checked_advisories")
	}
	if c.Repo, err = facts.ParseRepo(r.Repo); err != nil {
		return c, err
	}
	if c.Checked, err = ParseVersion(r.Checked); err != nil {
		return c, fmt.Errorf("checked: %w", err)
	}
	if r.Pinned != "" {
		if c.Pinned, err = ParseVersion(r.Pinned); err != nil {
			return c, fmt.Errorf("pinned: %w", err)
		}
	}
	if c.Paths, err = paths(r.Paths); err != nil {
		return c, fmt.Errorf("paths: %w", err)
	}
	switch c.Method {
	case MethodReleaseFile:
		if len(c.Paths) != 1 || c.Pinned.IsZero() || r.SHA256 == "" || r.Copy == "" {
			return c, errors.New("a release-file check has one path, pinned, sha256 and copy")
		}
		if c.Digest, err = ParseDigest(r.SHA256); err != nil {
			return c, err
		}
		if c.Copy, err = ParsePath(r.Copy); err != nil {
			return c, fmt.Errorf("copy: %w", err)
		}
	case MethodReleasePaths, MethodTagPaths:
		if len(c.Paths) == 0 {
			return c, fmt.Errorf("a %s check has paths", c.Method)
		}
		if c.Method == MethodTagPaths {
			if c.Pinned.IsZero() {
				return c, errors.New("a tag-paths check has the tag in pinned")
			}
			if _, err := facts.ParseSHA(c.Checked.String()); err != nil {
				return c, fmt.Errorf("a tag-paths check has a commit SHA in checked: %w", err)
			}
		}
	case MethodRelease:
		if len(c.Paths) != 0 {
			return c, errors.New("a release check has no paths")
		}
	}
	if c.Method != MethodReleaseFile && (r.SHA256 != "" || r.Copy != "") {
		return c, errors.New("only a release-file check has sha256 and copy")
	}
	return c, nil
}

func paths(ss []string) ([]Path, error) {
	var out []Path
	for _, s := range ss {
		p, err := ParsePath(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
