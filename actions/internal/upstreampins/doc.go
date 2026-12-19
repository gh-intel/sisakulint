// Package upstreampins is the drift check of the things sisakulint follows
// from other projects that no table test of their own checks: schema files
// copied from a release (actions/languageservices, actions/runner,
// octokit/openapi-webhooks), files of the runner whose behaviour the code
// follows, releases of actions whose behaviour the code follows, the tag v1
// of anthropics/claude-code-action, and three feeds (the advisories of the
// actions ecosystem, the Actions changelog, and the advisories of GitHub
// Security Lab). The tables of releases of actions/prcode and
// actions/artifact are checked by actions/internal/releasetable instead.
//
// pins.json lists the checks. Each check names what it compares
// (Method), what was last checked (checked, checked_on), and the files of
// this repository that rest on it (used_by). TestPins checks the shape of
// pins.json without the network: that each used_by path exists and that
// each copy has the sha256 of its pin. TestUpstreamPins asks the network,
// so it runs only with ACTIONS_UPSTREAM=1: it fails for each check whose
// upstream moved past what was checked.
//
// When TestUpstreamPins fails for a check, follow the drift or skip it,
// and change pins.json in either case:
//
//   - Follow: take the new file or read the changed files, update the copy
//     and the code that rests on it (used_by), and run go generate when a
//     schema changed. Then set pinned, sha256, checked and checked_on.
//   - Skip: when the change does not change what the code reads, set
//     checked and checked_on to what was read, and say in the pull request
//     which files changed and why the code does not need them.
//
// checked_on is an RFC 3339 time in UTC: the releases, advisories and
// changelog items published after it are new.
//
// Where things are:
//
//	pins.go         Method, ID, Path, Version, Digest, Check, Load
//	client.go       Client: the GitHub API, the changelog feed and the feed
//	                of the advisories of GitHub Security Lab
//	securitylab.go  SecurityLabAdvisory, SecurityLabAdvisoryName
//	drift.go        Drift, Find: whether the upstream of a check moved
package upstreampins
