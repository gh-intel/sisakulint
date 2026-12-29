package job

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/gh-intel/sisakulint/actions/attacker"
)

// TestReachesPrivilege: a job that has a privilege, and the jobs that it
// needs, directly or through other jobs.
func TestReachesPrivilege(t *testing.T) {
	const a = "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
	for _, c := range []struct{ name, src, want string }{
		{"no scopes", "permissions: {}\n" + a, ""},
		{"read", "permissions: {contents: read}\n" + a, ""},
		{"unwritten", a, "a"},
		{"write", "permissions: {contents: write}\n" + a, "a"},
		{"write-all", "permissions: write-all\n" + a, "a"},
		{"id-token", "permissions: {id-token: write}\n" + a, "a"},
		{"id-token none", "permissions: {id-token: none}\n" + a, ""},
		{"the job's permissions win", "permissions: {id-token: write}\n" + strings.Replace(a, "    steps:", "    permissions: {}\n    steps:", 1), ""},
		{"secret in the env of the workflow", "permissions: {}\nenv: {K: '${{ secrets.K }}'}\n" + a, "a"},
		{"secret of a step", "permissions: {}\n" + a + "        env: {K: \"${{ secrets['K'] }}\"}\n", "a"},
		{"every secret", "permissions: {}\n" + a + "        env: {K: '${{ toJSON(secrets) }}'}\n", "a"},
		{"the token alone", "permissions: {}\n" + a + "        env: {K: '${{ secrets.GITHUB_TOKEN }}'}\n", ""},
		{"self-hosted", "permissions: {}\n" + strings.Replace(a, "ubuntu-latest", "self-hosted", 1), "a"},
		{"a label not of GitHub", "permissions: {}\n" + strings.Replace(a, "ubuntu-latest", "blacksmith-4vcpu", 1), "a"},
		{"needed by one that writes", "permissions: {}\n" + a + "  b:\n    needs: a\n    runs-on: ubuntu-latest\n    permissions: {contents: write}\n    steps:\n      - run: gh release create\n", "a b"},
		{"needed through another, in another case", "permissions: {}\n" + a + "  b:\n    needs: [A]\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n  c:\n    needs: b\n    runs-on: ubuntu-latest\n    permissions: {id-token: write}\n    steps:\n      - run: npm publish\n", "a b c"},
		{"beside one that writes", "permissions: {}\n" + a + "  b:\n    runs-on: ubuntu-latest\n    permissions: {contents: write}\n    steps:\n      - run: gh release create\n", "b"},
	} {
		w := parse(t, "on: workflow_dispatch\n"+c.src)
		got := slices.Sorted(maps.Keys(ReachesPrivilege(w, Analyze(w, attacker.Table{}))))
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %q, want %q", c.name, s, c.want)
		}
	}
}

// TestReachesPrivilegeBounded: each job is read once, however many jobs need
// it: layers of jobs that each need every job of the layer before.
func TestReachesPrivilegeBounded(t *testing.T) {
	const layers, width = 30, 8
	var b strings.Builder
	b.WriteString("on: workflow_dispatch\npermissions: {}\njobs:\n")
	for l := range layers {
		for i := range width {
			fmt.Fprintf(&b, "  j%d_%d:\n    runs-on: ubuntu-latest\n", l, i)
			if l > 0 {
				b.WriteString("    needs: [")
				for k := range width {
					fmt.Fprintf(&b, "j%d_%d, ", l-1, k)
				}
				b.WriteString("]\n")
			}
			if l == layers-1 {
				b.WriteString("    permissions: {contents: write}\n")
			}
			b.WriteString("    steps:\n      - run: make\n")
		}
	}
	w := parse(t, b.String())
	if got := len(ReachesPrivilege(w, Analyze(w, attacker.Table{}))); got != layers*width {
		t.Errorf("%d jobs, want %d", got, layers*width)
	}
}
