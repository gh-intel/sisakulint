// Package commandtest checks that the commands a test needs are installed
// where it runs.
package commandtest

import (
	"os/exec"
	"testing"
)

// Need stops the test as failed, naming the command, when PATH does not
// have it. The test is not skipped: a skip would look like a pass.
func Need(t testing.TB, command string) {
	t.Helper()
	if _, err := exec.LookPath(command); err != nil {
		t.Fatalf("%s is not installed: this test needs it", command)
	}
}
