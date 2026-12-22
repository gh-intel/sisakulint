package commandtest

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// recorder is a testing.TB that keeps the text of Fatalf and, as a real
// one does, ends its goroutine there.
type recorder struct {
	testing.TB
	fatal string
}

func (r *recorder) Helper() {}

func (r *recorder) Fatalf(format string, args ...any) {
	r.fatal = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// need runs Need as a test of its own would, and returns the text it failed
// with and whether it returned.
func need(command string) (fatal string, returned bool) {
	r := &recorder{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Need(r, command)
		returned = true
	}()
	<-done
	return r.fatal, returned
}

// TestNeed: a command PATH does not have stops the test with its name in
// the text, and one it has does not.
func TestNeed(t *testing.T) {
	t.Setenv("PATH", "")
	want := "jq is not installed: this test needs it"
	if fatal, returned := need("jq"); fatal != want || returned {
		t.Errorf("with an empty PATH: %q, returned %v; want %q and no return", fatal, returned, want)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "jq"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if fatal, returned := need("jq"); fatal != "" || !returned {
		t.Errorf("with jq in PATH: %q, returned %v; want no failure", fatal, returned)
	}
}
