//go:build !ios_extension && !sidecar_http

// The host's build tokens over a scripted pipe, so their count is tested on every machine. What Linux's own pipe holds is
// tested in harness_host_jobserver_linux_test.go.
package sidecar

import "testing"

// A pipe that holds a count of tokens and nothing else.
type harnessTestJobPipe struct{ tokenCount int }

func (self *harnessTestJobPipe) take() (bool, error) {
	if self.tokenCount == 0 {
		return false, nil
	}
	self.tokenCount -= 1
	return true, nil
}

func (self *harnessTestJobPipe) give() error {
	self.tokenCount += 1
	return nil
}

func (self *harnessTestJobPipe) path() string { return "jobs" }

func (self *harnessTestJobPipe) close() error { return nil }

// A build killed with tokens it had borrowed returns none. The host has all of them again once its last shell ends, no
// sooner, as another shell's build may still hold some, and never more than its cores.
func TestHarnessHostsJobTokensComeBackWithTheLastShell(t *testing.T) {
	const cores = 4
	pipe := &harnessTestJobPipe{tokenCount: cores}
	tokens := &harnessJobTokens{pipe: pipe, cores: cores}
	acquire := func(what string, want bool) {
		t.Helper()
		if _, ok, err := tokens.acquire(nil, cores); err != nil || ok != want {
			t.Fatalf("%s: a token %t, %v", what, ok, err)
		}
	}
	release := func() {
		t.Helper()
		if err := tokens.release(); err != nil {
			t.Fatal(err)
		}
	}
	acquire("the first shell", true)
	acquire("the second shell", true)
	// a child build of the first borrows what is left and is killed
	pipe.tokenCount = 0
	release()
	if pipe.tokenCount != 1 {
		t.Fatalf("%d tokens in the pipe beside a shell that still runs, 1 wanted", pipe.tokenCount)
	}
	release()
	if pipe.tokenCount != cores {
		t.Fatalf("%d tokens in the pipe once no shell runs, %d wanted", pipe.tokenCount, cores)
	}
	for range cores {
		acquire("a shell after the kill", true)
	}
	acquire("one shell more than the cores", false)
	for range cores {
		release()
	}
	if pipe.tokenCount != cores {
		t.Fatalf("%d tokens in the pipe in the end, %d wanted", pipe.tokenCount, cores)
	}
}
