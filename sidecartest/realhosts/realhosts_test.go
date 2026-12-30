package realhosts

import (
	"errors"
	"net"
	"net/http"
	"slices"
	"testing"
)

func TestNoTestReachesARealHost(t *testing.T) {
	Check(t)
}

// A test's failures and its cleanups, kept instead of run.
type recordedTest struct {
	testing.TB
	errors   int
	cleanups []func()
}

func (self *recordedTest) Helper() {}

func (self *recordedTest) Errorf(string, ...any) {
	self.errors += 1
}

func (self *recordedTest) Cleanup(cleanup func()) {
	self.cleanups = append(self.cleanups, cleanup)
}

func (self *recordedTest) end() {
	for _, cleanup := range slices.Backward(self.cleanups) {
		cleanup()
	}
}

// A test that dials its stand-in alone passes. One that asks for a real host fails at its end, though its client kept
// the error for itself.
func TestStandInsOnlyFailsForARealHost(t *testing.T) {
	for _, c := range []struct {
		url    string
		errors int
	}{
		{url: "https://192.0.2.7/", errors: 1},
		{url: "https://api.example/"},
	} {
		test := &recordedTest{TB: t}
		StandInsOnly(test)
		if response, err := http.Get(c.url); err == nil {
			response.Body.Close()
			t.Fatalf("%s was reached", c.url)
		}
		test.end()
		if test.errors != c.errors {
			t.Errorf("%s: %d errors, want %d", c.url, test.errors, c.errors)
		}
	}
}

// The guard is off for a live test alone, and on again after it.
func TestLiveEndsWithItsTest(t *testing.T) {
	test := &recordedTest{TB: t}
	Live(test)
	if liveTests.Load() != 1 {
		t.Fatal("a live test is under the guard")
	}
	test.end()
	Check(t)
}

// A lookup's end is the resolver's own kind of error, as for a name that no server knows.
func TestAnUnknownNameIsNotFound(t *testing.T) {
	_, err := net.DefaultResolver.LookupHost(t.Context(), "nothing.invalid")
	if notFound := (*net.DNSError)(nil); !errors.As(err, &notFound) || !notFound.IsNotFound {
		t.Errorf("%v", err)
	}
}
