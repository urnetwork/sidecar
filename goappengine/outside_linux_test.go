//go:build linux && !android && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What this process holds open, each by what the system says it is: a path, or a socket or pipe with its number.
func heldOpen(t *testing.T) map[string]bool {
	t.Helper()
	const directory = "/proc/self/fd"
	descriptors, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	for _, descriptor := range descriptors {
		// the directory's own is closed by now
		if what, err := os.Readlink(directory + "/" + descriptor.Name()); err == nil {
			held[what] = true
		}
	}
	return held
}

// While a file serves visitors, one of whom doesn't read, and has a file of its own open, this process holds no port, no
// socket and no file for it that it didn't hold before (WASM-18). What joins the two is memory alone.
func TestAFileIsJoinedToNothingOutside(t *testing.T) {
	engine, err := testEngine()
	if err != nil {
		t.Fatal(err)
	}
	// an engine writes what it compiles into its directory, so that is done before
	newTestRun(t, "return").run(t, t.Context())
	engine.compiles.Wait()
	before := heldOpen(t)
	compare := func(when string) {
		for what := range heldOpen(t) {
			if !before[what] {
				t.Errorf("%s, this process holds %s", when, what)
			}
		}
	}

	server := startTestServer(t)
	if _, err := server.visit("/much"); err != nil {
		t.Fatal(err)
	}
	compare("beside a visitor who doesn't read")
	server.wantPage(t, "beside a visitor who doesn't read")
	compare("beside two visitors")
	server.stop()
	if end := <-server.ended; end.Reason != sidecar.GoAppEndStopped {
		t.Errorf("%+v\n%s", end, server.stderr.String())
	}
	compare("once the file has ended")
}
