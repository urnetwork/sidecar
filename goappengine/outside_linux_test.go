//go:build linux && !android && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/wire"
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

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := newTestRun(t, "serve")
	run.pipe.serve = func(app *wire.Pipe, area string, stream *wire.Stream) {
		defer cancel()
		if err := wire.ReadHead(stream, &wire.RequestHead{}); err != nil || area != wire.AreaTls {
			t.Errorf("a request of %s: %v", area, err)
			return
		}
		if err := wire.WriteMessage(stream, &wire.AnswerHead{Result: []byte(`{"url":"https://notes.net.example","audience":"members"}`)}, nil); err != nil {
			t.Error(err)
			return
		}
		visit := func(path string) *http.Response {
			visitor, err := app.OpenUnder(stream)
			if err != nil {
				t.Error(err)
				return nil
			}
			if err := wire.WriteMessage(visitor, &wire.VisitorHead{}, []byte("GET "+path+" HTTP/1.1\r\nHost: notes.net.example\r\n\r\n")); err != nil {
				t.Error(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(visitor), nil)
			if err != nil {
				t.Errorf("%s: %v", path, err)
				return nil
			}
			return response
		}
		if visit("/much") == nil {
			return
		}
		compare("beside a visitor who doesn't read")
		if quick := visit("/"); quick != nil {
			content := make([]byte, 4)
			if _, err := io.ReadFull(quick.Body, content); err != nil || string(content) != "page" {
				t.Errorf("another visitor gets %q, %v", content, err)
			}
			compare("beside two visitors")
		}
	}
	if end := run.run(t, ctx); end.Reason != sidecar.GoAppEndStopped {
		t.Errorf("%+v\n%s", end, run.stderr.String())
	}
	compare("once the file has ended")
}
