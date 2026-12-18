package evsservice

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Exercise only the ordinary application reader. The synthetic request has
// no route, network, provider, credentials, or response writer.
func TestEvsBoundedBodyObservation(t *testing.T) {
	for _, test := range []struct {
		name               string
		observed, answered bool
		want               int
	}{
		{name: "ordinary"},
		{name: "before reply", observed: true, want: 1},
		{name: "already answered", observed: true, answered: true},
	} {
		// each case in its own call, so its defers run before the next
		func() {
			const wire = "POST / HTTP/1.1\r\nHost: evs-store.invalid\r\nContent-Length: 5\r\n\r\nhello"
			parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			defer parsed.Body.Close()
			request := &EvsRequest{
				engine: &EvsEngine{settings: &EvsSettings{RequestBodyMaxByteCount: 5}},
				Http:   parsed, answered: test.answered,
			}
			calls := 0
			if test.observed {
				var end func()
				request.Http, end = sidecar.StorageBodyObserve(parsed, func() {
					calls++
					if request.requestByteCount != 5 || request.answered {
						t.Errorf("%s: observation outside the bounded read success path", test.name)
					}
				})
				if end == nil {
					t.Fatalf("%s: missing dispatch", test.name)
				}
				defer end()
			}
			data, ok := request.ReadBody(10)
			if !ok || string(data) != "hello" || request.requestByteCount != 5 || request.answered != test.answered || calls != test.want {
				t.Fatalf("%s: read %q, success %v, bytes %d, answered %v, observations %d", test.name, data, ok, request.requestByteCount, request.answered, calls)
			}
		}()
	}
}

// The local EVS engine installs MeterTransfer. Exercise the actual wrapper
// and its pending counter without a caller, a batcher worker or any debit.
func TestEvsBoundedBodyTransfer(t *testing.T) {
	for _, test := range []struct {
		name                      string
		observed, extra, replaced bool
		want                      int
	}{
		{name: "ordinary"},
		{name: "observed", observed: true, want: 1},
		{name: "extra wrapper", observed: true, extra: true},
		{name: "new reader", observed: true, replaced: true},
	} {
		// each case in its own call, so its defers run before the next
		func() {
			const wire = "POST / HTTP/1.1\r\nHost: evs-store.invalid\r\nContent-Length: 5\r\n\r\nhello"
			parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			defer parsed.Body.Close()
			calls := 0
			if test.observed {
				var end func()
				parsed, end = sidecar.StorageBodyObserve(parsed, func() { calls++ })
				if end == nil {
					t.Fatalf("%s: missing dispatch", test.name)
				}
				defer end()
			}
			var counter *transferMeterWriter
			handler := MeterTransfer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wrapped, ok := r.Body.(*transferMeterBody)
				if !ok || wrapped.ReadCloser != parsed.Body || wrapped.writer != w {
					t.Fatalf("%s: the transfer wrapper lost the original reader or writer", test.name)
				}
				counter = wrapped.writer
				if test.replaced {
					// A second reader of the same content has its own identity.
					wrapped.ReadCloser = io.NopCloser(strings.NewReader("hello"))
				}
				if test.extra {
					r.Body = io.NopCloser(r.Body)
				}
				request := &EvsRequest{
					engine: &EvsEngine{settings: &EvsSettings{RequestBodyMaxByteCount: 5}},
					Http:   r, Writer: w,
				}
				data, ok := request.ReadBody(5)
				if !ok || string(data) != "hello" || request.requestByteCount != 5 || calls != test.want {
					t.Fatalf("%s: read %q, success %v, bytes %d, observations %d", test.name, data, ok, request.requestByteCount, calls)
				}
			}), new(UsageBatcher), nil, nil)
			handler.ServeHTTP(httptest.NewRecorder(), parsed)
			if counter == nil {
				t.Fatalf("%s: missing transfer counter", test.name)
			}
			counter.stateLock.Lock()
			counted := counter.pendingByteCount
			body := counter.partByteCounts[transferPartRequestBody]
			counter.stateLock.Unlock()
			// The pending total includes both heads, with an implicit 200 and Date on the empty reply.
			const reply = "HTTP/1.1 200 OK\r\nDate: " + http.TimeFormat + "\r\n\r\n"
			want := int64(len(wire) + len(reply))
			if body != 5 || counted != want || calls != test.want {
				t.Fatalf("%s: counted %d body bytes, %d transfer bytes (want %d), observations %d", test.name, body, counted, want, calls)
			}
		}()
	}
}
