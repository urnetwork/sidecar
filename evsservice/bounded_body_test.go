package evsservice

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/internal/storagebody"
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
		t.Run(test.name, func(t *testing.T) {
			const wire = "POST / HTTP/1.1\r\nHost: evs-store.invalid\r\nContent-Length: 5\r\n\r\nhello"
			parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatal(err)
			}
			defer parsed.Body.Close()
			request := &EvsRequest{
				engine: &EvsEngine{settings: &EvsSettings{RequestBodyMaxByteCount: 5}},
				Http:   parsed, answered: test.answered,
			}
			calls := 0
			if test.observed {
				var end func()
				request.Http, end = storagebody.Observe(parsed, func() {
					calls++
					if request.requestByteCount != 5 || request.answered {
						t.Error("observation outside the bounded read success path")
					}
				})
				if end == nil {
					t.Fatal("missing dispatch")
				}
				defer end()
			}
			data, ok := request.ReadBody(10)
			if !ok || string(data) != "hello" || request.requestByteCount != 5 || request.answered != test.answered || calls != test.want {
				t.Fatalf("read %q, success %v, bytes %d, answered %v, observations %d", data, ok, request.requestByteCount, request.answered, calls)
			}
		})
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
		t.Run(test.name, func(t *testing.T) {
			const wire = "POST / HTTP/1.1\r\nHost: evs-store.invalid\r\nContent-Length: 5\r\n\r\nhello"
			parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatal(err)
			}
			defer parsed.Body.Close()
			calls := 0
			if test.observed {
				var end func()
				parsed, end = storagebody.Observe(parsed, func() { calls++ })
				if end == nil {
					t.Fatal("missing dispatch")
				}
				defer end()
			}
			var counter *transferMeterWriter
			handler := MeterTransfer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wrapped, ok := r.Body.(*transferMeterBody)
				if !ok || wrapped.ReadCloser != parsed.Body || wrapped.writer != w {
					t.Fatal("the transfer wrapper lost the original reader or writer")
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
					t.Fatalf("read %q, success %v, bytes %d, observations %d", data, ok, request.requestByteCount, calls)
				}
			}), new(UsageBatcher), nil, nil)
			handler.ServeHTTP(httptest.NewRecorder(), parsed)
			if counter == nil {
				t.Fatal("missing transfer counter")
			}
			counter.stateLock.Lock()
			counted := counter.pendingByteCount
			counter.stateLock.Unlock()
			if counted != 5 || calls != test.want {
				t.Fatalf("counted %d transfer bytes, observations %d", counted, calls)
			}
		})
	}
}
