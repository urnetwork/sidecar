package gkmservice

import (
	"bufio"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Exercise only the ordinary application reader. The synthetic request has
// no route, network, provider, credentials, or response writer.
func TestGkmBoundedBodyObservation(t *testing.T) {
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
			request := &GkmRequest{
				engine: &GkmEngine{settings: &GkmServiceSettings{RequestBodyMaxByteCount: 5}},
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
