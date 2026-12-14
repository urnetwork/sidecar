package gkmservice

import (
	"bufio"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/internal/storagebody"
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
		t.Run(test.name, func(t *testing.T) {
			const wire = "POST / HTTP/1.1\r\nHost: evs-store.invalid\r\nContent-Length: 5\r\n\r\nhello"
			parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatal(err)
			}
			defer parsed.Body.Close()
			request := &GkmRequest{
				engine: &GkmEngine{settings: &GkmServiceSettings{RequestBodyMaxByteCount: 5}},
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
