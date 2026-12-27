package computeservice

// The broker's client of the search signer (search_signer_client.go).

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The signer's hosts by name, each answering a status or not at all.
type testSignerHosts struct {
	status map[string]int
	asked  []string
}

func (self *testSignerHosts) RoundTrip(request *http.Request) (*http.Response, error) {
	self.asked = append(self.asked, request.URL.Host)
	status, up := self.status[request.URL.Host]
	if !up {
		return nil, errors.New("unreachable")
	}
	body, err := proto.Marshal(&protocol.SearchSignResponse{SealedAuthorization: []byte(request.URL.Host)})
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body))}, nil
}

// The client goes to the signer's other host where one is out of reach or fails, asks the host that answered first from
// then on, and takes a refused request as its answer.
func TestSearchSignerClientOtherHost(t *testing.T) {
	hosts := &testSignerHosts{status: map[string]int{"two.example": http.StatusOK}}
	client, err := NewSearchSignerHostsHttpClient([]string{"https://one.example", "https://two.example"}, &http.Client{Transport: hosts}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(want string, asked ...string) {
		t.Helper()
		hosts.asked = nil
		response, err := client.Sign(t.Context(), &protocol.SearchSignRequest{})
		if want == "" {
			if !errors.Is(err, ErrSearchSignerCall) {
				t.Fatalf("answered %v, %v", response, err)
			}
		} else if err != nil || string(response.GetSealedAuthorization()) != want {
			t.Fatalf("answered %v, %v, want %s", response, err, want)
		}
		if len(hosts.asked) != len(asked) {
			t.Fatalf("asked %v, want %v", hosts.asked, asked)
		}
		for i := range asked {
			if hosts.asked[i] != asked[i] {
				t.Fatalf("asked %v, want %v", hosts.asked, asked)
			}
		}
	}
	sign("two.example", "one.example", "two.example")
	sign("two.example", "two.example")
	hosts.status = map[string]int{"one.example": http.StatusOK, "two.example": http.StatusBadGateway}
	sign("one.example", "two.example", "one.example")
	hosts.status = map[string]int{"one.example": http.StatusBadRequest, "two.example": http.StatusOK}
	sign("", "one.example")
	if _, err := NewSearchSignerHostsHttpClient(nil, &http.Client{Transport: hosts}, nil); err == nil {
		t.Fatal("a client of no host was made")
	}
}
