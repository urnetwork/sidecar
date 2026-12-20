package mcpbridge

// AGENT-31's bridge half (DESIGN-MCP.md §51.22; D-AG-25): before the enclave runs, the front's bootstrap answers its
// name. The bridge sends it only the payment the 402 asks for, with no body and no token, waits through starting, then
// checks the enclave and carries the session; with no payer, a refused payment or a start past StartWait it ends before
// any MCP request.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// The front's bootstrap as a script of answers, and what it saw.
type testBootstrap struct {
	stateLock sync.Mutex
	answers   []int
	// what each request to it carried
	payments       []string
	authorizations []string
	bodies         int
}

// The bootstrap answering status codes in order, then handing the name to the enclave.
func (self *testBootstrap) handler(t *testing.T) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		body, _ := io.ReadAll(r.Body)
		if 0 < len(body) {
			self.bodies++
		}
		self.payments = append(self.payments, r.Header.Get("PAYMENT-SIGNATURE"))
		self.authorizations = append(self.authorizations, r.Header.Get("Authorization"))
		if len(self.answers) == 0 {
			return false
		}
		answer := self.answers[0]
		self.answers = self.answers[1:]
		switch answer {
		case http.StatusPaymentRequired:
			w.Header().Set("PAYMENT-REQUIRED", "eyJ0ZXJtcyI6InN5bnRoZXRpYyJ9")
			w.WriteHeader(answer)
			w.Write([]byte(`{"x402Version":2,"accepts":[{"description":"a Team month, synthetic"}]}`))
		case http.StatusAccepted, http.StatusServiceUnavailable:
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(answer)
			w.Write([]byte(`{"status":"starting"}`))
		default:
			w.WriteHeader(answer)
		}
		return true
	}
}

type testPayer struct {
	terms   [][]byte
	headers []string
}

func (self *testPayer) Pay(ctx context.Context, terms []byte, paymentRequired string) (string, string, error) {
	self.terms = append(self.terms, terms)
	self.headers = append(self.headers, paymentRequired)
	return "PAYMENT-SIGNATURE", "synthetic-signed-payment", nil
}

// A bridge whose waits advance its own clock and are recorded.
func testBootstrapBridge(enclave *testEnclave, payer StartPayer) (*Bridge, *[]time.Duration) {
	bridge := enclave.bridge(false)
	bridge.Payer = payer
	waits := &[]time.Duration{}
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	bridge.Now = func() time.Time { return now }
	bridge.Sleep = func(ctx context.Context, wait time.Duration) error {
		*waits = append(*waits, wait)
		now = now.Add(wait)
		return nil
	}
	return bridge, waits
}

func TestBridgeSendsOnlyThePaymentToTheBootstrap(t *testing.T) {
	enclave := newTestEnclave(t, true)
	bootstrap := &testBootstrap{answers: []int{
		http.StatusPaymentRequired, http.StatusAccepted, http.StatusServiceUnavailable, http.StatusMisdirectedRequest,
	}}
	handler := bootstrap.handler(t)
	enclave.bootstrap.Store(&handler)
	payer := &testPayer{}
	bridge, waits := testBootstrapBridge(enclave, payer)
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	if err := bridge.Run(context.Background(), strings.NewReader(testSession), stdout, stderr); err != nil {
		t.Fatal(err)
	}
	if answers := answersById(t, stdout.String()); len(answers) != 3 {
		t.Fatalf("answers %s", stdout)
	}
	if len(payer.terms) != 1 || !bytes.Contains(payer.terms[0], []byte("x402Version")) || payer.headers[0] == "" {
		t.Fatalf("the payer saw %d terms", len(payer.terms))
	}
	bootstrap.stateLock.Lock()
	defer bootstrap.stateLock.Unlock()
	// the 402's request had no payment, the next carried it once, and none carried a body or a token
	if len(bootstrap.payments) != 5 || bootstrap.payments[0] != "" || bootstrap.payments[1] != "synthetic-signed-payment" ||
		bootstrap.payments[2] != "" || bootstrap.payments[3] != "" {
		t.Fatalf("payments sent %q", bootstrap.payments)
	}
	for _, authorization := range bootstrap.authorizations {
		if authorization != "" {
			t.Fatal("a token went to the bootstrap")
		}
	}
	if bootstrap.bodies != 0 {
		t.Fatalf("%d bodies went to the bootstrap", bootstrap.bodies)
	}
	if len(*waits) != 2 || (*waits)[0] != 5*time.Second {
		t.Fatalf("waits %v", *waits)
	}
	if !strings.Contains(stderr.String(), StartingNotice) {
		t.Fatalf("said %q", stderr)
	}
}

func TestBridgeEndsAtTheBootstrapWithNothingCarried(t *testing.T) {
	cases := []struct {
		name    string
		answers []int
		payer   StartPayer
		want    error
	}{
		{"no payer", []int{http.StatusPaymentRequired}, nil, ErrStartNeedsPayment},
		{"a refused payment", []int{http.StatusPaymentRequired, http.StatusPaymentRequired}, &testPayer{}, ErrStartRefused},
		{"a start past K-141's wait", []int{
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusServiceUnavailable,
			http.StatusServiceUnavailable, http.StatusServiceUnavailable,
		}, &testPayer{}, ErrStartTimeout},
	}
	for _, c := range cases {
		enclave := newTestEnclave(t, true)
		bootstrap := &testBootstrap{answers: c.answers}
		handler := bootstrap.handler(t)
		enclave.bootstrap.Store(&handler)
		bridge, _ := testBootstrapBridge(enclave, c.payer)
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		err := bridge.Run(context.Background(), strings.NewReader(testSession), stdout, stderr)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if n := enclave.mcpRequests.Load(); n != 0 || stdout.Len() != 0 {
			t.Errorf("%s: %d MCP requests, %q written", c.name, n, stdout)
		}
	}
}
