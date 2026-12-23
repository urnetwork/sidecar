package sidecartest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

// A party that answers each path with itself, and does not know /unplanned.
func newTestOutsideParty(t testing.TB, clock Clock) *OutsideParty {
	t.Helper()
	settings := DefaultOutsidePartySettings()
	settings.Hosts = []string{"party.example"}
	settings.PlainHosts = []string{"xn--prty-loa.example"}
	party, err := NewOutsideParty("test party", clock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unplanned" {
			outsidePartyUnscripted(w, r.URL.Path)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Party", "test")
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, r.URL.Path+" "+string(body))
	}), settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(party.Close)
	return party
}

// One POST, answering the status and body, or the transport's error.
func testOutsidePost(ctx context.Context, client *http.Client, target string, body string) (int, string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader([]byte(body)))
	if err != nil {
		return 0, "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	return response.StatusCode, string(answer), err
}

// Both sides answer by name and are logged whole, over a P-384 chain and a post-quantum exchange, and nothing else is
// reachable.
func TestOutsidePartyServesItsHostsAndLogsThem(t *testing.T) {
	clock := NewFakeClock(DefaultClockStart())
	party := newTestOutsideParty(t, clock)
	client := party.HttpClient()
	for _, target := range []string{"https://party.example/a?q=1", "http://xn--prty-loa.example/b", "https://" + party.TlsAddress() + "/c", "http://" + party.PlainAddress() + "/d"} {
		status, _, err := testOutsidePost(t.Context(), client, target, "hello")
		if err != nil || status != http.StatusAccepted {
			t.Fatalf("%s answered %d, %v", target, status, err)
		}
	}
	calls := party.Calls()
	if len(calls) != 4 || party.ConnectionCount() != 4 {
		t.Fatalf("%d calls on %d connections", len(calls), party.ConnectionCount())
	}
	first, second := calls[0], calls[1]
	if first.Index != 1 || first.Host != "party.example" || first.Path != "/a" || first.RawQuery != "q=1" || string(first.Body) != "hello" ||
		!first.Tls || first.KeyExchangeGroup != tls.X25519MLKEM768 || first.Status != http.StatusAccepted || !first.Time.Equal(clock.Now()) || first.ConnectionId != 1 {
		t.Fatalf("the first call was logged as %+v", first)
	}
	if second.Tls || second.Host != "xn--prty-loa.example" || second.ConnectionId != 2 {
		t.Fatalf("the plain call was logged as %+v", second)
	}
	for _, target := range []string{"https://other.example/", "http://party.example/", "https://xn--prty-loa.example/"} {
		if _, _, err := testOutsidePost(t.Context(), client, target, ""); !errors.Is(err, ErrOutsidePartyUnserved) {
			t.Errorf("%s: %v", target, err)
		}
	}
	leaf, err := party.authority.leaf("party.example")
	if err != nil {
		t.Fatal(err)
	}
	if key := leaf.PrivateKey.(*ecdsa.PrivateKey); key.Curve.Params().BitSize != 384 || party.authority.rootKey.Curve.Params().BitSize != 384 {
		t.Fatal("the chain is not on P-384")
	}
	if err := party.Check(); err != nil {
		t.Fatal(err)
	}
}

// A client that offers only classical groups does not reach the party's handler.
func TestOutsidePartyRefusesClassicalKeyExchange(t *testing.T) {
	party := newTestOutsideParty(t, nil)
	transport := party.HttpTransport()
	transport.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP384}
	if _, _, err := testOutsidePost(t.Context(), &http.Client{Transport: transport}, "https://party.example/", ""); err == nil {
		t.Fatal("a classical key exchange was accepted")
	}
	if len(party.Calls()) != 0 {
		t.Fatal("a call came through a refused handshake")
	}
}

// A sender that keeps its own dialer reaches the party through DialTlsContext.
func TestOutsidePartyDialTlsContext(t *testing.T) {
	party := newTestOutsideParty(t, nil)
	client := &http.Client{Transport: &http.Transport{DialTLSContext: party.DialTlsContext}}
	status, _, err := testOutsidePost(t.Context(), client, "https://party.example/hook", "x")
	if err != nil || status != http.StatusAccepted || !party.Calls()[0].Tls {
		t.Fatalf("answered %d, %v", status, err)
	}
}

// Each fault acts on what it matches, as often as planned, and counts it; the log names it and says what was answered.
func TestOutsidePartyFaultsCountWhereTheyActed(t *testing.T) {
	clock := NewFakeClock(DefaultClockStart())
	party := newTestOutsideParty(t, clock)
	client := party.HttpClient()
	post := func(path string) (int, error) {
		status, _, err := testOutsidePost(t.Context(), client, "https://party.example"+path, "")
		return status, err
	}
	refuse := party.AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultRefuse, PathPrefix: "/limited", Count: 2, Status: http.StatusTooManyRequests, RetryAfter: 1500 * time.Millisecond})
	drop := party.AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultDrop, PathPrefix: "/dropped", Count: 1})
	lose := party.AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultLoseAnswer, PathPrefix: "/lost", Count: 1})
	day := party.AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultRefuse, PathPrefix: "/day", Until: clock.Now().Add(24 * time.Hour)})
	for _, want := range []struct {
		path   string
		status int
		failed bool
	}{
		{path: "/limited", status: http.StatusTooManyRequests},
		{path: "/other", status: http.StatusAccepted},
		{path: "/limited", status: http.StatusTooManyRequests},
		{path: "/limited", status: http.StatusAccepted},
		{path: "/dropped", failed: true},
		{path: "/dropped", status: http.StatusAccepted},
		{path: "/lost", failed: true},
		{path: "/lost", status: http.StatusAccepted},
		{path: "/day", status: http.StatusServiceUnavailable},
	} {
		if status, err := post(want.path); status != want.status || (err != nil) != want.failed {
			t.Fatalf("%s answered %d, %v", want.path, status, err)
		}
	}
	clock.Advance(24 * time.Hour)
	if status, err := post("/day"); err != nil || status != http.StatusAccepted {
		t.Fatalf("after its day the outage answered %d, %v", status, err)
	}
	if refuse.ActedCount() != 2 || drop.ActedCount() != 1 || lose.ActedCount() != 1 || day.ActedCount() != 1 {
		t.Fatalf("the faults acted %d, %d, %d and %d times", refuse.ActedCount(), drop.ActedCount(), lose.ActedCount(), day.ActedCount())
	}
	faulted := party.CallCount(func(call *OutsidePartyCall) bool { return call.Fault != "" })
	if faulted != 5 {
		t.Fatalf("%d calls name a fault", faulted)
	}
	if call := party.Calls()[6]; call.Fault != OutsidePartyFaultLoseAnswer || call.Status != 0 {
		t.Fatalf("the lost answer was logged as %+v", call)
	}
}

// A held call waits for Release, before its part or after it, and Close frees one nobody released.
func TestOutsidePartyHolds(t *testing.T) {
	party := newTestOutsideParty(t, nil)
	answers := make(chan int, 1)
	send := func(path string) {
		status, _, _ := testOutsidePost(t.Context(), party.HttpClient(), "https://party.example"+path, "")
		answers <- status
	}
	for _, kind := range []OutsidePartyFaultKind{OutsidePartyFaultHold, OutsidePartyFaultHoldAnswer} {
		hold := party.AddFault(OutsidePartyFaultArgs{Kind: kind, Count: 1})
		go send("/held")
		if err := party.Await(t.Context(), func() bool { return hold.ActedCount() == 1 }); err != nil {
			t.Fatal(err)
		}
		select {
		case status := <-answers:
			t.Fatalf("the held call answered %d", status)
		default:
		}
		hold.Release()
		if status := <-answers; status != http.StatusAccepted {
			t.Fatalf("after its release the call answered %d", status)
		}
	}
	forgotten := party.AddFault(OutsidePartyFaultArgs{Kind: OutsidePartyFaultHold})
	go send("/forgotten")
	if err := party.Await(t.Context(), func() bool { return forgotten.ActedCount() == 1 }); err != nil {
		t.Fatal(err)
	}
	party.Close()
	if status := <-answers; status != 0 {
		t.Fatalf("a closed party answered %d", status)
	}
}

// A party that is down takes no connection, closes those it has, and comes back.
func TestOutsidePartyDown(t *testing.T) {
	party := newTestOutsideParty(t, nil)
	if err := party.CheckUntouched(); err != nil {
		t.Fatal(err)
	}
	client := party.HttpClient()
	if status, _, err := testOutsidePost(t.Context(), client, "https://party.example/", ""); err != nil || status != http.StatusAccepted {
		t.Fatalf("answered %d, %v", status, err)
	}
	party.SetDown(true)
	// a POST on the first call's connection fails with no new one where the client has yet to see that it was closed
	client.CloseIdleConnections()
	if _, _, err := testOutsidePost(t.Context(), client, "https://party.example/", ""); err == nil {
		t.Fatal("a party that is down answered by name")
	}
	if _, _, err := testOutsidePost(t.Context(), http.DefaultClient, "http://"+party.PlainAddress()+"/", ""); err == nil {
		t.Fatal("a party that is down answered at its address")
	}
	if party.RefusedConnectionCount() != 2 || len(party.Calls()) != 1 {
		t.Fatalf("%d connections refused, %d calls", party.RefusedConnectionCount(), len(party.Calls()))
	}
	party.SetDown(false)
	if status, _, err := testOutsidePost(t.Context(), client, "https://party.example/", ""); err != nil || status != http.StatusAccepted {
		t.Fatalf("back up, answered %d, %v", status, err)
	}
	if err := party.CheckUntouched(); err == nil {
		t.Fatal("a party that was reached says it was not")
	}
}

// A call nobody planned is answered 501 and fails Check; one past the body bound reaches no handler.
func TestOutsidePartyUnscriptedAndTooLong(t *testing.T) {
	settings := DefaultOutsidePartySettings()
	settings.Hosts = []string{"party.example"}
	settings.RequestMaxByteCount = 4
	handled := 0
	party, err := NewOutsideParty("small party", nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled += 1
		outsidePartyUnscripted(w, "anything")
	}), settings)
	if err != nil {
		t.Fatal(err)
	}
	defer party.Close()
	for _, want := range []struct {
		body   string
		status int
	}{{body: "12345", status: http.StatusRequestEntityTooLarge}, {body: "1234", status: http.StatusNotImplemented}} {
		if status, _, err := testOutsidePost(t.Context(), party.HttpClient(), "https://party.example/x", want.body); err != nil || status != want.status {
			t.Fatalf("%q answered %d, %v", want.body, status, err)
		}
	}
	if handled != 1 {
		t.Fatalf("the handler ran %d times", handled)
	}
	if err := party.Check(); !errors.Is(err, ErrOutsidePartyUnscripted) {
		t.Fatalf("Check answered %v", err)
	}
}

// A client that dials the party's address and names another host is answered 421, reaches no handler and fails Check:
// each side serves its own hosts alone.
func TestOutsidePartyRefusesAnotherHost(t *testing.T) {
	for _, want := range []struct {
		scheme string
		host   string
		status int
	}{
		{scheme: "https", host: "party.example", status: http.StatusAccepted},
		{scheme: "https", host: "other.example", status: http.StatusMisdirectedRequest},
		{scheme: "http", host: "xn--prty-loa.example", status: http.StatusAccepted},
		{scheme: "http", host: "party.example", status: http.StatusMisdirectedRequest},
	} {
		party := newTestOutsideParty(t, nil)
		address := party.TlsAddress()
		if want.scheme == "http" {
			address = party.PlainAddress()
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, want.scheme+"://"+address+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = want.host
		response, err := party.HttpClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		isServed := want.status == http.StatusAccepted
		if err := party.Check(); response.StatusCode != want.status || errors.Is(err, ErrOutsidePartyUnserved) == isServed || (err == nil) != isServed {
			t.Errorf("%s for %s answered %d, and Check %v", want.scheme, want.host, response.StatusCode, err)
		}
	}
}

// Mounted behind another server, the party answers and logs as it does at its own address.
func TestOutsidePartyHandlerMounts(t *testing.T) {
	inner := newTestOutsideParty(t, nil)
	settings := DefaultOutsidePartySettings()
	settings.Hosts = []string{"ingress.example"}
	ingress, err := NewOutsideParty("ingress", nil, inner.Handler(), settings)
	if err != nil {
		t.Fatal(err)
	}
	defer ingress.Close()
	status, body, err := testOutsidePost(t.Context(), ingress.HttpClient(), "https://ingress.example/through", "x")
	if err != nil || status != http.StatusAccepted || body != "/through x" {
		t.Fatalf("answered %d %q, %v", status, body, err)
	}
	if calls := inner.Calls(); len(calls) != 1 || calls[0].Host != "ingress.example" || calls[0].ConnectionId != 0 || inner.Check() != nil {
		t.Fatalf("the mounted party logged %d calls, and Check %v", len(calls), inner.Check())
	}
}
