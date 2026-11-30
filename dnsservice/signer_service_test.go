package dnsservice_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar/dnsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A socket path in a short directory of its own: a unix socket's path must fit sun_path, which a test's
// own temporary directory can overflow on macOS.
func signerTestSocket(t testing.TB) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "dnssig")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return filepath.Join(directory, "s.sock")
}

// Valid settings for the signer at socket: no jitter, so a signature's times are exact, and a read
// bound past any test's load, since the server's socket deadlines read the wall clock.
func signerTestSettings(t testing.TB, socket string) *dnsservice.DnsSettings {
	t.Helper()
	settings := edgeTestSettings(t)
	settings.Signer.Socket = socket
	settings.Signer.TimeoutMilliseconds = 60 * 1000
	settings.Signing.JitterSeconds = 0
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	return settings
}

// A signer of zsk on its own fake host, on clock, closed when the test ends.
func newSignerTestService(t testing.TB, settings *dnsservice.DnsSettings, clock *sidecartest.FakeClock, zsk crypto.Signer) (*dnsservice.DnsSignerService, *sidecartest.FakeHost) {
	t.Helper()
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	service, err := dnsservice.NewDnsSignerService(t.Context(), host.ServiceHost(), settings, &dnsservice.DnsSignerServiceDeps{Zsk: zsk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	return service, host
}

// An HTTP client of the socket with connections of its own.
func signerTestHttp(t testing.TB, socket string) *http.Client {
	t.Helper()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

// POST /sign's body, written out here as the wire's own words, so the format is read from outside.
type signerTestRequest struct {
	Format       int      `json:"format"`
	Purpose      string   `json:"purpose"`
	Root         string   `json:"root"`
	KeyFlags     uint16   `json:"key_flags"`
	KeyProtocol  uint8    `json:"key_protocol"`
	KeyAlgorithm uint8    `json:"key_algorithm"`
	PublicKey    string   `json:"public_key"`
	NotAfter     int64    `json:"not_after"`
	Rrsets       [][]byte `json:"rrsets"`
}

// Records in uncompressed wire form, one after another.
func signerTestPack(t testing.TB, records ...dns.RR) []byte {
	t.Helper()
	data := []byte{}
	for _, record := range records {
		buffer := make([]byte, dns.Len(record))
		length, err := dns.PackRR(record, buffer, 0, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, buffer[:length]...)
	}
	return data
}

// A record from its presentation form.
func signerTestRecord(t testing.TB, text string) dns.RR {
	t.Helper()
	record, err := dns.NewRR(text)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// A request under the edge root for zsk's DNSKEY, ending its window at notAfter.
func signerTestBody(t testing.TB, purpose string, zsk *dns.DNSKEY, notAfter time.Time, rrsets ...[]dns.RR) []byte {
	t.Helper()
	request := signerTestRequest{
		Format:       1,
		Purpose:      purpose,
		Root:         edgeTestRoot,
		KeyFlags:     zsk.Flags,
		KeyProtocol:  zsk.Protocol,
		KeyAlgorithm: zsk.Algorithm,
		PublicKey:    zsk.PublicKey,
		NotAfter:     notAfter.Unix(),
	}
	for _, rrset := range rrsets {
		request.Rrsets = append(request.Rrsets, signerTestPack(t, rrset...))
	}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Posts body to /sign: the status, and the RRSIGs of a 200.
func signerTestSign(t testing.TB, client *http.Client, body []byte) (int, []*dns.RRSIG) {
	t.Helper()
	response, err := client.Post("http://dnssigner/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil
	}
	var answer struct {
		Format int      `json:"format"`
		Rrsigs [][]byte `json:"rrsigs"`
	}
	if err := json.Unmarshal(data, &answer); err != nil || answer.Format != 1 {
		t.Fatalf("answer %s: %v", data, err)
	}
	rrsigs := []*dns.RRSIG{}
	for _, wire := range answer.Rrsigs {
		record, _, err := dns.UnpackRR(wire, 0)
		if err != nil {
			t.Fatal(err)
		}
		rrsigs = append(rrsigs, record.(*dns.RRSIG))
	}
	return response.StatusCode, rrsigs
}

// GET /key: the status and the public key a 200 names.
func signerTestKey(t testing.TB, client *http.Client) (int, string) {
	t.Helper()
	response, err := client.Get("http://dnssigner/key")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer struct {
		Format    int    `json:"format"`
		Algorithm uint8  `json:"algorithm"`
		PublicKey string `json:"public_key"`
	}
	if response.StatusCode == http.StatusOK {
		if err := json.NewDecoder(response.Body).Decode(&answer); err != nil || answer.Format != 1 || answer.Algorithm != dns.ECDSAP256SHA256 {
			t.Fatalf("key answer %+v: %v", answer, err)
		}
	}
	return response.StatusCode, answer.PublicKey
}

// The signer answers its key, and signs in-root RRsets whose signatures verify against the window's
// DNSKEY for the ZSK, counting each by purpose.
func TestDnsSignerServiceSignsInRootRrsetsThatVerify(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	service, host := newSignerTestService(t, settings, clock, keys.zsk)
	if !service.Ready() {
		t.Error("not ready with its key and socket")
	}
	client := signerTestHttp(t, socket)
	if status, public := signerTestKey(t, client); status != http.StatusOK || public != keys.zskRecord.PublicKey {
		t.Errorf("key %d %q", status, public)
	}
	rrsets := [][]dns.RR{
		{signerTestRecord(t, edgeTestRoot+" 3600 IN SOA "+edgeTestSoaRdata)},
		{signerTestRecord(t, "www.net1."+edgeTestRoot+" 300 IN A 192.0.2.7"), signerTestRecord(t, "www.net1."+edgeTestRoot+" 300 IN A 192.0.2.8")},
	}
	status, rrsigs := signerTestSign(t, client, signerTestBody(t, "answer", keys.zskRecord, keys.window.NotAfter, rrsets...))
	if status != http.StatusOK || len(rrsigs) != 2 {
		t.Fatalf("sign %d %v", status, rrsigs)
	}
	for index, rrsig := range rrsigs {
		if err := rrsig.Verify(keys.zskRecord, rrsets[index]); err != nil {
			t.Errorf("RRset %d: %v", index, err)
		}
		if !rrsig.ValidityPeriod(clock.Now()) {
			t.Errorf("RRset %d: not current", index)
		}
	}
	if signatures := host.Metrics.Value("urnetwork_dnssigner_signatures_total", "answer"); signatures != 2 {
		t.Errorf("signatures %v", signatures)
	}
	if signed := host.Metrics.Value("urnetwork_dnssigner_sign_requests_total", "answer", "signed"); signed != 1 {
		t.Errorf("signed requests %v", signed)
	}
}

// 403 for owners outside its roots, the DNSKEY RRset, records of more than one RRset and a root it does
// not serve; 409 for another key; 400 for what does not read; 503 for both routes with no key, which
// keeps it not ready.
func TestDnsSignerServiceRefusals(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	_, host := newSignerTestService(t, settings, clock, keys.zsk)
	client := signerTestHttp(t, socket)
	notAfter := keys.window.NotAfter
	good := []dns.RR{signerTestRecord(t, "www.net1."+edgeTestRoot+" 300 IN A 192.0.2.7")}
	otherRoot, err := json.Marshal(signerTestRequest{
		Format: 1, Purpose: "answer", Root: "other.example.", KeyFlags: keys.zskRecord.Flags, KeyProtocol: 3,
		KeyAlgorithm: dns.ECDSAP256SHA256, PublicKey: keys.zskRecord.PublicKey, NotAfter: notAfter.Unix(),
		Rrsets: [][]byte{signerTestPack(t, signerTestRecord(t, "www.other.example. 300 IN A 192.0.2.7"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	newer, err := json.Marshal(signerTestRequest{Format: 2, Purpose: "answer", Root: edgeTestRoot, Rrsets: [][]byte{signerTestPack(t, good...)}})
	if err != nil {
		t.Fatal(err)
	}
	other := edgeTestDnskey(t, edgeTestRoot, dns.ZONE, edgeTestKey(t, edgeTestOtherHex))
	cases := []struct {
		name string
		body []byte
		want int
	}{
		{name: "an owner outside its root", body: signerTestBody(t, "answer", keys.zskRecord, notAfter, []dns.RR{signerTestRecord(t, "www.other.example. 300 IN A 192.0.2.7")}), want: http.StatusForbidden},
		{name: "the DNSKEY RRset", body: signerTestBody(t, "answer", keys.zskRecord, notAfter, []dns.RR{keys.kskRecord, keys.zskRecord}), want: http.StatusForbidden},
		{name: "mixed owners", body: signerTestBody(t, "answer", keys.zskRecord, notAfter, []dns.RR{good[0], signerTestRecord(t, "mail.net1."+edgeTestRoot+" 300 IN A 192.0.2.8")}), want: http.StatusForbidden},
		{name: "a root it does not serve", body: otherRoot, want: http.StatusForbidden},
		{name: "another key", body: signerTestBody(t, "answer", other, notAfter, good), want: http.StatusConflict},
		{name: "not json", body: []byte("{"), want: http.StatusBadRequest},
		{name: "a newer format", body: newer, want: http.StatusBadRequest},
	}
	for _, c := range cases {
		if status, _ := signerTestSign(t, client, c.body); status != c.want {
			t.Errorf("%s: %d, want %d", c.name, status, c.want)
		}
	}
	if refused := host.Metrics.Value("urnetwork_dnssigner_sign_requests_total", "answer", "refused"); refused != 4 {
		t.Errorf("refused %v", refused)
	}
	if signatures := host.Metrics.Value("urnetwork_dnssigner_signatures_total", "answer"); signatures != 0 {
		t.Errorf("signatures %v", signatures)
	}

	keyless := signerTestSocket(t)
	keylessService, _ := newSignerTestService(t, signerTestSettings(t, keyless), clock, nil)
	if keylessService.Ready() {
		t.Error("ready with no key")
	}
	keylessClient := signerTestHttp(t, keyless)
	if status, _ := signerTestKey(t, keylessClient); status != http.StatusServiceUnavailable {
		t.Errorf("key with no key: %d", status)
	}
	if status, _ := signerTestSign(t, keylessClient, signerTestBody(t, "answer", keys.zskRecord, notAfter, good)); status != http.StatusServiceUnavailable {
		t.Errorf("sign with no key: %d", status)
	}
}

// The signer sets each signature's times from its own clock, whatever the caller asks: its inception an
// hour before, its expiration signing.lifetime_s after, never past the window end it is given.
func TestDnsSignerServiceOwnsTheSignatureLifetime(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	newSignerTestService(t, settings, clock, keys.zsk)
	client := signerTestHttp(t, socket)
	rrset := []dns.RR{signerTestRecord(t, "www.net1."+edgeTestRoot+" 300 IN A 192.0.2.7")}
	lifetime := time.Duration(settings.Signing.LifetimeSeconds) * time.Second
	for _, c := range []struct {
		name     string
		notAfter time.Time
		want     time.Time
	}{
		{name: "a window far off", notAfter: clock.Now().Add(400 * 24 * time.Hour), want: clock.Now().Add(lifetime)},
		{name: "a window ending first", notAfter: clock.Now().Add(26 * time.Hour), want: clock.Now().Add(26 * time.Hour)},
	} {
		status, rrsigs := signerTestSign(t, client, signerTestBody(t, "answer", keys.zskRecord, c.notAfter, rrset))
		if status != http.StatusOK {
			t.Fatalf("%s: %d", c.name, status)
		}
		if rrsigs[0].Expiration != uint32(c.want.Unix()) || rrsigs[0].Inception != uint32(clock.Now().Add(-time.Hour).Unix()) {
			t.Errorf("%s: inception %d, expiration %d", c.name, rrsigs[0].Inception, rrsigs[0].Expiration)
		}
	}
	clock.Advance(3 * time.Hour)
	_, rrsigs := signerTestSign(t, client, signerTestBody(t, "answer", keys.zskRecord, keys.window.NotAfter, rrset))
	if rrsigs[0].Inception != uint32(clock.Now().Add(-time.Hour).Unix()) {
		t.Errorf("inception %d three hours on", rrsigs[0].Inception)
	}
}

// signatures_per_second is one bucket for every connection, each request takes all it asks or nothing,
// and self-checks draw on a bucket of their own.
func TestDnsSignerServiceCapsAnswersAcrossConnectionsAndChecksApart(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	// an answer holds at most 4 RRsets, so each bucket holds 4: answers refill at 2 a second, checks at 4
	settings.CnameChainMaxCount = 1
	settings.SignaturesPerSecond = 2
	settings.Signer.CheckPerSecond = 4
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	newSignerTestService(t, settings, clock, keys.zsk)
	first := signerTestHttp(t, socket)
	second := signerTestHttp(t, socket)
	rrset := []dns.RR{signerTestRecord(t, "www.net1."+edgeTestRoot+" 300 IN A 192.0.2.7")}
	body := func(purpose string, count int) []byte {
		rrsets := [][]dns.RR{}
		for range count {
			rrsets = append(rrsets, rrset)
		}
		return signerTestBody(t, purpose, keys.zskRecord, keys.window.NotAfter, rrsets...)
	}
	steps := []struct {
		name   string
		client *http.Client
		body   []byte
		want   int
	}{
		{name: "three answers on one connection", client: first, body: body("answer", 3), want: http.StatusOK},
		{name: "two answers on another, one left", client: second, body: body("answer", 2), want: http.StatusTooManyRequests},
		{name: "the one left, the refusal having taken nothing", client: second, body: body("answer", 1), want: http.StatusOK},
		{name: "an answer past the cap", client: first, body: body("answer", 1), want: http.StatusTooManyRequests},
		{name: "four checks with answers capped", client: first, body: body("check", 4), want: http.StatusOK},
		{name: "a check past its cap", client: second, body: body("check", 1), want: http.StatusTooManyRequests},
	}
	for _, step := range steps {
		if status, _ := signerTestSign(t, step.client, step.body); status != step.want {
			t.Errorf("%s: %d, want %d", step.name, status, step.want)
		}
	}
	clock.Advance(time.Second)
	if status, _ := signerTestSign(t, second, body("answer", 2)); status != http.StatusOK {
		t.Errorf("two answers a second on: %d", status)
	}
}

// A new signer takes the socket over from one still running, and the first's Close leaves the second's
// socket, which the second's Close then unlinks.
func TestDnsSignerServiceTakesOverTheSocketAndCloseLeavesASuccessors(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	predecessor, _ := newSignerTestService(t, settings, clock, keys.zsk)
	if _, public := signerTestKey(t, signerTestHttp(t, socket)); public != keys.zskRecord.PublicKey {
		t.Fatalf("the first signer's key %q", public)
	}
	other := edgeTestKey(t, edgeTestOtherHex)
	otherRecord := edgeTestDnskey(t, edgeTestRoot, dns.ZONE, other)
	successor, _ := newSignerTestService(t, settings, clock, other)
	if _, public := signerTestKey(t, signerTestHttp(t, socket)); public != otherRecord.PublicKey {
		t.Fatalf("a new connection reached the key %q, not the successor's", public)
	}
	predecessor.Close()
	if _, err := os.Lstat(socket); err != nil {
		t.Fatalf("the predecessor's Close took the successor's socket: %v", err)
	}
	if _, public := signerTestKey(t, signerTestHttp(t, socket)); public != otherRecord.PublicKey {
		t.Errorf("the successor's key after the predecessor closed %q", public)
	}
	successor.Close()
	if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the successor's Close left its socket: %v", err)
	}
}

// A file at the socket's path that is no socket is refused, and left where it is.
func TestDnsSignerServiceRefusesToRemoveWhatIsNoSocket(t *testing.T) {
	socket := signerTestSocket(t)
	if err := os.WriteFile(socket, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	service, err := dnsservice.NewDnsSignerService(t.Context(), host.ServiceHost(), signerTestSettings(t, socket), &dnsservice.DnsSignerServiceDeps{Zsk: keys.zsk})
	if err == nil {
		service.Close()
		t.Fatal("a signer took a path holding a file")
	}
	if data, err := os.ReadFile(socket); err != nil || string(data) != "not a socket" {
		t.Errorf("the file %q %v", data, err)
	}
}

// A signer whose context ends signs nothing more, on a connection it already held as on any other:
// as a killed signer's process, whose connections die with it.
func TestDnsSignerServiceSignsNothingOnceItsContextEnds(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	service, err := dnsservice.NewDnsSignerService(ctx, host.ServiceHost(), settings, &dnsservice.DnsSignerServiceDeps{Zsk: keys.zsk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	client := signerTestHttp(t, socket)
	// the connection this keeps open
	if status, _ := signerTestKey(t, client); status != http.StatusOK {
		t.Fatalf("key %d", status)
	}
	cancel()
	if service.Ready() {
		t.Error("ready once its context ended")
	}
	body := signerTestBody(t, "answer", keys.zskRecord, keys.window.NotAfter, []dns.RR{signerTestRecord(t, "www.net1."+edgeTestRoot+" 300 IN A 192.0.2.7")})
	response, err := client.Post("http://dnssigner/sign", "application/json", bytes.NewReader(body))
	if err == nil {
		response.Body.Close()
		if response.StatusCode == http.StatusOK {
			t.Error("signed once its context ended")
		}
	}
	if signatures := host.Metrics.Value("urnetwork_dnssigner_signatures_total", "answer"); signatures != 0 {
		t.Errorf("signatures %v", signatures)
	}
}

// A signer that drains reads not ready, takes no new connection, and its Close still unlinks its
// socket.
func TestDnsSignerServiceDrainsAndCloses(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	service, _ := newSignerTestService(t, settings, clock, keys.zsk)
	if status, _ := signerTestKey(t, signerTestHttp(t, socket)); status != http.StatusOK {
		t.Fatalf("key %d", status)
	}
	service.Drain()
	if service.Ready() {
		t.Error("ready once drained")
	}
	if _, err := signerTestHttp(t, socket).Get("http://dnssigner/key"); err == nil {
		t.Error("a drained signer took a new connection")
	}
	service.Close()
	if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the socket after Close: %v", err)
	}
}
