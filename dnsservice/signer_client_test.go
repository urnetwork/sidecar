package dnsservice_test

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/dnsservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A client of the signer at settings' socket on clock, counting every dial it tries, closed when the
// test ends.
func newSignerTestClient(t testing.TB, settings *dnsservice.DnsSettings, clock *sidecartest.FakeClock) (*dnsservice.DnsSignerClient, *sidecar.MonitorValue[int], *sidecartest.FakeHost) {
	t.Helper()
	dials := sidecar.NewMonitorValue(0)
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	socket := settings.Signer.Socket
	client, err := dnsservice.NewDnsSignerClient(t.Context(), host.ServiceHost(), settings, &dnsservice.DnsSignerClientDeps{
		Dial: func(ctx context.Context) (net.Conn, error) {
			dials.Update(func(count int) int { return count + 1 })
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client, dials, host
}

// Waits until the client reads the signer as up, or as down.
func awaitSignerUp(t testing.TB, client *dnsservice.DnsSignerClient, want bool) {
	t.Helper()
	for {
		up, changed := client.Up()
		if up == want {
			return
		}
		select {
		case <-changed:
		case <-t.Context().Done():
			t.Fatalf("the signer never read as up %v", want)
		}
	}
}

// Waits until clock holds a timer set for at.
func awaitTimerAt(t testing.TB, clock *sidecartest.FakeClock, at time.Time) {
	t.Helper()
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-t.Context().Done():
			t.Fatalf("no timer set for %v; pending %v", at, pending)
		}
	}
}

// Waits until count reaches at least want.
func awaitCount(t testing.TB, count *sidecar.MonitorValue[int], want int) {
	t.Helper()
	for {
		current, changed := count.Get()
		if want <= current {
			return
		}
		select {
		case <-changed:
		case <-t.Context().Done():
			t.Fatalf("count %d, want %d", current, want)
		}
	}
}

// What an edge asks of the signer for one answer: www's A RRset under the window's ZSK.
func signerClientTestSign(t testing.TB, client *dnsservice.DnsSignerClient, keys *edgeTestKeys, zsk *dns.DNSKEY) ([]*dns.RRSIG, []dns.RR, error) {
	t.Helper()
	rrset := []dns.RR{signerTestRecord(t, "www.net1."+edgeTestRoot+" 300 IN A 192.0.2.7")}
	rrsigs, err := client.SignRrsets(t.Context(), dnsservice.DnsSignPurposeAnswer, edgeTestRoot, zsk, keys.window.NotAfter, [][]dns.RR{rrset})
	return rrsigs, rrset, err
}

// The client reads the signer's key at once, which closes Changed's channel, and signs through it.
func TestDnsSignerClientReadsTheKeyAndSigns(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	newSignerTestService(t, settings, clock, keys.zsk)
	client, _, host := newSignerTestClient(t, settings, clock)
	awaitSignerUp(t, client, true)
	if !keys.zsk.PublicKey.Equal(client.Public()) {
		t.Fatalf("public key %v", client.Public())
	}
	if changes := host.Metrics.Value("urnetwork_dnsedge_signer_key_changes_total"); changes != 1 {
		t.Errorf("key changes %v", changes)
	}
	if up := host.Metrics.Value("urnetwork_dnsedge_signer_up"); up != 1 {
		t.Errorf("signer_up %v", up)
	}
	rrsigs, rrset, err := signerClientTestSign(t, client, keys, keys.zskRecord)
	if err != nil {
		t.Fatal(err)
	}
	if err := rrsigs[0].Verify(keys.zskRecord, rrset); err != nil {
		t.Error(err)
	}
}

// A signer that goes away: the call that finds it gone marks it down, calls after fail at once with no
// dial, and the client reads its key again on the host's clock, retry_min_ms after the failure and then
// on a backoff that doubles, until a signer answers there again.
func TestDnsSignerClientReconnectsWithBackoff(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	service, _ := newSignerTestService(t, settings, clock, keys.zsk)
	client, dials, host := newSignerTestClient(t, settings, clock)
	awaitSignerUp(t, client, true)
	service.Close()
	if _, _, err := signerClientTestSign(t, client, keys, keys.zskRecord); !errors.Is(err, dnsservice.ErrDnsSignerUnavailable) {
		t.Fatalf("a call to a signer gone: %v", err)
	}
	awaitSignerUp(t, client, false)
	before, _ := dials.Get()
	if _, _, err := signerClientTestSign(t, client, keys, keys.zskRecord); !errors.Is(err, dnsservice.ErrDnsSignerUnavailable) {
		t.Errorf("a call with the signer down: %v", err)
	}
	if after, _ := dials.Get(); after != before {
		t.Errorf("a call with the signer down dialed: %d dials, then %d", before, after)
	}
	if up := host.Metrics.Value("urnetwork_dnsedge_signer_up"); up != 0 {
		t.Errorf("signer_up %v", up)
	}
	retryMin := time.Duration(settings.Signer.RetryMinMilliseconds) * time.Millisecond
	// retry_min_ms after the failure, then each backoff: retry_min_ms, then twice it, then four times
	at := clock.Now()
	for _, wait := range []time.Duration{retryMin, retryMin, 2 * retryMin, 4 * retryMin} {
		at = at.Add(wait)
		awaitTimerAt(t, clock, at)
		dialed, _ := dials.Get()
		if wait == 4*retryMin {
			// a signer back at the socket before the client tries again
			newSignerTestService(t, settings, clock, keys.zsk)
		}
		clock.AdvanceTo(at)
		awaitCount(t, dials, dialed+1)
	}
	awaitSignerUp(t, client, true)
	rrsigs, rrset, err := signerClientTestSign(t, client, keys, keys.zskRecord)
	if err != nil {
		t.Fatal(err)
	}
	if err := rrsigs[0].Verify(keys.zskRecord, rrset); err != nil {
		t.Error(err)
	}
}

// A signer restarted with a new key, taking the socket over: the client's next reading of the key, at
// signer.key_poll_s, closes Changed's channel, and Public is the new key.
func TestDnsSignerClientReportsAKeyChange(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	first, _ := newSignerTestService(t, settings, clock, keys.zsk)
	client, _, host := newSignerTestClient(t, settings, clock)
	awaitSignerUp(t, client, true)
	changed := client.Changed()
	if !keys.zsk.PublicKey.Equal(client.Public()) {
		t.Fatal("the first key unread")
	}
	other := edgeTestKey(t, edgeTestOtherHex)
	newSignerTestService(t, settings, clock, other)
	first.Close()
	select {
	case <-changed:
		t.Fatal("a change before the client read the key again")
	default:
	}
	poll := clock.Now().Add(time.Duration(settings.Signer.KeyPollSeconds) * time.Second)
	awaitTimerAt(t, clock, poll)
	clock.AdvanceTo(poll)
	select {
	case <-changed:
	case <-t.Context().Done():
		t.Fatal("no change reported")
	}
	if !other.PublicKey.Equal(client.Public()) {
		t.Errorf("public key %v after the change", client.Public())
	}
	if changes := host.Metrics.Value("urnetwork_dnsedge_signer_key_changes_total"); changes != 2 {
		t.Errorf("key changes %v", changes)
	}
}

// The signer's answers, as calls return them: 429 capped and 403 refused leave it up, and 409, a key
// other than the one asked, is unavailable to that caller and leaves it up.
func TestDnsSignerClientMapsTheSignersAnswers(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	settings.CnameChainMaxCount = 1
	settings.SignaturesPerSecond = 1
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	newSignerTestService(t, settings, clock, keys.zsk)
	client, _, _ := newSignerTestClient(t, settings, clock)
	awaitSignerUp(t, client, true)
	other := edgeTestDnskey(t, edgeTestRoot, dns.ZONE, edgeTestKey(t, edgeTestOtherHex))
	if _, _, err := signerClientTestSign(t, client, keys, other); !errors.Is(err, dnsservice.ErrDnsSignerUnavailable) {
		t.Errorf("another key: %v", err)
	}
	outside := [][]dns.RR{{signerTestRecord(t, "www.other.example. 300 IN A 192.0.2.7")}}
	if _, err := client.SignRrsets(t.Context(), dnsservice.DnsSignPurposeAnswer, edgeTestRoot, keys.zskRecord, keys.window.NotAfter, outside); !errors.Is(err, dnsservice.ErrDnsSignerRefused) {
		t.Errorf("an owner outside the root: %v", err)
	}
	// the bucket holds one answer's 4 RRsets
	for range 4 {
		if _, _, err := signerClientTestSign(t, client, keys, keys.zskRecord); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := signerClientTestSign(t, client, keys, keys.zskRecord); !errors.Is(err, dnsservice.ErrDnsSignerCapped) {
		t.Errorf("past the cap: %v", err)
	}
	if up, _ := client.Up(); !up {
		t.Error("an answer of the signer's marked it down")
	}
}

// A signer that answers again after it was down closes Changed's channel though its key is the same,
// with the signer already marked up, so a feed loop waiting out its backoff tries again at once.
func TestDnsSignerClientWakesChangedWhenTheSignerAnswersAgain(t *testing.T) {
	socket := signerTestSocket(t)
	settings := signerTestSettings(t, socket)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	keys := newEdgeTestKeys(t, edgeTestRoot, clock.Now())
	service, _ := newSignerTestService(t, settings, clock, keys.zsk)
	client, _, _ := newSignerTestClient(t, settings, clock)
	awaitSignerUp(t, client, true)
	service.Close()
	if _, _, err := signerClientTestSign(t, client, keys, keys.zskRecord); !errors.Is(err, dnsservice.ErrDnsSignerUnavailable) {
		t.Fatalf("a call to a signer gone: %v", err)
	}
	awaitSignerUp(t, client, false)
	changed := client.Changed()
	newSignerTestService(t, settings, clock, keys.zsk)
	retry := clock.Now().Add(time.Duration(settings.Signer.RetryMinMilliseconds) * time.Millisecond)
	awaitTimerAt(t, clock, retry)
	clock.AdvanceTo(retry)
	select {
	case <-changed:
	case <-t.Context().Done():
		t.Fatal("no wake when the signer answered again")
	}
	if up, _ := client.Up(); !up {
		t.Error("woken to a signer still down")
	}
	if !keys.zsk.PublicKey.Equal(client.Public()) {
		t.Error("another key after the signer answered again")
	}
}
