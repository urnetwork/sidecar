package computeservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testTunnelNewEvidenceHost = "next-evidence.example"
	testTunnelInstanceHost    = "instance-keys.example"
	testTunnelInvokeHost      = "invoke-only.example"
)

// Signs the existing policy fixture under new test keys and verifies it using the normal policy builder.
type testTunnelPolicies struct {
	builder  *sidecar.ComputePolicyBuilder
	signer   ssh.Signer
	document []byte
}

func newTestTunnelPolicies(t *testing.T) *testTunnelPolicies {
	t.Helper()
	newKey := func() ssh.Signer {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	root, key := newKey(), newKey()
	start := sidecartest.DefaultClockStart()
	certificate := &ssh.Certificate{
		Key:             key.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           "tunnel-fixture",
		ValidPrincipals: []string{sidecar.ComputePolicyNamespace},
		ValidAfter:      uint64(start.Add(-time.Hour).Unix()),
		ValidBefore:     uint64(start.Add(24 * time.Hour).Unix()),
	}
	if err := certificate.SignCert(rand.Reader, root); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	document, err := os.ReadFile("../testdata/attest/policy/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	return &testTunnelPolicies{
		builder: sidecar.NewComputePolicyBuilder(&sidecar.ComputePolicyBuilderArgs{
			ReleaseKeys: []ssh.PublicKey{root.PublicKey()},
			Clock:       sidecartest.NewFakeClock(start),
		}),
		signer:   signer,
		document: document,
	}
}

func (self *testTunnelPolicies) evidence(t *testing.T, version uint64, host string, expires time.Time) (*sidecar.ComputePolicy, *sidecar.ComputePolicy) {
	t.Helper()
	var policy sidecar.ComputePolicy
	if err := json.Unmarshal(self.document, &policy); err != nil {
		t.Fatal(err)
	}
	policy.Version = version
	policy.NotAfterMs = expires.UnixMilli()
	policy.Provider("teetest").Transport = &sidecar.ComputePolicyTeeTransport{
		Evidence:      sidecar.ComputePolicyTeeEndpoint{Host: host, Path: "/evidence/{model}"},
		InstanceList:  sidecar.ComputePolicyTeeEndpoint{Host: testTunnelInstanceHost, Path: "/instances/{model}"},
		Invoke:        sidecar.ComputePolicyTeeEndpoint{Host: testTunnelInvokeHost, Path: "/e2e/invoke"},
		BindingScheme: sidecar.ComputePolicySchemeChutesE2e,
		Envelope:      "test-tee-envelope-v1",
		InvokeHeaders: []string{"x-chute-id", "x-instance-id", "x-e2e-nonce"},
	}
	document, err := json.Marshal(&policy)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sidecar.ComputeSshsigSign(rand.Reader, self.signer, self.builder.Namespace(), document)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := self.builder.Verify(document, signature, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &policy, verified
}

func TestTunnelRequiresCurrentSignedEvidenceAuthority(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	policies := newTestTunnelPolicies(t)
	unsigned, signed := policies.evidence(t, 1, testTunnelEvidenceHost, start.Add(time.Hour))
	_, rotated := policies.evidence(t, 2, testTunnelNewEvidenceHost, start.Add(time.Hour))
	var policy atomic.Pointer[sidecar.ComputePolicy]
	world := newTestTunnelWorld(t, &testTunnelWorldOptions{
		policy: policy.Load,
		settings: func(settings *ComputeEngineSettings) {
			settings.Tunnel.EvidenceHosts = append(settings.Tunnel.EvidenceHosts, testTunnelEvidence)
		},
	})
	newAddress := netip.MustParseAddr("203.0.113.11")
	world.dialer.names[testTunnelNewEvidenceHost] = []netip.Addr{newAddress}
	world.dialer.route(netip.AddrPortFrom(newAddress, 443), world.setup)
	tunnel, _ := world.device(world.fixture.token())
	ctx := context.Background()
	for _, snapshot := range []*sidecar.ComputePolicy{nil, unsigned} {
		policy.Store(snapshot)
		_, err := tunnel.DialRaw(ctx, testTunnelEvidence)
		requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	}

	policy.Store(signed)
	for _, target := range []string{
		testTunnelEvidenceHost + ":8443",
		testTunnelEvidenceHost + ".elsewhere:443",
		testTunnelInstanceHost + ":443",
		testTunnelInvokeHost + ":443",
		netip.AddrPortFrom(testTunnelEvidenceAddr, 443).String(),
	} {
		_, err := tunnel.DialRaw(ctx, target)
		requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	}
	if world.dialer.dialCount() != 0 {
		t.Fatal("an unauthorized evidence target was dialed")
	}

	old, err := tunnel.DialTls(ctx, strings.ToUpper(testTunnelEvidence))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	recheck := world.fixture.engine.tunnelSettings().SetupRecheckInterval
	testTunnelAwaitTimerAt(t, world.fixture.clock, start.Add(recheck))
	policy.Store(rotated)
	_, err = tunnel.DialRaw(ctx, testTunnelEvidence)
	requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	if world.dialer.dialCount() != 1 {
		t.Fatal("the withdrawn evidence host was dialed again")
	}

	world.fixture.clock.Advance(recheck)
	requireEvidenceTunnelClosed(t, old)
	fresh, err := tunnel.DialRaw(ctx, testTunnelNewEvidenceHost+":443")
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if echo := testTunnelEcho(t, fresh, []byte("evidence")); string(echo) != "evidence" {
		t.Fatalf("echo %q", echo)
	}
}

func TestTunnelPolicyRotationDuringResolutionRefusesBeforeDial(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	policies := newTestTunnelPolicies(t)
	_, signed := policies.evidence(t, 1, testTunnelEvidenceHost, start.Add(time.Hour))
	_, rotated := policies.evidence(t, 2, testTunnelNewEvidenceHost, start.Add(time.Hour))
	var policy atomic.Pointer[sidecar.ComputePolicy]
	policy.Store(signed)
	world := newTestTunnelWorld(t, &testTunnelWorldOptions{policy: policy.Load})
	world.dialer.onResolve = func(host string) {
		if host == testTunnelEvidenceHost {
			policy.Store(rotated)
		}
	}
	tunnel, _ := world.device(world.fixture.token())
	_, err := tunnel.DialRaw(context.Background(), testTunnelEvidence)
	requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	if world.dialer.dialCount() != 0 {
		t.Fatal("the withdrawn evidence host was dialed after resolution")
	}
}

func TestTunnelEvidenceEndsAtPolicyExpiry(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	expires := start.Add(time.Second)
	_, signed := newTestTunnelPolicies(t).evidence(t, 1, testTunnelEvidenceHost, expires)
	world := newTestTunnelWorld(t, &testTunnelWorldOptions{policy: func() *sidecar.ComputePolicy { return signed }})
	tunnel, _ := world.device(world.fixture.token())
	conn, err := tunnel.DialRaw(context.Background(), testTunnelEvidence)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	testTunnelAwaitTimerAt(t, world.fixture.clock, expires)
	world.fixture.clock.Advance(time.Second)
	requireEvidenceTunnelClosed(t, conn)
	_, err = tunnel.DialRaw(context.Background(), testTunnelEvidence)
	requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	if world.dialer.dialCount() != 1 {
		t.Fatal("the expired evidence host was dialed again")
	}
}

func TestTunnelEvidenceExpiryClosesWithStalledPolicyRead(t *testing.T) {
	start := sidecartest.DefaultClockStart()
	recheck := DefaultComputeTunnelSettings().SetupRecheckInterval
	expires := start.Add(recheck + time.Second)
	_, signed := newTestTunnelPolicies(t).evidence(t, 1, testTunnelEvidenceHost, expires)
	var stall atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	returned := make(chan struct{})
	world := newTestTunnelWorld(t, &testTunnelWorldOptions{policy: func() *sidecar.ComputePolicy {
		if stall.Load() {
			close(entered)
			<-release
			defer close(returned)
		}
		return signed
	}})
	releaseRead := sync.OnceFunc(func() { close(release) })
	defer releaseRead()

	tunnel, _ := world.device(world.fixture.token())
	conn, err := tunnel.DialTls(context.Background(), testTunnelEvidence)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	testTunnelAwaitTimerAt(t, world.fixture.clock, start.Add(recheck))
	stall.Store(true)
	world.fixture.clock.Advance(recheck)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the open tunnel did not recheck the policy")
	}

	world.fixture.clock.Advance(time.Second)
	requireEvidenceTunnelClosed(t, conn)
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		count, changed := world.fixture.engine.inFlightCount.Get()
		if count == 0 {
			break
		}
		select {
		case <-changed:
		case <-deadline.C:
			t.Fatal("the expired tunnel is still in flight")
		}
	}
	select {
	case <-returned:
		t.Fatal("the test policy read returned before the tunnel drained")
	default:
	}
	releaseRead()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("the released policy read remained blocked")
	}
}

func TestTunnelPreservesNrasAndEnclaveSetupWithoutPolicy(t *testing.T) {
	world := newTestTunnelWorld(t, &testTunnelWorldOptions{policy: func() *sidecar.ComputePolicy { return nil }})
	nrasHost, _, err := net.SplitHostPort(computeTunnelNrasAuthority)
	if err != nil {
		t.Fatal(err)
	}
	world.dialer.names[nrasHost] = []netip.Addr{testTunnelEvidenceAddr}
	world.dialer.route(netip.AddrPortFrom(testTunnelEvidenceAddr, 443), world.setup)
	world.allowlist.set(testTunnelSetup, &testTunnelAllowlistEntry{
		networkId: world.fixture.networkId, enclaveId: testComputeId("enclave-1"), state: "attesting",
	})
	tunnel, _ := world.device(world.fixture.token())
	for _, target := range []string{computeTunnelNrasAuthority, testTunnelSetup} {
		conn, err := tunnel.DialRaw(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	if world.dialer.dialCount() != 2 {
		t.Fatal("the fixed NRAS and approved enclave targets were not both dialed")
	}
}

func requireEvidenceTunnelClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatalf("the evidence tunnel did not close: %v", err)
	}
}
