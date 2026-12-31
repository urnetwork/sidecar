//go:build sidecar_testhooks

// A mail's whole way with the proof of this release (owner decision 1214): the root's own SmtpSender on the network's only
// device, smtpproof's prover, the real ur/smtpedge engine with its limits, each part checked in a process of its own as
// the edge's image does, and a stand-in outside mail server that records what it took. sidecartest's fakes stand for the
// quota's store, the gate and the world's DNS and web PKI. No network, no real mail server and no address but RFC 5737's.
//
//	one device alone     a mail to a server with CHUNKING, one without, and one past the DATA limit
//	near the limit       a mail of close to 100 KiB to a server without CHUNKING
//	a broken upload      starts over from nothing, and the server gets the mail once
//	an answer lost       the server gets the mail once, and it's never sent again
//	many breaks          before the last record, and still one mail
//	side by side         as many networks' sends at once as -send-count says (100 for EDGE-1), under the edge's defaults

package smtpproof_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/smtpedgeservice"
	"github.com/urnetwork/sidecar/smtpproof"
	"github.com/urnetwork/sidecar/smtpproof/proofprocess"
)

var testSendCount = flag.Int("send-count", 4, "how many mails TestTheEdgeTakesSendsSideBySide sends at once")

const (
	testSendRoot        = "root.example"
	testSendLabel       = "n1"
	testSendHeloName    = "o1.out.root.example"
	testSendReportToken = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	// smtpproof's DATA limit on every device (owner decision 1215)
	testSendDataMaxByteCount = 102400
)

var testSendSendingAddress = netip.MustParseAddr("192.0.2.10")

// smtpproof's prover with a measure of the test's own, taken as a restarted device takes its recorded one, so that no
// test waits for the timing of a unit.
type testMeasuredProver struct {
	*smtpproof.Prover
	measure sidecar.SmtpProverMeasure
}

func (self *testMeasuredProver) Measure(ctx context.Context) (*sidecar.SmtpProverMeasure, error) {
	measure := self.measure
	self.TakeMeasure(&measure)
	return &measure, nil
}

// The edge's verifier, its check run in this test program under the check's argument, and the greatest number of checks
// that ran at once. Linux alone has the limits that a check runs under: elsewhere each check says that it didn't happen,
// and a mail waits for it without end.
type testCheckingVerifier struct {
	*smtpproof.Verifier
	checkCount    atomic.Int64
	runningCount  atomic.Int64
	runningMaxNum atomic.Int64
}

func newTestCheckingVerifier(t testing.TB, partMaxByteCount int) *testCheckingVerifier {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Fatalf("the edge's check runs on linux, not %s", runtime.GOOS)
	}
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := proofprocess.DefaultSettings()
	settings.Path, settings.Args = path, []string{testCheckProgramArg}
	settings.ProofMaxByteCount = int64(partMaxByteCount)
	checker := proofprocess.NewChecker(settings)
	self := &testCheckingVerifier{}
	verifier, err := smtpproof.NewPartVerifier(smtpproof.DefaultVerifierSettings(), func(ctx context.Context, statement []byte, proof []byte) error {
		self.checkCount.Add(1)
		running := self.runningCount.Add(1)
		defer self.runningCount.Add(-1)
		for {
			most := self.runningMaxNum.Load()
			if running <= most || self.runningMaxNum.CompareAndSwap(most, running) {
				break
			}
		}
		return checker.Check(ctx, statement, proof)
	})
	if err != nil {
		t.Fatal(err)
	}
	self.Verifier = verifier
	return self
}

// One device's way to the engine: a stream for each dial, as the ur/smtpedge listener hands one over.
type testSendDialer struct {
	world     *testSendEdgeWorld
	networkId sidecar.Id
	sidecarId sidecar.Id
	clientId  sidecar.Id
}

type testSendStream struct {
	net.Conn
	dialer *testSendDialer
	// octets this stream may still take from the device before it breaks, negative for no end
	left atomic.Int64
}

var errTestSendBroken = errors.New("the connection is gone")

func (self *testSendStream) Write(p []byte) (int, error) {
	self.dialer.world.writtenByteCount.Add(int64(len(p)))
	if self.left.Load() < 0 {
		return self.Conn.Write(p)
	}
	if self.left.Add(-int64(len(p))) < 0 {
		self.left.Store(0)
		self.Conn.Close()
		return 0, errTestSendBroken
	}
	return self.Conn.Write(p)
}

func (self *testSendStream) Read(p []byte) (int, error) {
	n, err := self.Conn.Read(p)
	if lost := self.dialer.world.answerLost; err == nil && lost != nil && lost() {
		self.Conn.Close()
		return 0, errTestSendBroken
	}
	return n, err
}

func (self *testSendStream) SendOutcome(ctx context.Context, outcome *protocol.SmtpOutcome) error {
	body, err := proto.Marshal(outcome)
	if err != nil {
		return err
	}
	return self.dialer.world.service.AcceptOutcome(self.dialer.clientId, body)
}

func (self *testSendStream) Abort() error {
	return self.Conn.Close()
}

func (self *testSendDialer) DialSmtpEdge(ctx context.Context) (sidecar.SmtpEdgeStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	world := self.world
	ticketId := make([]byte, 16)
	if _, err := rand.Read(ticketId); err != nil {
		return nil, err
	}
	now := world.sends.Clock.Now()
	ticket := &protocol.SocketTicket{
		TicketId:              ticketId,
		NetworkId:             world.edgeNetworkId.Bytes(),
		Name:                  smtpedgeservice.SmtpEdgeSocketName,
		ListenerClientId:      world.edgeClientId.Bytes(),
		DialerClientId:        self.clientId.Bytes(),
		DialerNetworkId:       self.networkId.Bytes(),
		DialerSidecarId:       self.sidecarId.Bytes(),
		IssueTimeMillis:       uint64(now.UnixMilli()),
		ExpireTimeMillis:      uint64(now.Add(30 * time.Second).UnixMilli()),
		GrantExpireTimeMillis: uint64(now.Add(time.Hour).UnixMilli()),
	}
	sidecarEnd, edgeEnd := sidecartest.NewMxPipe(&net.TCPAddr{}, &net.TCPAddr{})
	stream := &testSendStream{Conn: sidecarEnd, dialer: self}
	stream.left.Store(-1)
	if 0 < world.dialCount.Add(1) && 0 < world.breakAfterByteCount {
		stream.left.Store(world.breakAfterByteCount)
		world.breakAfterByteCount = 0
	}
	world.serving.Go(func() { world.listener.Deliver(edgeEnd, ticket) })
	return stream, nil
}

// The engine, the outside servers, and the devices, each the only one of its network.
type testSendEdgeWorld struct {
	t        testing.TB
	sends    *sidecartest.SmtpSendWorld
	edgeHost *sidecartest.FakeHost
	gate     *sidecartest.FakeSmtpGate
	verifier *testCheckingVerifier
	service  *smtpedgeservice.SmtpEdgeService
	listener *smtpedgeservice.SmtpEdgeTestListener
	settings *smtpedgeservice.SmtpEdgeSettings

	edgeNetworkId sidecar.Id
	edgeClientId  sidecar.Id
	serving       sync.WaitGroup
	dialCount     atomic.Int64
	// what the device wrote on every stream
	writtenByteCount atomic.Int64
	// Set before a send: the next stream breaks once the device wrote so many octets on it. 0 breaks none.
	breakAfterByteCount int64
	// Set before a send: every stream breaks at the first read after it says so. Nil breaks none.
	answerLost func() bool
}

func newTestSendEdgeWorld(t testing.TB) *testSendEdgeWorld {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	self := &testSendEdgeWorld{t: t, edgeNetworkId: sidecar.NewId(), edgeClientId: sidecar.NewId(), gate: sidecartest.NewFakeSmtpGate()}
	settings := smtpedgeservice.DefaultSmtpEdgeSettings()
	settings.Root = testSendRoot
	settings.ReportHostName = "rpt." + testSendRoot
	settings.SendingAddresses = []smtpedgeservice.SmtpSendingAddress{{Address: testSendSendingAddress, HeloName: testSendHeloName}}
	settings.XUrRefKeys = []*smtpedgeservice.SmtpXUrRefKey{{KeyId: 1, Key: bytes.Repeat([]byte{0x5a}, 32)}}
	settings.MxRefusedPrefixes = slices.DeleteFunc(slices.Clone(settings.MxRefusedPrefixes), func(prefix netip.Prefix) bool {
		return prefix == netip.MustParsePrefix("192.0.2.0/24") || prefix == netip.MustParsePrefix("198.51.100.0/24")
	})
	self.settings = settings
	self.verifier = newTestCheckingVerifier(t, settings.ProofPartMaxByteCount)

	clock := sidecartest.NewFakeClock(time.Now().UTC().Truncate(time.Second))
	self.sends = sidecartest.NewSmtpSendWorld(t, &sidecartest.SmtpSendWorldSettings{
		Clock:         clock,
		NetworkDomain: testSendLabel + "." + testSendRoot,
		Dialer: func(sidecarId sidecar.Id) sidecar.SmtpEdgeDialer {
			return &testSendDialer{world: self, networkId: self.addNetwork(sidecarId), sidecarId: sidecarId, clientId: sidecar.NewId()}
		},
	})
	world := self.sends.World
	if err := world.AddMx(testSendHeloName, testSendSendingAddress, nil); err != nil {
		t.Fatal(err)
	}
	world.SetPtr(testSendSendingAddress, testSendHeloName)

	host := sidecartest.NewFakeHost(ctx, clock, sidecartest.NewFaultQueue(), nil, nil)
	self.edgeHost = host
	sidecartest.RegisterSmtpQuotaScripts(host.Redis)
	self.gate.SetBreaker(&smtpedgeservice.SmtpBreakerState{})
	communityLimits := fs31EngineLimits(0)
	communityLimits.Tier = "free"
	self.gate.SetCommunityLimits(communityLimits)
	store := sidecartest.NewFakeSmtpEdgeStore(clock, nil)
	service, err := smtpedgeservice.NewSmtpEdgeServiceWithDeps(ctx, host.ServiceHost(), store, self.verifier, &smtpedgeservice.SmtpEdgeDeps{
		Gate: self.gate, Resolver: world, Dialer: world, Ptr: world, Lookups: store, Halts: store, Sink: sidecartest.NewFakeSmtpAbuseSink(),
	}, settings)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	self.service = service
	t.Cleanup(func() {
		service.Close()
		cancel()
		self.serving.Wait()
	})
	self.listener = smtpedgeservice.NewSmtpEdgeTestListener(service)
	guard, done := context.WithTimeout(ctx, fs31EngineGuardTimeout)
	defer done()
	if err := self.listener.AwaitStarted(guard); err != nil {
		t.Fatalf("the engine did not start: %v", err)
	}

	return self
}

// A network of sidecarId's alone, on Pro's limits (fs31EngineLimits) and with mail on for two days.
func (self *testSendEdgeWorld) addNetwork(sidecarId sidecar.Id) sidecar.Id {
	networkId := sidecar.NewId()
	limits := fs31EngineLimits(0)
	self.edgeHost.Abuse.Set(connect.Id(networkId), sidecar.AbuseStandingStandard, true)
	self.edgeHost.Quota.SetLimits(connect.Id(networkId), limits)
	self.edgeHost.Quota.SetBalance(connect.Id(networkId), 1024*1024*1024)
	self.edgeHost.Gates.AddServiceNetworks(sidecar.ServiceGateSmtpedge, connect.Id(networkId))
	// the send world has one zone, so every network has its label
	self.gate.SetFacts(networkId, &smtpedgeservice.SmtpGateFacts{
		MailEnableTime: self.sends.Clock.Now().Add(-48 * time.Hour), Label: testSendLabel, ReportToken: testSendReportToken, Limits: limits,
	})
	self.gate.SetMailSend(networkId, sidecarId, true)
	return networkId
}

// The only device of a network of its own: it has no computer to leave a mail to.
func (self *testSendEdgeWorld) addDevice() *sidecartest.SmtpSendHost {
	return self.sends.AddProverHost(&testMeasuredProver{
		Prover: smtpproof.NewProverF2(smtpproof.DefaultProverSettings(), nil),
		measure: sidecar.SmtpProverMeasure{
			DataProofBytes: testSendDataMaxByteCount, DataBytesPerSecond: 4096, MeasureTime: self.sends.Clock.Now(), UnitTime: time.Second,
			HeadByteCount: 831, HeaderRecordByteCount: 1199, EnvelopeGroupCount: 13,
		},
	}, nil, nil)
}

// Sends one mail as the composing device does and returns what became of it at domain.
func testSend(ctx context.Context, device *sidecartest.SmtpSendHost, message *sidecar.SmtpOutboundMessage, domain string) (*sidecar.SmtpDomainOutcome, error) {
	result, err := device.Sender.Send(ctx, message)
	if err != nil {
		return nil, err
	}
	for _, outcome := range result.Domains {
		if outcome.Domain == domain {
			return outcome, nil
		}
	}
	return nil, fmt.Errorf("no outcome for %s among %d", domain, len(result.Domains))
}

// The one transaction an outside server took, which must hold the mail under this device's own signature.
func testOneTransaction(t testing.TB, mx *sidecartest.ScriptedMx, recipient string, mode sidecar.SmtpMode, texts ...string) {
	t.Helper()
	transactions := mx.Transactions()
	if len(transactions) != 1 {
		t.Fatalf("the server took %d mails", len(transactions))
	}
	taken := transactions[0]
	if !taken.Secure || taken.Mode != mode || !slices.Equal(taken.Recipients, []string{"<" + recipient + ">"}) {
		t.Errorf("the server took %d in mode %d for %v, inside TLS %t", len(taken.Message), taken.Mode, taken.Recipients, taken.Secure)
	}
	for _, text := range append(texts, "DKIM-Signature: ", "X-UR-Ref: ") {
		if !bytes.Contains(taken.Message, []byte(text)) {
			t.Errorf("the mail lacks %.40q", text)
		}
	}
}

// The network's only device sends to servers outside: one that takes a mail in pieces, and one that doesn't, which takes
// one up to the DATA limit and no larger.
func TestTheOnlyDeviceSendsToAnOutsideServer(t *testing.T) {
	world := newTestSendEdgeWorld(t)
	device := world.addDevice()
	const pieces, whole = "pieces.example", "whole.example"
	inPieces := world.sends.AddDomain(pieces, "mx."+pieces, netip.MustParseAddr("192.0.2.25"), nil, true)
	inOne := world.sends.AddDomain(whole, "mx."+whole, netip.MustParseAddr("192.0.2.26"), sidecartest.SmtpDataOnlyMxScript(), true)
	line := strings.Repeat("abcdefg ", 8) + "\r\n"
	for _, vector := range []struct {
		domain    string
		mx        *sidecartest.ScriptedMx
		mode      sidecar.SmtpMode
		bodyCount int
		outcome   sidecar.SmtpOutcomeKind
	}{
		{domain: pieces, mx: inPieces, mode: sidecar.SmtpModeBdat, bodyCount: 4, outcome: sidecar.SmtpOutcomeSent},
		{domain: whole, mx: inOne, mode: sidecar.SmtpModeData, bodyCount: 4, outcome: sidecar.SmtpOutcomeSent},
		{domain: whole, mx: inOne, mode: sidecar.SmtpModeData, bodyCount: testSendDataMaxByteCount/len(line) + 1, outcome: sidecar.SmtpOutcomeTooLarge},
	} {
		start, written := time.Now(), world.writtenByteCount.Load()
		message := world.sends.Message([]string{"bob@" + vector.domain}, nil, "", "a subject", strings.Repeat(line, vector.bodyCount))
		outcome, err := testSend(t.Context(), device, message, vector.domain)
		if err != nil {
			t.Fatal(err)
		}
		if outcome.Outcome != vector.outcome || outcome.Mode != vector.mode {
			t.Fatalf("%s, %d lines: %+v", vector.domain, vector.bodyCount, outcome)
		}
		if vector.outcome == sidecar.SmtpOutcomeTooLarge {
			if outcome.CapByteCount != testSendDataMaxByteCount || outcome.ByteCount <= outcome.CapByteCount {
				t.Errorf("too large says %d of %d octets", outcome.ByteCount, outcome.CapByteCount)
			}
		}
		// a mail past the limit left the server with the one before it
		testOneTransaction(t, vector.mx, "bob@"+vector.domain, vector.mode, "Subject: a subject\r\n", line)
		t.Logf("%s, a body of %d octets: outcome %d in %v, %d octets written", vector.domain, vector.bodyCount*len(line), outcome.Outcome,
			time.Since(start), world.writtenByteCount.Load()-written)
	}
}

// A mail close under the DATA limit, to a server that doesn't take one in pieces: the largest proof this release makes.
func TestAMailNearTheDataLimitArrives(t *testing.T) {
	world := newTestSendEdgeWorld(t)
	device := world.addDevice()
	const domain = "whole.example"
	mx := world.sends.AddDomain(domain, "mx."+domain, netip.MustParseAddr("192.0.2.26"), sidecartest.SmtpDataOnlyMxScript(), true)
	line := strings.Repeat("abcdefg ", 8) + "\r\n"
	bodyCount := (testSendDataMaxByteCount - 3072) / len(line)
	message := world.sends.Message([]string{"bob@" + domain}, nil, "", "a subject", strings.Repeat(line, bodyCount))
	start := time.Now()
	outcome, err := testSend(t.Context(), device, message, domain)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Outcome != sidecar.SmtpOutcomeSent || outcome.Mode != sidecar.SmtpModeData {
		t.Fatalf("a body of %d octets: %+v", bodyCount*len(line), outcome)
	}
	testOneTransaction(t, mx, "bob@"+domain, sidecar.SmtpModeData, "Subject: a subject\r\n", strings.Repeat(line, bodyCount))
	t.Logf("a body of %d octets: %v, %d checks, %d octets written", bodyCount*len(line), time.Since(start), world.verifier.checkCount.Load(), world.writtenByteCount.Load())
}

// A connection that breaks while a part goes up, as a phone's does when its app is put away: the mail starts over from
// nothing on the next try, with a proof of its own, and arrives once.
func TestABrokenUploadStartsOverAndArrivesOnce(t *testing.T) {
	world := newTestSendEdgeWorld(t)
	device := world.addDevice()
	const domain = "recipient.example"
	mx := world.sends.AddDomain(domain, "mx."+domain, netip.MustParseAddr("192.0.2.25"), nil, true)
	message := world.sends.Message([]string{"bob@" + domain}, nil, "", "a subject", "a line\r\n")
	world.breakAfterByteCount = 1024 * 1024
	first, err := testSend(t.Context(), device, message, domain)
	if err != nil {
		t.Fatal(err)
	}
	if first.Outcome != sidecar.SmtpOutcomeDeferred || len(mx.Transactions()) != 0 {
		t.Fatalf("after the break: %+v, and the server has %d", first, len(mx.Transactions()))
	}
	checked := world.verifier.checkCount.Load()
	world.sends.Clock.Advance(first.RetryAfter)
	second, err := testSend(t.Context(), device, message, domain)
	if err != nil {
		t.Fatal(err)
	}
	if second.Outcome != sidecar.SmtpOutcomeSent || world.dialCount.Load() < 2 || world.verifier.checkCount.Load() <= checked {
		t.Fatalf("the second try: %+v after %d connections", second, world.dialCount.Load())
	}
	testOneTransaction(t, mx, "bob@"+domain, sidecar.SmtpModeBdat, "a line\r\n")
	third, err := testSend(t.Context(), device, message, domain)
	if err != nil {
		t.Fatal(err)
	}
	if third.Outcome != sidecar.SmtpOutcomeSent || len(mx.Transactions()) != 1 {
		t.Errorf("sent again: %+v, and the server has %d", third, len(mx.Transactions()))
	}
}

// The connection ends after the server took the mail and before its answer came, whoever cut it: the send ends
// unconfirmed, the person is told once, and neither this device nor another sends the mail again.
func TestAMailWhoseAnswerIsLostIsNeverSentAgain(t *testing.T) {
	world := newTestSendEdgeWorld(t)
	device, other := world.addDevice(), world.addDevice()
	for i, vector := range []struct {
		domain string
		script *sidecartest.MxScript
		mode   sidecar.SmtpMode
	}{
		{domain: "pieces.example", mode: sidecar.SmtpModeBdat},
		{domain: "whole.example", script: sidecartest.SmtpDataOnlyMxScript(), mode: sidecar.SmtpModeData},
	} {
		mx := world.sends.AddDomain(vector.domain, "mx."+vector.domain, netip.AddrFrom4([4]byte{192, 0, 2, byte(25 + i)}), vector.script, true)
		message := world.sends.Message([]string{"bob@" + vector.domain}, nil, "", "a subject", "a line\r\n")
		told := len(world.sends.Mailbox.Dsns())
		world.answerLost = func() bool { return len(mx.Transactions()) != 0 }
		outcome, err := testSend(t.Context(), device, message, vector.domain)
		world.answerLost = nil
		if err != nil {
			t.Fatal(err)
		}
		if outcome.Outcome != sidecar.SmtpOutcomeUnconfirmed || outcome.RetryAfter != 0 {
			t.Fatalf("%s: %+v", vector.domain, outcome)
		}
		testOneTransaction(t, mx, "bob@"+vector.domain, vector.mode, "a line\r\n")
		dials := world.dialCount.Load()
		world.sends.Clock.Advance(24 * time.Hour)
		for _, sender := range []*sidecartest.SmtpSendHost{device, other} {
			outcome, err := testSend(t.Context(), sender, message, vector.domain)
			if err != nil {
				t.Fatal(err)
			}
			if outcome.Outcome != sidecar.SmtpOutcomeUnconfirmed {
				t.Errorf("%s: a day later: %+v", vector.domain, outcome)
			}
		}
		if len(mx.Transactions()) != 1 || world.dialCount.Load() != dials || len(world.sends.Mailbox.Dsns()) != told+1 {
			t.Errorf("%s: the server has %d, %d more connections, the person was told %d times", vector.domain, len(mx.Transactions()),
				world.dialCount.Load()-dials, len(world.sends.Mailbox.Dsns())-told)
		}
	}
}

// The connection breaks again and again before the mail's last record, each time later in the send: each try starts from
// nothing, the server has nothing until one gets through, and then has the mail once.
func TestManyBreaksBeforeTheLastRecordLeaveOneMail(t *testing.T) {
	world := newTestSendEdgeWorld(t)
	device := world.addDevice()
	const first, domain = "first.example", "recipient.example"
	world.sends.AddDomain(first, "mx."+first, netip.MustParseAddr("192.0.2.25"), nil, true)
	mx := world.sends.AddDomain(domain, "mx."+domain, netip.MustParseAddr("192.0.2.26"), nil, true)
	// what a whole send of this size writes
	outcome, err := testSend(t.Context(), device, world.sends.Message([]string{"bob@" + first}, nil, "", "a subject", "a line\r\n"), first)
	if err != nil || outcome.Outcome != sidecar.SmtpOutcomeSent {
		t.Fatalf("%+v, %v", outcome, err)
	}
	whole := world.writtenByteCount.Load()
	message := world.sends.Message([]string{"bob@" + domain}, nil, "", "a subject", "a line\r\n")
	for _, eighths := range []int64{1, 4, 7} {
		world.breakAfterByteCount = whole * eighths / 8
		dials := world.dialCount.Load()
		outcome, err := testSend(t.Context(), device, message, domain)
		if err != nil {
			t.Fatal(err)
		}
		if outcome.Outcome != sidecar.SmtpOutcomeDeferred || len(mx.Transactions()) != 0 || world.dialCount.Load() == dials {
			t.Fatalf("broken after %d/8 of a send: %+v, and the server has %d", eighths, outcome, len(mx.Transactions()))
		}
		world.sends.Clock.Advance(outcome.RetryAfter)
	}
	// a day's tries may be used up by now, so the next may have to wait for the day after
	for range 3 {
		if outcome, err = testSend(t.Context(), device, message, domain); err != nil {
			t.Fatal(err)
		}
		if outcome.Outcome != sidecar.SmtpOutcomeDeferred {
			break
		}
		world.sends.Clock.Advance(outcome.RetryAfter)
	}
	if outcome.Outcome != sidecar.SmtpOutcomeSent {
		t.Fatalf("the last try: %+v", outcome)
	}
	testOneTransaction(t, mx, "bob@"+domain, sidecar.SmtpModeBdat, "a line\r\n")
}

// EDGE-1 (plan/PHONE-PROVER.md): sends side by side, each a network's of its own, under the edge's default limits. The engine's clock follows the wall
// clock, so its waits and limits run as they do in service. Each mail arrives once, a mail the edge couldn't check in time
// waits and goes on its next try, and never more checks run at once than the edge has turns.
func TestTheEdgeTakesSendsSideBySide(t *testing.T) {
	count := *testSendCount
	world := newTestSendEdgeWorld(t)
	clock := world.sends.Clock
	ctx, cancel := context.WithCancel(t.Context())
	var ticking sync.WaitGroup
	defer ticking.Wait()
	defer cancel()
	ticking.Go(func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if clock.Now().Before(now) {
					clock.AdvanceTo(now)
				}
			}
		}
	})

	servers := make([]*sidecartest.ScriptedMx, count)
	var heldCount, unsentCount atomic.Int64
	times := make([]time.Duration, count)
	start := time.Now()
	var sends sync.WaitGroup
	for i := range count {
		domain := fmt.Sprintf("d%d.example", i+1)
		servers[i] = world.sends.AddDomain(domain, "mx."+domain, netip.AddrFrom4([4]byte{198, 51, 100, byte(i%250 + 1)}), nil, true)
	}
	for i := range count {
		domain := fmt.Sprintf("d%d.example", i+1)
		device := world.addDevice()
		message := world.sends.Message([]string{"bob@" + domain}, nil, "", "a subject", "a line\r\n")
		sends.Go(func() {
			for {
				outcome, err := testSend(ctx, device, message, domain)
				if err != nil {
					t.Errorf("%s: %v", domain, err)
					return
				}
				if outcome.Outcome != sidecar.SmtpOutcomeDeferred {
					if outcome.Outcome != sidecar.SmtpOutcomeSent {
						unsentCount.Add(1)
						t.Errorf("%s: %+v", domain, outcome)
					}
					times[i] = time.Since(start)
					return
				}
				heldCount.Add(1)
				select {
				case <-ctx.Done():
					return
				case <-clock.After(outcome.RetryAfter):
				}
			}
		})
	}
	sends.Wait()
	for i, mx := range servers {
		if taken := len(mx.Transactions()); taken != 1 {
			t.Errorf("d%d.example took %d mails", i+1, taken)
		}
	}
	if most, turns := world.verifier.runningMaxNum.Load(), int64(world.settings.ProofVerifyCount); turns < most {
		t.Errorf("%d checks ran at once, past the edge's %d turns", most, turns)
	}
	slices.Sort(times)
	t.Logf("%d sends in %v: half done by %v, %d held and sent again, %d checks, at most %d at once, %d MiB written", count, time.Since(start),
		times[count/2], heldCount.Load(), world.verifier.checkCount.Load(), world.verifier.runningMaxNum.Load(), world.writtenByteCount.Load()>>20)
}
