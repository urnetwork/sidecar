//go:build !sidecar_http && !ios_extension && !js

// The outbox on prover hosts (SMTP-M9-09), on testSenderWorld's MX world with one member mailbox the hosts share:
// FS-123's phone half, a phone's entry picked by the rendezvous hash for a host under the cap, left as deferred, and
// sent by a second host whose recorded cap fits; a forged or tampered entry refused; a halted queue held and resumed
// on expiry; or/ written by the sending host read by the composing phone; two hosts racing on one entry sending at
// most twice and keeping one outcome; an entry removed once every outcome is an end and its approval's window has
// passed; and a host that is no consented device taking nothing.
//
// Names are .example and addresses RFC 5737's.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One device of the member: its sidecar id and identity key.
type testOutboxDevice struct {
	sidecarId sidecar.Id
	key       *bridge.SigningSeamKey
}

func newTestOutboxDevice() *testOutboxDevice {
	sidecarId := sidecar.NewId()
	return &testOutboxDevice{sidecarId: sidecarId, key: sidecartest.TestSigningKey("outbox device " + sidecarId.String())}
}

// §6.9's Signed by the device's identity key.
func (self *testOutboxDevice) sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	return &bridge.Signed{
		Body:      body,
		SignerId:  self.sidecarId.Bytes(),
		Signature: self.key.Sign(purpose, signedType, body),
		Type:      uint32(signedType),
	}, nil
}

// The member's admitted, consented devices.
type testOutboxMember struct {
	stateLock sync.Mutex
	devices   map[sidecar.Id][]byte
}

func (self *testOutboxMember) admit(device *testOutboxDevice) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.devices[device.sidecarId] = device.key.PublicKey()
}

func (self *testOutboxMember) key(sidecarId sidecar.Id) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.devices[sidecarId]
}

// One prover host of the member, on the world's MX world and edge, its own pins and keys, the member's mailbox.
type testOutboxHost struct {
	device *testOutboxDevice
	prover *sidecartest.FakeSmtpProver
	host   *sidecar.SmtpProverHost
	sender *sidecar.SmtpSender
	runner *sidecar.SmtpOutboxRunner
}

// A host whose prover's DATA cap is dataProofByteCount, admitted to member, its p/ written by one idle step.
func (self *testSenderWorld) addHost(member *testOutboxMember, dataProofByteCount uint64, hold *sidecar.SmtpStatusHold) *testOutboxHost {
	self.t.Helper()
	return self.addHostOver(member, dataProofByteCount, hold, self.mailbox)
}

// addHost whose prover host, sender and runner reach the member's mailbox through mailbox: the world's, or a view of
// it, a device's cache (sidecartest.FakeSmtpMailboxCache).
func (self *testSenderWorld) addHostOver(member *testOutboxMember, dataProofByteCount uint64, hold *sidecar.SmtpStatusHold, mailbox sidecar.SmtpMailbox) *testOutboxHost {
	self.t.Helper()
	device := newTestOutboxDevice()
	member.admit(device)
	proverSettings := sidecartest.DefaultFakeSmtpProverSettings()
	proverSettings.DataProofByteCount = dataProofByteCount
	proverSettings.Measure = &sidecar.SmtpProverMeasure{
		DataProofBytes: dataProofByteCount, DataBytesPerSecond: 512, MeasureTime: self.tls.clock.Now(), UnitTime: 5 * time.Second,
		HeadByteCount: 831, HeaderRecordByteCount: 1199, EnvelopeGroupCount: 13,
	}
	prover := sidecartest.NewFakeSmtpProver(proverSettings)
	host, err := sidecar.NewSmtpProverHost(&sidecar.SmtpProverHostArgs{
		Prover: prover, Mailbox: mailbox, SidecarId: device.sidecarId, MailEnabled: func() bool { return true },
		Settings: self.settings, Clock: self.tls.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	if err := host.Idle(context.Background()); err != nil {
		self.t.Fatal(err)
	}
	store := sidecartest.NewFakeStore()
	pins := sidecar.NewSmtpPinStore(store.Root(), self.settings, self.tls.clock, nil)
	policy := sidecar.NewSmtpTlsPolicy(
		sidecar.NewSmtpDane(self.tls.anchors, self.tls.clock, nil),
		sidecar.NewSmtpMtaSts(self.tls.zone, self.tls.world.MtaStsTransport(), store.Root(), self.settings, self.tls.clock),
		pins, sidecar.NewSmtpTlsAllowanceStore(store.Root(), self.settings, self.tls.clock), self.tls.gate, self.tls.zone, self.tls.pki.roots,
		self.settings, self.tls.clock)
	sender, err := sidecar.NewSmtpSender(&sidecar.SmtpSenderArgs{
		Dialer: self.stub, Prover: prover, Policy: policy, Pins: pins,
		Dkim:         sidecar.NewSmtpDkimKeys(newTestMemorySecrets(), testEchoDkimPublisher{}, self.settings, self.tls.clock, nil),
		Mailbox:      mailbox,
		SidecarId:    device.sidecarId,
		MemberDevice: func(sidecarId sidecar.Id) bool { return member.key(sidecarId) != nil },
		Measure:      host.Measure, ReadyKeySets: host.ReadyKeySets, SendHold: host.HoldForSend,
		Settings: self.settings, Clock: self.tls.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(sender.Close)
	runner, err := sidecar.NewSmtpOutboxRunner(&sidecar.SmtpOutboxRunnerArgs{
		Sender: sender, Mailbox: mailbox, SidecarId: device.sidecarId, MemberDeviceKey: member.key,
		Consented: func() bool { return true }, Hold: hold, OwnCap: host.Cap, Settings: self.settings, Clock: self.tls.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return &testOutboxHost{device: device, prover: prover, host: host, sender: sender, runner: runner}
}

// The host the rendezvous hash picks among sidecarIds, as the runner computes it.
func testRendezvousPick(effectKey []byte, sidecarIds ...sidecar.Id) sidecar.Id {
	var picked sidecar.Id
	var pickedScore []byte
	for _, sidecarId := range sidecarIds {
		score := sha256.Sum256(append(bytes.Clone(effectKey), sidecarId.Bytes()...))
		if pickedScore == nil || 0 < bytes.Compare(score[:], pickedScore) {
			picked, pickedScore = sidecarId, score[:]
		}
	}
	return picked
}

// Queues message at o/ as its composing device writes it, signed by device.
func (self *testSenderWorld) queue(device *testOutboxDevice, message *sidecar.SmtpOutboundMessage) {
	self.t.Helper()
	signed, err := sidecar.SignSmtpOutboxEntry(message, device.sign)
	if err != nil {
		self.t.Fatal(err)
	}
	if !self.mailbox.PutOutbox(message.EffectKey, signed, message.Message) {
		self.t.Fatal("o/ held the entry already")
	}
}

func (self *testSenderWorld) runOnce(host *testOutboxHost) *sidecar.SmtpOutboxPass {
	self.t.Helper()
	pass, err := host.runner.RunOnce(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	return pass
}

// FS-123's phone half: queued from a phone, the host the hash picks is under the cap and leaves the DATA domain as
// deferred, and a second host whose recorded cap fits sends it; the phone reads the outcome from or/, and its Check
// prices the send on the member's p/ records.
func TestSmtpOutboxFs123PhoneHalf(t *testing.T) {
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true, memberDevice: func(sidecarId sidecar.Id) bool { return member.key(sidecarId) != nil }})
	dataMx := world.addDomain(testDataDomain, testDataHost, testDataAddress, testDataOnlyScript())
	phone := newTestOutboxDevice()
	member.admit(phone)
	small := world.addHost(member, 2*1024, nil)
	large := world.addHost(member, 1024*1024, nil)

	// an effect key the hash gives the small host
	body := strings.Repeat("A line of the body, long enough to pass a small cap.\r\n", 60)
	var message *sidecar.SmtpOutboundMessage
	for {
		message = world.message([]string{"dave@" + testDataDomain}, nil, body)
		if testRendezvousPick(message.EffectKey, small.device.sidecarId, large.device.sidecarId) == small.device.sidecarId {
			break
		}
	}
	// the phone's own sender only queues, and its Check reads the member's p/ records
	if result := world.send(message); testDomainOutcome(t, result, testDataDomain).Outcome != sidecar.SmtpOutcomeQueued {
		t.Fatalf("the phone: %+v", result.Domains)
	}
	phoneSender := world.sender
	world.queue(phone, message)

	if pass := world.runOnce(large); pass.Sent != 0 || pass.Left != 1 {
		t.Errorf("the host the hash did not pick: %+v", pass)
	}
	if pass := world.runOnce(small); pass.Sent != 1 {
		t.Fatalf("the picked host: %+v", pass)
	}
	outcomes, err := world.mailbox.ReadOutcomes(context.Background(), message.EffectKey)
	if err != nil || len(outcomes) != 1 || outcomes[0].Outcome != sidecar.SmtpOutcomeDeferred || outcomes[0].ByteCount <= 2*1024 {
		t.Fatalf("after the small host: %+v, %v", outcomes, err)
	}
	if len(dataMx.Transactions()) != 0 {
		t.Fatal("a host under the cap reached MAIL")
	}
	// the message goes on to the other host, so nothing tells the person that it was too large
	if dsns := world.mailbox.Dsns(); len(dsns) != 0 {
		t.Fatalf("a message left to another host made a DSN: %s", testDsnText(dsns))
	}
	// the small host leaves it from here; the large one takes it
	if pass := world.runOnce(small); pass.Sent != 0 {
		t.Errorf("the small host took it again: %+v", pass)
	}
	if pass := world.runOnce(large); pass.Sent != 1 {
		t.Fatalf("the large host: %+v", pass)
	}
	if transactions := dataMx.Transactions(); len(transactions) != 1 || transactions[0].Mode != sidecar.SmtpModeData {
		t.Fatalf("transactions %+v", transactions)
	}
	// the composing device reads the sending host's outcome
	outcomes, err = world.mailbox.ReadOutcomes(context.Background(), message.EffectKey)
	if err != nil || len(outcomes) != 1 || outcomes[0].Outcome != sidecar.SmtpOutcomeSent || outcomes[0].TlsLevel != sidecar.SmtpTlsLevelIndependentMx {
		t.Errorf("or/ for the phone: %+v, %v", outcomes, err)
	}
	// the entry goes once sent and past its window, which an entry with no approval has none of
	if pass := world.runOnce(large); pass.Removed != 1 {
		t.Errorf("not removed: %+v", pass)
	}
	if effectKeys, _ := world.mailbox.ListOutbox(context.Background()); len(effectKeys) != 0 {
		t.Errorf("o/ still holds %d entries", len(effectKeys))
	}

	// the phone's check: the member's largest cap, and the DATA mode or/ now names
	check, err := phoneSender.Check(context.Background(), world.message([]string{"dave@" + testDataDomain}, nil, body))
	if err != nil {
		t.Fatal(err)
	}
	if domain := check.Domains[0]; domain.CapByteCount != 1024*1024 || domain.Mode != sidecar.SmtpModeData || domain.Prediction != sidecar.SmtpCheckOk || domain.ExpectedDelay <= 0 {
		t.Errorf("the phone's check %+v", domain)
	}
}

// A message past the picked host's DATA cap, left to a host whose recorded cap fits, waits for that host and no
// longer: once the member removes the device that records it, or the message's give-up time passes with that device
// off, the picked host takes the entry again and ends it, too_large with one DSN naming the size and the cap, and the
// entry goes. Until then it stays the other host's, with nothing told.
func TestSmtpOutboxTooLargeEndsWhereNoFittingHostIsLeft(t *testing.T) {
	for name, lose := range map[string]func(world *testSenderWorld, member *testOutboxMember, large *testOutboxHost){
		"the device is removed": func(world *testSenderWorld, member *testOutboxMember, large *testOutboxHost) {
			member.stateLock.Lock()
			defer member.stateLock.Unlock()
			delete(member.devices, large.device.sidecarId)
		},
		"the device never comes back": func(world *testSenderWorld, member *testOutboxMember, large *testOutboxHost) {
			world.tls.clock.Advance(world.settings.RetryGiveUpTimeout)
		},
	} {
		member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
		world := newTestSenderWorld(t, &testSenderOptions{noProver: true, memberDevice: func(sidecarId sidecar.Id) bool { return member.key(sidecarId) != nil }})
		dataMx := world.addDomain(testDataDomain, testDataHost, testDataAddress, testDataOnlyScript())
		phone := newTestOutboxDevice()
		member.admit(phone)
		small := world.addHost(member, 2*1024, nil)
		large := world.addHost(member, 1024*1024, nil)
		body := strings.Repeat("A line of the body, long enough to pass a small cap.\r\n", 60)
		message := world.message([]string{"dave@" + testDataDomain}, nil, body)
		for testRendezvousPick(message.EffectKey, small.device.sidecarId, large.device.sidecarId) != small.device.sidecarId {
			message = world.message([]string{"dave@" + testDataDomain}, nil, body)
		}
		world.queue(phone, message)
		if pass := world.runOnce(small); pass.Sent != 1 {
			t.Fatalf("%s: the picked host: %+v", name, pass)
		}
		// well past the takeover time, and it is still the other host's
		world.tls.clock.Advance(2 * world.settings.OutboxTakeoverTimeout)
		if pass := world.runOnce(small); pass.Sent != 0 || pass.Left != 1 || len(world.mailbox.Dsns()) != 0 {
			t.Fatalf("%s: the small host while the large one may send: %+v, %d DSNs", name, pass, len(world.mailbox.Dsns()))
		}

		lose(world, member, large)
		if pass := world.runOnce(small); pass.Sent != 1 {
			t.Fatalf("%s: the entry waits for a host that will not send it: %+v", name, pass)
		}
		outcomes, err := world.mailbox.ReadOutcomes(context.Background(), message.EffectKey)
		if err != nil || len(outcomes) != 1 || outcomes[0].Outcome != sidecar.SmtpOutcomeTooLarge || outcomes[0].ByteCount <= 2*1024 || outcomes[0].CapByteCount != 2*1024 {
			t.Errorf("%s: or/ %+v, %v", name, outcomes, err)
		}
		if dsns := world.mailbox.Dsns(); len(dsns) != 1 || !bytes.Contains(dsns[0].Dsn, []byte("over the 2048 bytes this device can prove")) {
			t.Errorf("%s: DSNs %s", name, testDsnText(dsns))
		}
		if pass := world.runOnce(small); pass.Removed != 1 || pass.Sent != 0 {
			t.Errorf("%s: the ended entry: %+v", name, pass)
		}
		if transactions := dataMx.Transactions(); len(transactions) != 0 {
			t.Errorf("%s: %d transactions at the MX", name, len(transactions))
		}
	}
}

// A message with one domain left to a host whose cap fits, and another due for its retry, does not wait whole while the
// fitting hosts are away: once they have let the retry pass, the host the hash picks among the rest sends the other
// domain, and leaves the first as it stands for them, with nothing told to the person.
func TestSmtpOutboxOtherDomainsGoWhileOneWaitsForACap(t *testing.T) {
	const retryAfter = 30 * time.Minute
	for _, largeCount := range []int{1, 2} {
		member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
		world := newTestSenderWorld(t, &testSenderOptions{noProver: true, memberDevice: func(sidecarId sidecar.Id) bool { return member.key(sidecarId) != nil }})
		dataMx := world.addDomain(testDataDomain, testDataHost, testDataAddress, testDataOnlyScript())
		phone := newTestOutboxDevice()
		member.admit(phone)
		small, spare := world.addHost(member, 2*1024, nil), world.addHost(member, 2*1024, nil)
		larges := []*testOutboxHost{}
		for range largeCount {
			larges = append(larges, world.addHost(member, 1024*1024, nil))
		}
		recipients := []string{"bob@" + testTlsDomain, "dave@" + testDataDomain}
		message := world.message(recipients, nil, strings.Repeat("A line of the body, long enough to pass a small cap.\r\n", 60))
		for testRendezvousPick(message.EffectKey, small.device.sidecarId, spare.device.sidecarId) != small.device.sidecarId {
			rand.Read(message.EffectKey)
		}
		world.queue(phone, message)
		left := world.tls.clock.Now()
		if err := world.mailbox.WriteOutcomes(context.Background(), message.EffectKey, []*sidecar.SmtpDomainOutcome{
			{Domain: testTlsDomain, Outcome: sidecar.SmtpOutcomeDeferred, UpdateTime: left, RetryAfter: retryAfter},
			{Domain: testDataDomain, Outcome: sidecar.SmtpOutcomeDeferred, UpdateTime: left, ByteCount: 3 * 1024},
		}); err != nil {
			t.Fatal(err)
		}
		outcomesNow := func() []*sidecar.SmtpDomainOutcome {
			outcomes, err := world.mailbox.ReadOutcomes(context.Background(), message.EffectKey)
			if err != nil || len(outcomes) != 2 || outcomes[0].Domain != testTlsDomain || outcomes[1].Domain != testDataDomain {
				t.Fatalf("%d large hosts: or/ %+v, %v", largeCount, outcomes, err)
			}
			return outcomes
		}

		// the retry is the fitting hosts' first
		world.tls.clock.Advance(retryAfter + time.Duration(largeCount)*world.settings.OutboxTakeoverTimeout - time.Second)
		for _, host := range []*testOutboxHost{small, spare} {
			if pass := world.runOnce(host); pass.Sent != 0 || pass.Left != 1 {
				t.Fatalf("%d large hosts: a small host while a large one may still go on: %+v", largeCount, pass)
			}
		}
		world.tls.clock.Advance(time.Second)
		if pass := world.runOnce(spare); pass.Sent != 0 || pass.Left != 1 {
			t.Fatalf("%d large hosts: the host the hash did not pick: %+v", largeCount, pass)
		}
		if pass := world.runOnce(small); pass.Sent != 1 {
			t.Fatalf("%d large hosts: the other domain waits for a host that is away: %+v", largeCount, pass)
		}
		outcomes := outcomesNow()
		if outcomes[0].Outcome != sidecar.SmtpOutcomeSent || len(world.mx.Transactions()) != 1 {
			t.Errorf("%d large hosts: the other domain: %+v, %d transactions", largeCount, outcomes[0], len(world.mx.Transactions()))
		}
		if waits := outcomes[1]; waits.Outcome != sidecar.SmtpOutcomeDeferred || waits.ByteCount != 3*1024 || waits.CapByteCount != 0 ||
			waits.UpdateTime.UnixMilli() != left.UnixMilli() || len(world.mailbox.Dsns()) != 0 {
			t.Errorf("%d large hosts: the domain that waits for a cap: %+v, %d DSNs", largeCount, waits, len(world.mailbox.Dsns()))
		}
		// nothing is left there for a small host
		world.tls.clock.Advance(4 * world.settings.OutboxTakeoverTimeout)
		if pass := world.runOnce(small); pass.Sent != 0 || pass.Left != 1 {
			t.Errorf("%d large hosts: a small host with nothing it can send: %+v", largeCount, pass)
		}

		sent := 0
		for _, large := range larges {
			sent += world.runOnce(large).Sent
		}
		if outcomes := outcomesNow(); sent != 1 || outcomes[1].Outcome != sidecar.SmtpOutcomeSent || len(dataMx.Transactions()) != 1 || len(world.mx.Transactions()) != 1 {
			t.Errorf("%d large hosts, back again: %d sends, %+v, %d and %d transactions", largeCount, sent, outcomes[1],
				len(world.mx.Transactions()), len(dataMx.Transactions()))
		}
	}
}

// A domain deferred to its retry time is the picked host's there: the other host, whose passes run at the same moments,
// takes it over only once the picked one let OutboxTakeoverTimeout pass after that time. Two domains with retry times
// of their own go by the first of them.
func TestSmtpOutboxRetryIsThePickedHostsFirst(t *testing.T) {
	const retryAfter = 30 * time.Minute
	for _, c := range []struct {
		name     string
		outcomes []*sidecar.SmtpDomainOutcome
	}{
		{name: "one domain", outcomes: []*sidecar.SmtpDomainOutcome{
			{Domain: testTlsDomain, Outcome: sidecar.SmtpOutcomeDeferred, RetryAfter: retryAfter},
		}},
		{name: "a later one beside it", outcomes: []*sidecar.SmtpDomainOutcome{
			{Domain: testTlsDomain, Outcome: sidecar.SmtpOutcomeDeferred, RetryAfter: retryAfter},
			{Domain: testDataDomain, Outcome: sidecar.SmtpOutcomeDeferred, RetryAfter: 4 * time.Hour},
		}},
	} {
		member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
		world := newTestSenderWorld(t, &testSenderOptions{noProver: true, memberDevice: func(sidecarId sidecar.Id) bool { return member.key(sidecarId) != nil }})
		phone := newTestOutboxDevice()
		member.admit(phone)
		picked := world.addHost(member, 1024*1024, nil)
		other := world.addHost(member, 1024*1024, nil)
		recipients := []string{}
		for _, outcome := range c.outcomes {
			outcome.UpdateTime = world.tls.clock.Now()
			recipients = append(recipients, "bob@"+outcome.Domain)
		}
		// one entry for the picked host to go on with, one it never comes back to
		live := world.message(recipients, nil, "body\r\n")
		left := world.message(recipients, nil, "body\r\n")
		for _, message := range []*sidecar.SmtpOutboundMessage{live, left} {
			for testRendezvousPick(message.EffectKey, picked.device.sidecarId, other.device.sidecarId) != picked.device.sidecarId {
				rand.Read(message.EffectKey)
			}
			world.queue(phone, message)
			if err := world.mailbox.WriteOutcomes(context.Background(), message.EffectKey, c.outcomes); err != nil {
				t.Fatal(err)
			}
		}

		world.tls.clock.Advance(retryAfter)
		if pass := world.runOnce(other); pass.Sent != 0 || pass.Left != 2 || len(world.mx.Transactions()) != 0 {
			t.Fatalf("%s: the other host as the retry falls due: %+v, %d transactions", c.name, pass, len(world.mx.Transactions()))
		}
		if result, err := picked.sender.Send(context.Background(), live); err != nil || testDomainOutcome(t, result, testTlsDomain).Outcome != sidecar.SmtpOutcomeSent {
			t.Fatalf("%s: the picked host's retry: %+v, %v", c.name, result, err)
		}
		world.tls.clock.Advance(world.settings.OutboxTakeoverTimeout - time.Second)
		world.runOnce(other)
		if transactions := len(world.mx.Transactions()); transactions != 1 {
			t.Fatalf("%s: %d transactions while the picked host may still go on", c.name, transactions)
		}
		world.tls.clock.Advance(time.Second)
		world.runOnce(other)
		outcomes, err := world.mailbox.ReadOutcomes(context.Background(), left.EffectKey)
		if err != nil || len(outcomes) != len(c.outcomes) || outcomes[0].Outcome != sidecar.SmtpOutcomeSent || len(world.mx.Transactions()) != 2 {
			t.Errorf("%s: a silent host's retry: %+v, %v, %d transactions", c.name, outcomes, err, len(world.mx.Transactions()))
		}
	}
}

// An entry signed by a key no device of the member holds, or whose message is not the one it names, is refused and
// never sent.
func TestSmtpOutboxRefusesAForgedEntry(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	host := world.addHost(member, 1024*1024, nil)
	stranger := newTestOutboxDevice()
	world.queue(stranger, world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n"))

	phone := newTestOutboxDevice()
	member.admit(phone)
	tampered := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	signed, err := sidecar.SignSmtpOutboxEntry(tampered, phone.sign)
	if err != nil {
		t.Fatal(err)
	}
	world.mailbox.PutOutbox(tampered.EffectKey, signed, []byte(strings.Replace(string(tampered.Message), "body", "evil", 1)))

	pass := world.runOnce(host)
	if pass.Refused != 2 || pass.Sent != 0 || len(world.mx.Transactions()) != 0 || len(host.prover.Sends()) != 0 {
		t.Errorf("pass %+v, %d transactions", pass, len(world.mx.Transactions()))
	}
}

// A SmtpStatus HALTED hint holds the queue until its retry_after_ms; then it sends.
func TestSmtpOutboxHaltedQueueHoldsAndResumes(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	hold := sidecar.NewSmtpStatusHold(world.settings, world.tls.clock)
	host := world.addHost(member, 1024*1024, hold)
	phone := newTestOutboxDevice()
	member.admit(phone)
	world.queue(phone, world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n"))

	hint, err := proto.Marshal(&protocol.SmtpStatus{Kind: uint32(protocol.SmtpStatusKind_SMTP_STATUS_HALTED), RetryAfterMs: 60_000})
	if err != nil {
		t.Fatal(err)
	}
	hold.Notice(sidecar.PushNotice{Topic: sidecar.PushTopicMail, Kind: uint32(protocol.MessageType_SMTP_STATUS), Hint: hint})
	if pass := world.runOnce(host); !pass.Held || pass.Sent != 0 {
		t.Errorf("a halted queue: %+v", pass)
	}
	world.tls.clock.Advance(59 * time.Second)
	if pass := world.runOnce(host); !pass.Held {
		t.Errorf("a halt ended early: %+v", pass)
	}
	world.tls.clock.Advance(time.Second)
	if pass := world.runOnce(host); pass.Held || pass.Sent != 1 || len(world.mx.Transactions()) != 1 {
		t.Errorf("after the halt: %+v", pass)
	}
}

// A mail whose connection was lost goes again at its own time, though the queue's next look is a minute off, and once it
// went the queue looks a minute later again.
func TestSmtpOutboxGoesOnWhenALostMailIsDue(t *testing.T) {
	var away atomic.Bool
	away.Store(true)
	world := newTestSenderWorld(t, &testSenderOptions{dialer: func(stub *sidecartest.StubSmtpEdgeDialer) sidecar.SmtpEdgeDialer {
		return &testAwayDialer{SmtpEdgeDialer: stub, away: &away}
	}})
	clock := world.tls.clock
	device := newTestOutboxDevice()
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	member.admit(device)
	runner, err := sidecar.NewSmtpOutboxRunner(&sidecar.SmtpOutboxRunnerArgs{
		Sender: world.sender, Mailbox: world.mailbox, SidecarId: device.sidecarId, MemberDeviceKey: member.key,
		Consented: func() bool { return true }, Settings: world.settings, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.queue(device, world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n"))

	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		runner.Run(ctx, nil)
	}()
	defer func() {
		cancel()
		<-ended
	}()
	waitsUntil := func(at time.Time) {
		t.Helper()
		guard := time.After(sidecartest.Scaled(30 * time.Second))
		for {
			pending, added := clock.WatchTimers()
			if slices.ContainsFunc(pending, at.Equal) {
				return
			}
			select {
			case <-added:
			case <-guard:
				t.Fatalf("the queue doesn't wait until %s, only %v", at, pending)
			}
		}
	}

	lost := clock.Now()
	waitsUntil(lost.Add(world.settings.LostRetryTimeout))
	if count := len(world.mx.Transactions()); count != 0 {
		t.Fatalf("%d transactions with no network", count)
	}
	away.Store(false)
	clock.Advance(world.settings.LostRetryTimeout)
	waitsUntil(lost.Add(world.settings.LostRetryTimeout + world.settings.OutboxPollInterval))
	if count := len(world.mx.Transactions()); count != 1 {
		t.Fatalf("%d transactions once the mail was due", count)
	}
}

// The device that composed a message sends it, whichever host the hash names (owner decision 1214); another takes it
// over once the composer has shown nothing for the takeover time.
func TestSmtpOutboxComposerSendsItsOwn(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	phone := world.addHost(member, 1024*1024, nil)
	computer := world.addHost(member, 1024*1024, nil)
	// a message the hash gives the computer
	compose := func() *sidecar.SmtpOutboundMessage {
		for {
			message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
			if testRendezvousPick(message.EffectKey, phone.device.sidecarId, computer.device.sidecarId) == computer.device.sidecarId {
				world.queue(phone.device, message)
				return message
			}
		}
	}
	compose()
	if pass := world.runOnce(computer); pass.Sent != 0 || pass.Left != 1 {
		t.Fatalf("the computer took the phone's mail: %+v", pass)
	}
	if pass := world.runOnce(phone); pass.Sent != 1 || len(world.mx.Transactions()) != 1 {
		t.Fatalf("the phone left its own mail: %+v", pass)
	}
	world.runOnce(phone)
	compose()
	world.tls.clock.Advance(world.settings.OutboxTakeoverTimeout)
	if pass := world.runOnce(computer); pass.Sent != 1 || len(world.mx.Transactions()) != 2 {
		t.Fatalf("the computer did not take over: %+v", pass)
	}
}

// What an app says as it is quit (Sidecar.EndingStopsMail): the host that sends an entry says so while a domain is put
// off, and no longer once the entry is gone or its last domain has an end. The other host never does.
func TestSmtpOutboxSaysThatItsHostIsSending(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	script := sidecartest.DefaultMxScript()
	script.RcptReplies["dave"] = "450 mailbox temporarily unavailable"
	world.addDomain(testDataDomain, testDataHost, testDataAddress, script)
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	composer := world.addHost(member, 1024*1024, nil)
	other := world.addHost(member, 1024*1024, nil)
	pass := func(sending bool) {
		t.Helper()
		world.runOnce(composer)
		world.runOnce(other)
		if composer.runner.Sending() != sending || other.runner.Sending() {
			t.Errorf("sending: the composer %t, the other host %t", composer.runner.Sending(), other.runner.Sending())
		}
	}
	pass(false)
	putOff := world.message([]string{"dave@" + testDataDomain}, nil, "body\r\n")
	world.queue(composer.device, putOff)
	pass(true)
	pass(true)
	if err := world.mailbox.RemoveOutbox(context.Background(), putOff.EffectKey); err != nil {
		t.Fatal(err)
	}
	pass(false)
	world.queue(composer.device, world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n"))
	pass(false)
	if len(world.mx.Transactions()) != 1 {
		t.Errorf("%d transactions", len(world.mx.Transactions()))
	}
}

// A halt that outlasts a message's 5 days never holds it past them: the held queue ends that entry with a DSN that says
// so, dials nothing for it, and leaves a younger one waiting, which goes once the halt is over.
func TestSmtpOutboxHeldQueueEndsWhatIsPastItsDays(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	hold := sidecar.NewSmtpStatusHold(world.settings, world.tls.clock)
	host := world.addHost(member, 1024*1024, hold)
	phone := newTestOutboxDevice()
	member.admit(phone)
	halt := func() {
		hold.Apply(&protocol.SmtpStatus{Kind: uint32(protocol.SmtpStatusKind_SMTP_STATUS_HALTED), RetryAfterMs: uint32((7 * 24 * time.Hour).Milliseconds())})
	}
	halt()
	old := world.message([]string{"bob@" + testTlsDomain}, nil, "old\r\n")
	world.queue(phone, old)
	if pass := world.runOnce(host); !pass.Held || pass.Sent != 0 || pass.Ended != 0 || pass.Left != 1 {
		t.Fatalf("a halted queue: %+v", pass)
	}
	world.tls.clock.Advance(world.settings.RetryGiveUpTimeout - time.Hour)
	young := world.message([]string{"bob@" + testTlsDomain}, nil, "young\r\n")
	world.queue(phone, young)
	if pass := world.runOnce(host); !pass.Held || pass.Ended != 0 || len(world.mailbox.Dsns()) != 0 {
		t.Fatalf("before the message's end: %+v, %s", pass, testDsnText(world.mailbox.Dsns()))
	}
	world.tls.clock.Advance(time.Hour)
	if pass := world.runOnce(host); !pass.Held || pass.Sent != 0 || pass.Ended != 1 || pass.Left != 1 {
		t.Errorf("at the message's end: %+v", pass)
	}
	outcomes, err := world.mailbox.ReadOutcomes(context.Background(), old.EffectKey)
	if err != nil || len(outcomes) != 1 || outcomes[0].Outcome != sidecar.SmtpOutcomeFailed {
		t.Errorf("or/ %+v, %v", outcomes, err)
	}
	dsns := world.mailbox.Dsns()
	if len(dsns) != 1 || !bytes.Equal(dsns[0].EffectKey, old.EffectKey) || !bytes.Contains(dsns[0].Dsn, []byte("could not be delivered within 5 days")) {
		t.Errorf("DSNs %s", testDsnText(dsns))
	}
	if _, err := world.mailbox.ReadOutcomes(context.Background(), young.EffectKey); err == nil {
		t.Error("the younger message has an outcome under the halt")
	}
	if connections := world.mx.Connections(); connections != 0 || len(host.prover.Sends()) != 0 {
		t.Errorf("%d connections and %d proofs under the halt", connections, len(host.prover.Sends()))
	}
	// the halt's end: the ended entry goes, the younger is sent
	hold.Apply(&protocol.SmtpStatus{Kind: uint32(protocol.SmtpStatusKind_SMTP_STATUS_CLEAR)})
	if pass := world.runOnce(host); pass.Held || pass.Removed != 1 || pass.Sent != 1 || len(world.mx.Transactions()) != 1 || len(world.mailbox.Dsns()) != 1 {
		t.Errorf("after the halt: %+v, %d transactions, %d DSNs", pass, len(world.mx.Transactions()), len(world.mailbox.Dsns()))
	}
}

// Two hosts racing on one entry, neither yet in p/ so each takes it: both may prove, and one alone gives the message to
// the server.
func TestSmtpOutboxTwoHostsRacingSendOnce(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	first := world.addHost(member, 1024*1024, nil)
	second := world.addHost(member, 1024*1024, nil)
	phone := newTestOutboxDevice()
	member.admit(phone)
	message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	world.queue(phone, message)
	// neither host's p/ counts as a member device's any more, so the hash picks no one and both take the entry
	member.stateLock.Lock()
	delete(member.devices, first.device.sidecarId)
	delete(member.devices, second.device.sidecarId)
	member.stateLock.Unlock()

	var group sync.WaitGroup
	for _, host := range []*testOutboxHost{first, second} {
		group.Add(1)
		go func() {
			defer group.Done()
			host.runner.RunOnce(context.Background())
		}()
	}
	group.Wait()
	if transactionCount := len(world.mx.Transactions()); transactionCount != 1 {
		t.Errorf("%d transactions", transactionCount)
	}
	outcomes, err := world.mailbox.ReadOutcomes(context.Background(), message.EffectKey)
	if err != nil || len(outcomes) != 1 || outcomes[0].Outcome != sidecar.SmtpOutcomeSent {
		t.Errorf("or/ %+v, %v", outcomes, err)
	}
}

// An entry an older device queued to an address no transaction carries never waits for ever, nor goes without a word: the
// recipients that can be sent to are, once, and one DSN tells the person of the other; an entry with no such recipient
// ends with its DSN, and a DSN the mailbox did not take keeps the entry for the next pass.
func TestSmtpOutboxTellsOfARecipientNoTransactionCarries(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	host := world.addHost(member, 1024*1024, nil)
	phone := newTestOutboxDevice()
	member.admit(phone)
	mixed := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	mixed.Recipients = append(mixed.Recipients, "a%b@"+testTlsDomain)
	world.queue(phone, mixed)
	if pass := world.runOnce(host); pass.Sent != 1 || len(world.mx.Transactions()) != 1 {
		t.Fatalf("the mixed entry: %+v, %d transactions", pass, len(world.mx.Transactions()))
	}
	if recipients := world.mx.Transactions()[0].Recipients; len(recipients) != 1 || !strings.Contains(recipients[0], "bob@") {
		t.Errorf("the transaction named %v", recipients)
	}
	told := func(address string) int {
		count := 0
		for _, dsn := range world.mailbox.Dsns() {
			if bytes.Contains(dsn.Dsn, []byte("Final-Recipient: rfc822; "+address+"\r\n")) && bytes.Contains(dsn.Dsn, []byte("Status: 5.1.3\r\n")) {
				count += 1
			}
		}
		return count
	}
	if count := told("a%b@" + testTlsDomain); count != 1 || len(world.mailbox.Dsns()) != 1 {
		t.Errorf("the other recipient told of %d times: %s", count, testDsnText(world.mailbox.Dsns()))
	}
	if pass := world.runOnce(host); pass.Removed != 1 || len(world.mailbox.Dsns()) != 1 {
		t.Errorf("the ended entry: %+v, %d DSNs", pass, len(world.mailbox.Dsns()))
	}

	alone := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	alone.Recipients = []string{"c!d@other.example"}
	world.queue(phone, alone)
	if _, err := world.faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpHost, KeyPrefix: "smtpmailbox.DepositDsn", Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if pass := world.runOnce(host); pass.Removed != 0 || pass.Left != 1 || told("c!d@other.example") != 0 {
		t.Errorf("a DSN the mailbox did not take: %+v", pass)
	}
	if pass := world.runOnce(host); pass.Removed != 1 || told("c!d@other.example") != 1 {
		t.Errorf("an entry no host can send: %+v, %s", pass, testDsnText(world.mailbox.Dsns()))
	}
	if entries, err := world.mailbox.ListOutbox(context.Background()); err != nil || len(entries) != 0 || len(world.mx.Transactions()) != 1 {
		t.Errorf("%d entries and %d transactions, %v", len(entries), len(world.mx.Transactions()), err)
	}
}

// An entry with an approval stays in o/ after it is sent until the approval's not_after has passed.
func TestSmtpOutboxKeepsAnEntryThroughItsApprovalWindow(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	host := world.addHost(member, 1024*1024, nil)
	phone := newTestOutboxDevice()
	member.admit(phone)
	message := world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
	message.ApprovalNotAfter = world.tls.clock.Now().Add(time.Hour)
	world.queue(phone, message)
	if pass := world.runOnce(host); pass.Sent != 1 {
		t.Fatalf("pass %+v", pass)
	}
	if pass := world.runOnce(host); pass.Removed != 0 || pass.Sent != 0 {
		t.Errorf("inside the window: %+v", pass)
	}
	world.tls.clock.Advance(time.Hour)
	if pass := world.runOnce(host); pass.Removed != 1 {
		t.Errorf("past the window: %+v", pass)
	}
	if len(world.mx.Transactions()) != 1 {
		t.Errorf("%d transactions", len(world.mx.Transactions()))
	}
}

// A host that is no consented device of the member, such as an agent sidecar holding a wrap, takes nothing.
func TestSmtpOutboxUnconsentedHostTakesNothing(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	host := world.addHost(member, 1024*1024, nil)
	phone := newTestOutboxDevice()
	member.admit(phone)
	world.queue(phone, world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n"))
	runner, err := sidecar.NewSmtpOutboxRunner(&sidecar.SmtpOutboxRunnerArgs{
		Sender: host.sender, Mailbox: world.mailbox, SidecarId: host.device.sidecarId, MemberDeviceKey: member.key,
		Consented: func() bool { return false }, Settings: world.settings, Clock: world.tls.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if pass, err := runner.RunOnce(context.Background()); err != nil || pass.Sent != 0 || world.mailbox.OpCount("ListOutbox") != 0 {
		t.Errorf("pass %+v, %v", pass, err)
	}
}

// An automatic unsubscribe reply whose end passed while every host was off is never sent, however soon a host that comes
// back reads it: its decision tells the person that it failed (BW-9, D-BW-9). The same message without an end goes.
func TestSmtpOutboxSendsNothingPastItsEnd(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	host := world.addHost(member, 1024*1024, nil)
	phone := newTestOutboxDevice()
	member.admit(phone)
	ended := world.message([]string{"bob@" + testTlsDomain}, nil, "leave\r\n")
	ended.SendBefore = ended.CreateTime.Add(time.Hour)
	world.queue(phone, ended)
	world.tls.clock.Advance(time.Hour)
	if pass, err := host.runner.RunOnce(context.Background()); err != nil || pass.Sent != 0 || pass.Left != 1 || pass.Refused != 0 {
		t.Fatalf("a pass past the entry's end: %+v, %v", pass, err)
	}
	if outcomes, err := world.mailbox.ReadOutcomes(context.Background(), ended.EffectKey); len(outcomes) != 0 {
		t.Errorf("the ended entry has outcomes %+v, %v", outcomes, err)
	}
	waiting := world.message([]string{"bob@" + testTlsDomain}, nil, "hello\r\n")
	world.queue(phone, waiting)
	if pass, err := host.runner.RunOnce(context.Background()); err != nil || pass.Sent != 1 || pass.Left != 1 {
		t.Fatalf("a pass over a message with no end: %+v, %v", pass, err)
	}
}
