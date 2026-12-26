//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-148's send case on T2 (§15.4's paired mail, §14.5; D-MAIL-22's phone clause, adopted by QD-1683; owner decision
// 816's answer 25; STORAGE-814 T77): a MailPairedWorld (paired.go) whose receiver D sends internet mail as a desktop ur
// daemon does, so a paired device's internet send goes out through §14's outbound path by the route
// mailRemoteSendModeFor answers.
//
//	receiver  D's mail is M9World's owner's laptop's sending client (m9_world.go) on the paired world's M8World: its
//	          o/ entries signed by the laptop's identity key, the network's standing a verified standard one, and the
//	          laptop as the member's prover host, its runner and SmtpSender sending D's o/ to ScriptedMxs behind SMTP's
//	          stub edge. With ReceiverProves its client binds that sender (M9WorldSettings.ClientProves), a desktop
//	          receiver, so a paired device's send queues in D's outbox (receiver_outbox); without it D is a phone
//	          receiver, which proves nothing
//	prover    a device ProvingDevice makes is a paired desktop that proves its own sends (paired_proves): its
//	          MailBinding.RemoteSender composes an SmtpSender over D's filing (sidecar.MailRemoteTestSmtpMailbox) as the
//	          Sidecar composes one (mail_remote_prover_sidecar.go), on the send world's stub edge, resolver and PKI,
//	          with a FakeSmtpProver and prover host of its own, whose p/ record stays on the device, and DKIM keys in
//	          secrets of its own, so its or/ outcomes and DSNs reach D by file_outcomes and file_dsn. Each attempt the
//	          device's prover makes is told to the test (AwaitAttempt) once the sender's Send returns
//	domains   AddDomain adds a recipient domain to the send world, its one MX a ScriptedMx
//
// Readings and gaps, as the report names them: D's island and its mail client name different sidecar_ids (paired.go's
// readings), so D's o/ entries are signed by M8World's owner's laptop's key, the one its runner admits. The proving
// device's resolver, PKI and edge are the send world's stand-ins, not the Sidecar's (MailSendSettings.ResolverFactory
// and the generation's ur/smtpedge socket), which T3 runs. Nothing sleeps: a step waits for an attempt's end, the
// outbox pass's end or a call's answer.

package mailworld

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What a MailPairedSendWorld is built with.
type MailPairedSendWorldSettings struct {
	// The paired world's settings; nil takes the defaults.
	Paired *MailPairedWorldSettings
	// D proves (a desktop receiver): a paired device's internet sends queue in its outbox. False is a phone receiver.
	ReceiverProves bool
	// The DATA cap of every prover's FakeSmtpProver, D's and each proving device's. Zero takes M9's default.
	DataProofByteCount uint64
	// The network's label; empty is M8Label.
	Label string
	// The Redis the router and the world's services run on, server's on T3 (mailIslandStores); nil keeps the fake
	// host's.
	Redis sidecar.Redis
}

// The world (see the file header). Its exported fields are set once, by NewMailPairedSendWorld.
type MailPairedSendWorld struct {
	*MailPairedWorld
	// D's sending: its M9World, whose Owner is D's mail client, and whose Send is the outbound world every prover
	// sends through.
	M9 *M9World

	dataProofByteCount uint64
}

// One paired desktop that proves its own internet sends (the file header's prover row).
type MailPairedProver struct {
	*MailPairedDevice
	// POST /smtp/dkim-keys as the device's own DKIM keys call it: every selector it published.
	Dkim *M9WorldDkim

	world    *MailPairedSendWorld
	attempts chan *MailPairedAttempt

	stateLock sync.Mutex
	// how many senders the device's prover composed, and the mail_send events they raised
	composed int
	events   []sidecar.SidecarEvent
}

// One attempt of a proving device's prover: what its SmtpSender's Send answered.
type MailPairedAttempt struct {
	Message *sidecar.SmtpOutboundMessage
	Result  *sidecar.SmtpSendResult
	Err     error
}

// The world on net (see the file header), settings nil taking the defaults: a phone receiver.
func NewMailPairedSendWorld(t testing.TB, net *sidecartest.Net, settings *MailPairedSendWorldSettings) *MailPairedSendWorld {
	t.Helper()
	if settings == nil {
		settings = &MailPairedSendWorldSettings{}
	}
	paired := settings.Paired
	if paired == nil {
		paired = &MailPairedWorldSettings{}
	}
	m9Settings := DefaultM9WorldSettings()
	if settings.DataProofByteCount != 0 {
		m9Settings.DataProofByteCount = settings.DataProofByteCount
	}
	// D's island store under the mailbox, as NewMailPairedWorld's, and members sending as every alias
	host := newMailPairedHost(t, net)
	m9Settings.M8 = &M8WorldSettings{Host: host, Policy: M9PolicySend, Label: settings.Label, Stores: mailIslandStores(host, settings.Redis)}
	m9Settings.ClientProves = settings.ReceiverProves
	m9 := NewM9World(t, net, m9Settings)
	return &MailPairedSendWorld{
		MailPairedWorld:    newMailPairedWorldOn(t, net, paired, m9.M8, m9.Owner),
		M9:                 m9,
		dataProofByteCount: m9Settings.DataProofByteCount,
	}
}

// A recipient domain whose one MX, at address, serves script (nil the default's), authenticated to TL3 under the send
// world's PKI.
func (self *MailPairedSendWorld) AddDomain(domain string, address netip.Addr, script *sidecartest.MxScript) *sidecartest.ScriptedMx {
	self.t.Helper()
	return self.M9.AddDomain(domain, address, script, true)
}

// A device named name as Device makes one, which proves its own internet sends (the file header's prover row).
func (self *MailPairedSendWorld) ProvingDevice(name string) *MailPairedProver {
	self.t.Helper()
	prover := &MailPairedProver{Dkim: &M9WorldDkim{}, world: self, attempts: make(chan *MailPairedAttempt, 16)}
	prover.MailPairedDevice = self.islandDevice(name, prover.compose)
	return prover
}

// The device's remote sender over filing (the file header's prover row), as M9World.buildProver builds the laptop's
// over the member's mailbox.
func (self *MailPairedProver) compose(device *MailPairedDevice, filing sidecar.MailRemoteFiling) (sidecar.MailRemoteSender, error) {
	send := self.world.M9.Send
	clock := send.Clock
	mailbox := sidecar.MailRemoteTestSmtpMailbox(filing)
	store := sidecartest.NewFakeStore()
	pins := sidecar.NewSmtpPinStore(store.Root(), send.Settings, clock, nil)
	policy := sidecar.NewSmtpTlsPolicy(
		sidecar.NewSmtpDane(send.Anchors, clock, nil),
		sidecar.NewSmtpMtaSts(send.Zone, send.World.MtaStsTransport(), store.Root(), send.Settings, clock),
		pins, sidecar.NewSmtpTlsAllowanceStore(store.Root(), send.Settings, clock), nil, send.Zone, send.Roots,
		send.Settings, clock)
	capByteCount := self.world.dataProofByteCount
	proverSettings := sidecartest.SmtpSendWorldProver(capByteCount)
	proverSettings.Measure = &sidecar.SmtpProverMeasure{
		DataProofBytes: capByteCount, DataBytesPerSecond: 512, MeasureTime: clock.Now(), UnitTime: 5 * time.Second,
		HeadByteCount: 831, HeaderRecordByteCount: 1199, EnvelopeGroupCount: 13,
	}
	prover := sidecartest.NewFakeSmtpProver(proverSettings)
	host, err := sidecar.NewSmtpProverHost(&sidecar.SmtpProverHostArgs{
		Prover: prover, Mailbox: mailbox, SidecarId: device.SidecarId(), MailEnabled: func() bool { return true },
		Settings: send.Settings, Clock: clock,
	})
	if err != nil {
		return nil, err
	}
	// its p/ record, kept on the device, which the sender's measure reads
	if err := host.Idle(self.world.Context()); err != nil {
		return nil, err
	}
	sender, err := sidecar.NewSmtpSender(&sidecar.SmtpSenderArgs{
		Dialer:       send.StubDialer,
		Prover:       prover,
		Policy:       policy,
		Pins:         pins,
		Dkim:         sidecar.NewSmtpDkimKeys(newM9WorldSecrets(), self.Dkim, send.Settings, clock, nil),
		Mailbox:      mailbox,
		MemberDevice: func(sidecarId sidecar.Id) bool { return sidecarId == device.SidecarId() },
		Measure:      host.Measure,
		ReadyKeySets: host.ReadyKeySets,
		SendHold:     host.HoldForSend,
		Events: func(event sidecar.SidecarEvent) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.events = append(self.events, event)
		},
		Settings: send.Settings,
		Clock:    clock,
	})
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.composed += 1
	self.stateLock.Unlock()
	return &mailPairedProvingSender{prover: self, sender: sender}, nil
}

// Waits for the next attempt of the device's prover to end, within the mail world's step timeout.
func (self *MailPairedProver) AwaitAttempt() *MailPairedAttempt {
	t := self.world.t
	t.Helper()
	ctx, cancel := context.WithTimeout(self.world.Context(), self.world.M8.Mail.Settings().StepTimeout)
	defer cancel()
	select {
	case attempt := <-self.attempts:
		return attempt
	case <-ctx.Done():
		t.Fatalf("%s's prover made no attempt", self.Name)
		return nil
	}
}

// How many senders the device's prover composed: one for the client's life, made at its first proved send.
func (self *MailPairedProver) Composed() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.composed
}

// The mail_send events the device's senders raised.
func (self *MailPairedProver) MailSendEvents() []sidecar.SidecarEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	events := []sidecar.SidecarEvent{}
	for _, event := range self.events {
		if event.Kind == sidecar.SidecarEventMailSend {
			events = append(events, event)
		}
	}
	return events
}

// The proving device's sender: the SmtpSender, each attempt told to the test.
type mailPairedProvingSender struct {
	prover *MailPairedProver
	sender *sidecar.SmtpSender
}

// See sidecar.MailRemoteSender.
func (self *mailPairedProvingSender) Send(ctx context.Context, message *sidecar.SmtpOutboundMessage) (*sidecar.SmtpSendResult, error) {
	result, err := self.sender.Send(ctx, message)
	select {
	case self.prover.attempts <- &MailPairedAttempt{Message: message, Result: result, Err: err}:
	case <-ctx.Done():
	}
	return result, err
}

// See sidecar.MailRemoteSender.
func (self *mailPairedProvingSender) Close() {
	self.sender.Close()
}

// The messages D's own client deposited into the member's mailbox and no reader has taken, oldest first: a send's
// member part and a proved send's DSNs, as D files them.
func (self *MailPairedSendWorld) ReceiverDeposits() [][]byte {
	self.t.Helper()
	m8 := self.M8
	messages := [][]byte{}
	err := m8.OwnerEvs.Repo(m8.MailboxId).ReadDeposits(self.Context(), m8.Owner.SidecarId, 0, func(deposit *sidecar.EvsDeposit, body io.Reader) error {
		plaintext, err := io.ReadAll(body)
		if err != nil {
			return err
		}
		message, _, err := MailWorldSplitDeposit(plaintext)
		if err != nil {
			return err
		}
		messages = append(messages, message)
		return nil
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return messages
}
