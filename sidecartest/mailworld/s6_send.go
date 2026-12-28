//go:build sidecar_testhooks && !sidecar_http && !js && !ios && !ios_extension && !android && !sdk_mobile_bind

package mailworld

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	s6MxDomain    = "mail.example"
	s6DataDomain  = "data.example"
	s6PlainDomain = "plain.example"
	s6DefaultCap  = 1024 * 1024
	s6SmallCap    = 2 * 1024
)

// The enrolled device and its DNS names, as set up by the tier.
type S6SendDevice struct {
	Sidecar *sidecar.Sidecar
	Root    string
	Label   string
	Close   func()
}

type S6SendSettings struct {
	Enroll func(context.Context, testing.TB, *sidecartest.ScenarioRun, sidecar.Id) (*S6SendDevice, error)
	Edge   func(context.Context, testing.TB, *sidecartest.ScenarioRun, *S6SendDevice,
		*sidecartest.SmtpSendWorld, sidecar.SmtpMxDialer, []S6SendTarget) (sidecar.SmtpEdgeDialer, func() error, error)
}

// The domain and expected local result for one attempt by the enrolled sender.
type S6SendTarget struct {
	Domain  string
	Outcome sidecar.SmtpOutcomeKind
}

type s6Destination struct {
	S6SendTarget
	address  netip.Addr
	script   *sidecartest.MxScript
	tlsLevel sidecar.SmtpTlsLevel
	mode     sidecar.SmtpMode
}

func s6ChunkingDestination() s6Destination {
	return s6Destination{
		S6SendTarget: S6SendTarget{Domain: s6MxDomain, Outcome: sidecar.SmtpOutcomeSent},
		address:      netip.MustParseAddr("198.51.100.25"), tlsLevel: sidecar.SmtpTlsLevelIndependentMx, mode: sidecar.SmtpModeBdat,
	}
}

// The proof release clause of S6. The fixture verifier and MX run on the scenario's clock, and a wire observer
// matches each actual MX write against the releases already recorded by the verifier.
func S6ProofGatedRelease(t testing.TB, settings *S6SendSettings) *sidecartest.Scenario {
	return s6SendScenario(t, settings, s6DefaultCap, true, "", []s6Destination{s6ChunkingDestination()})
}

// The unauthenticated MX performs STARTTLS, then receives no secure SMTP command. The sender's
// mailbox receives the refusal, which names TL4 as the level the person may allow for the domain
// (SmtpDomainOutcome.TlsLevel), and the delivery status notification.
func S6UnauthenticatedMx(t testing.TB, settings *S6SendSettings) *sidecartest.Scenario {
	return s6SendScenario(t, settings, s6DefaultCap, false, "", []s6Destination{{
		S6SendTarget: S6SendTarget{Domain: s6PlainDomain, Outcome: sidecar.SmtpOutcomeTlsRefused},
		address:      netip.MustParseAddr("198.51.100.66"), tlsLevel: sidecar.SmtpTlsLevelUnauthenticated,
	}})
}

// A single draft goes to the CHUNKING domain. Its other recipient alone exceeds the DATA ceiling.
func S6DataCeiling(t testing.TB, settings *S6SendSettings) *sidecartest.Scenario {
	return s6SendScenario(t, settings, s6SmallCap, false, strings.Repeat("\r\n.A line of the DATA message.", 100), []s6Destination{
		s6ChunkingDestination(),
		{
			S6SendTarget: S6SendTarget{Domain: s6DataDomain, Outcome: sidecar.SmtpOutcomeTooLarge},
			address:      netip.MustParseAddr("198.51.100.77"), script: sidecartest.SmtpDataOnlyMxScript(),
			tlsLevel: sidecar.SmtpTlsLevelIndependentMx, mode: sidecar.SmtpModeData,
		},
	})
}

func s6SendScenario(t testing.TB, settings *S6SendSettings, dataCap uint64, holdEnvelope bool, padding string, destinations []s6Destination) *sidecartest.Scenario {
	if settings == nil {
		settings = &S6SendSettings{Enroll: enrollS6T2}
	}
	return &sidecartest.Scenario{Id: "S6", Run: func(ctx context.Context, run *sidecartest.ScenarioRun) error {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()

		sender, err := enrollS6Mailbox(ctx, t, run, settings)
		if err != nil {
			return err
		}
		defer sender.close()
		client, err := sender.device.Sidecar.Mail()
		if err != nil {
			return err
		}
		sender.bind(client, sender.world.Engine(sender.identity.SidecarId))
		dkimPublisher := &M9WorldDkim{}
		capture := run.Net.Capture()
		draft := &sidecar.DaemonMailDraftParams{
			From:    run.CanaryText("sender local part") + "@" + sender.world.Zone(),
			Subject: run.CanaryText("mail subject"), Text: run.CanaryText("mail body") + padding,
		}
		wire := &s6MxDialer{capture: capture}
		script := &sidecartest.FakeSmtpProofScript{MailForwardedAtClientRecord: 5}
		var heldEnvelope chan struct{}
		if holdEnvelope {
			heldEnvelope = make(chan struct{})
			script.HoldAfterClientRecords = 3
			script.OnRecordHeld = sync.OnceFunc(func() { close(heldEnvelope) })
		}
		send := sidecartest.NewSmtpSendWorld(t, &sidecartest.SmtpSendWorldSettings{
			Clock: run.Net.Clock(), NetworkDomain: sender.world.Zone(), Capture: capture, Verifier: script,
			MxDialer: func(world *sidecartest.MxWorld, verifier *sidecartest.FakeSmtpProofVerifier) sidecar.SmtpMxDialer {
				wire.world = world
				if holdEnvelope {
					wire.verifier = verifier
				}
				return wire
			},
		})
		mxs := make([]*sidecartest.ScriptedMx, 0, len(destinations))
		recipients := make([]string, 0, len(destinations))
		targets := make([]S6SendTarget, 0, len(destinations))
		for _, destination := range destinations {
			domain := destination.Domain
			mx := send.AddDomain(domain, "mx."+domain, destination.address, destination.script, destination.Outcome != sidecar.SmtpOutcomeTlsRefused)
			mxs = append(mxs, mx)
			recipients = append(recipients, run.CanaryText("recipient local part for "+domain)+"@"+domain)
			targets = append(targets, destination.S6SendTarget)
		}
		draft.To, draft.Bcc = recipients[:1], recipients[1:]
		dialer, finish, err := s6Edge(ctx, t, run, settings, sender.device, send, wire, targets)
		if err != nil {
			return err
		}
		finishOnce := sync.OnceValue(finish)
		defer finishOnce()

		mailbox, err := client.SmtpMailbox()
		if err != nil {
			return err
		}
		runner, closeSender, err := s6SendRunner(ctx, send, dialer, mailbox, sender.identity, sender.consented, sender.memberKey, dkimPublisher,
			dataCap, heldEnvelope, capture.Logger("mail sender"))
		if err != nil {
			return err
		}
		defer closeSender()
		reply, err := submitS6Draft(ctx, t, run, sender.device.Sidecar, draft)
		if err != nil {
			return fmt.Errorf("mail.send: %w", err)
		}
		if reply.SendId == nil || reply.ApprovalId != nil || !reply.SentCopy || len(reply.Recipients) != len(recipients) || sender.world.Gate.ActionCount() != 1 {
			return errors.New("mail.send did not record one approved draft and its sent copy")
		}
		for i, recipient := range reply.Recipients {
			if recipient.Address != recipients[i] || recipient.Outcome != string(sidecar.MailSendQueued) {
				return fmt.Errorf("mail.send did not queue recipient %d", i+1)
			}
		}
		entries, err := mailbox.ListOutbox(ctx)
		if err != nil {
			return err
		}
		if len(entries) != 1 || slices.ContainsFunc(mxs, func(mx *sidecartest.ScriptedMx) bool { return mx.Connections() != 0 }) {
			return fmt.Errorf("submission left %d outbox entries or opened a connection before the runner", len(entries))
		}
		file, err := mailbox.ReadOutbox(ctx, entries[0])
		if err != nil {
			return fmt.Errorf("read the sealed outbox entry: %w", err)
		}
		queued, err := sidecar.VerifySmtpOutboxEntry(file, sender.memberKey)
		if err != nil {
			return fmt.Errorf("verify the enrolled sender's outbox signature: %w", err)
		}
		if queued.SignerId != sender.identity.SidecarId || queued.Message.SendId != *reply.SendId ||
			!slices.Equal(queued.Message.Recipients, recipients) {
			return errors.New("the outbox entry does not match the enrolled signer and submitted message")
		}
		if err := checkS6Message(queued.Message.Message, draft); err != nil {
			return fmt.Errorf("outbox entry content: %w", err)
		}
		pass, err := runner.RunOnce(ctx)
		if err != nil {
			return fmt.Errorf("send from the member's outbox: %w", err)
		}
		if pass.Sent != 1 {
			return fmt.Errorf("outbox pass = %+v", pass)
		}
		result, err := client.SendResult(ctx, *reply.SendId)
		if err != nil {
			return fmt.Errorf("read the submitted message's result: %w", err)
		}
		if err := finishOnce(); err != nil {
			return err
		}
		send.World.Wait()
		if holdEnvelope {
			if err := wire.check(); err != nil {
				return err
			}
		}
		return checkS6Deliveries(ctx, result, draft, destinations, recipients, mxs, dataCap,
			sender.evs.Repo(sender.world.MailboxId), sender.identity.SidecarId, *reply.SendId)
	}}
}

type s6Mailbox struct {
	device   *S6SendDevice
	identity *sidecar.SidecarIdentity
	reader   *sidecartest.AdmissionDevice
	world    *M8World
	evs      *sidecar.EvsClient
}

func enrollS6Mailbox(ctx context.Context, t testing.TB, run *sidecartest.ScenarioRun, settings *S6SendSettings) (*s6Mailbox, error) {
	tier, err := run.Net.AdmissionTier()
	if err != nil {
		return nil, err
	}
	tier.AclCompile = sidecartest.AclAdmissionCompile
	admission := sidecartest.NewAdmissionNet(t, tier)
	ready := false
	defer func() {
		if !ready {
			admission.Close()
		}
	}()
	enroll := enrollS6T2
	if settings != nil {
		enroll = settings.Enroll
	}
	device, err := enroll(ctx, t, run, admission.NetworkId())
	if err != nil {
		return nil, fmt.Errorf("enroll the sender: %w", err)
	}
	defer func() {
		if !ready {
			device.Close()
		}
	}()
	identity := device.Sidecar.Identity()
	if identity == nil || identity.NetworkId != admission.NetworkId() {
		return nil, errors.New("the sender holds no identity for the scenario network")
	}
	owner := admission.Owner()
	reader := &sidecartest.AdmissionDevice{SidecarId: identity.SidecarId, MemberId: owner.MemberId}
	admission.AdmitSidecar(owner, identity, owner.MemberId, 0)
	admission.MustLand(admission.Sign(owner, bridge.SignedType_SIGNED_OWNER_CONFIRM, admission.OwnerConfirm(reader)))
	if !admission.Consented(reader, owner.MemberId) {
		return nil, errors.New("the sender is not consented in the mailbox member's log")
	}
	capture := run.Net.Capture()
	// The mail fixture also starts its receiver router. Its fleet key belongs in Redis under mx-1.
	if err := capture.Declare("mx-1", "K_mxc_day", sidecartest.PrivacyClassRedis); err != nil {
		return nil, err
	}
	world := NewM8World(t, run.Net, &M8WorldSettings{
		Admission: admission, Policy: M9PolicySend, Root: device.Root, Label: device.Label,
		Stores: func(service string) *sidecar.ServiceHost {
			if service == MailWorldServiceWorld {
				return run.Net.Host()
			}
			return run.Host(service)
		},
		MailWorld: func(settings *MailWorldSettings) { settings.Capture = capture },
	})
	capture.AddSource(func() []*sidecartest.PrivacyItem {
		items := []*sidecartest.PrivacyItem{}
		for _, line := range world.Mail.LogLines() {
			items = append(items, &sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassLog, Name: "mail fixture", Body: []byte(line)})
		}
		return items
	})
	world.Mail.admitReader(identity.SidecarId, identity.IdentityPublicKey)
	evs := world.Mail.device(identity, device.Sidecar.Sign, false, sidecartest.NewFakeStore().Root(), nil)
	ready = true
	return &s6Mailbox{device: device, identity: identity, reader: reader, world: world, evs: evs}, nil
}

func (self *s6Mailbox) close() {
	self.device.Close()
	self.world.Admission.Close()
}

func (self *s6Mailbox) bind(client *sidecar.MailClient, engine *sidecar.AclEngine) {
	client.Bind(&sidecar.MailBinding{
		Evs: self.evs, Engine: engine, Network: self.world.Row,
		Gate: self.world.Gate, Api: self.world.Api, Config: self.world.Config,
		ConfigKey: func(context.Context) (*sidecar.EvsRepoKey, error) { return self.world.ConfigKey, nil },
		Sign: func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
			return self.device.Sidecar.Sign(purpose, signedType, body, nil)
		},
		Standing: m9WorldStanding,
	})
}

func (self *s6Mailbox) consented() bool {
	return self.world.Admission.Consented(self.reader, self.reader.MemberId)
}

func (self *s6Mailbox) memberKey(sidecarId sidecar.Id) []byte {
	if sidecarId == self.identity.SidecarId && self.consented() {
		return bytes.Clone(self.identity.IdentityPublicKey)
	}
	return nil
}

func s6Edge(ctx context.Context, t testing.TB, run *sidecartest.ScenarioRun, settings *S6SendSettings, device *S6SendDevice,
	send *sidecartest.SmtpSendWorld, wire *s6MxDialer, targets []S6SendTarget) (sidecar.SmtpEdgeDialer, func() error, error) {
	if settings == nil || settings.Edge == nil {
		return &s6StubDialer{SmtpEdgeDialer: send.StubDialer, capture: run.Net.Capture()}, func() error {
			send.StubDialer.Wait()
			return nil
		}, nil
	}
	dialer, finish, err := settings.Edge(ctx, t, run, device, send, wire, targets)
	if err != nil {
		return nil, nil, fmt.Errorf("start the SMTP edge: %w", err)
	}
	return dialer, finish, nil
}

func enrollS6T2(_ context.Context, _ testing.TB, run *sidecartest.ScenarioRun, networkId sidecar.Id) (*S6SendDevice, error) {
	api, err := run.Net.Api()
	if err != nil {
		return nil, err
	}
	beforeEnroll, beforeBind := api.RouteCount("POST /network/enroll"), api.RouteCount("POST /sidecar/bind")
	device, err := run.Net.AddSidecarIn("S6 sender", networkId, nil)
	if err != nil {
		return nil, err
	}
	if api.RouteCount("POST /network/enroll") != beforeEnroll+1 || api.RouteCount("POST /sidecar/bind") != beforeBind+1 {
		return nil, errors.New("the sender did not enroll and bind through the scenario API")
	}
	return &S6SendDevice{Sidecar: device.Sidecar(), Root: M8Root, Label: M8Label, Close: device.Close}, nil
}

func submitS6Draft(ctx context.Context, t testing.TB, run *sidecartest.ScenarioRun, device *sidecar.Sidecar, draft *sidecar.DaemonMailDraftParams) (*sidecar.DaemonMailSendReply, error) {
	// A short pathname keeps the local control socket under its platform limit.
	dir, err := os.MkdirTemp("", "ur-s6-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	daemon, err := sidecar.NewDaemon(ctx, &sidecar.DaemonSettings{
		Instance: "test", StateDirectory: dir, SocketPath: path, Version: sidecar.Version,
		Local: sidecar.DefaultSidecarSettings().LocalSettings, Log: run.Net.Capture().Logger("mail daemon"),
	})
	if err != nil {
		return nil, err
	}
	defer daemon.Close()
	for _, method := range sidecar.DaemonMailSendMethods(nil) {
		if err := daemon.RegisterMethod(method); err != nil {
			return nil, err
		}
	}
	if err := daemon.AddSidecar(device.Identity().NetworkId, device); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- daemon.Run() }()
	defer func() {
		daemon.Close()
		if err := <-done; err != nil {
			t.Errorf("the mail daemon did not close: %v", err)
		}
	}()
	rpc, err := sidecar.DialDaemon(ctx, path, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version, Pid: int64(os.Getpid())})
	if err != nil {
		return nil, err
	}
	defer rpc.Close()
	reply := &sidecar.DaemonMailSendReply{}
	return reply, rpc.Call(ctx, sidecar.DaemonMethodMailSend, draft, false, reply)
}

func s6SendRunner(ctx context.Context, send *sidecartest.SmtpSendWorld, dialer sidecar.SmtpEdgeDialer,
	mailbox sidecar.SmtpMailbox, identity *sidecar.SidecarIdentity, consented func() bool, memberKey func(sidecar.Id) []byte,
	publisher sidecar.SmtpDkimPublisher, dataCap uint64, heldEnvelope <-chan struct{}, log sidecar.Logger) (*sidecar.SmtpOutboxRunner, func(), error) {
	proverSettings := sidecartest.SmtpSendWorldProver(dataCap)
	proverSettings.AwaitMxClose = true
	proverSettings.Measure = &sidecar.SmtpProverMeasure{
		DataProofBytes: dataCap, DataBytesPerSecond: 512, MeasureTime: send.Clock.Now(), UnitTime: 5 * time.Second,
		HeadByteCount: 831, HeaderRecordByteCount: 1199, EnvelopeGroupCount: 13,
	}
	if heldEnvelope != nil {
		proverSettings.AwaitHeldEnvelope = func(ctx context.Context) error {
			select {
			case <-heldEnvelope:
				return nil
			case <-ctx.Done():
				return fmt.Errorf("await the envelope record at the proof gate: %w", ctx.Err())
			}
		}
	}
	prover := sidecartest.NewFakeSmtpProver(proverSettings)
	host, err := sidecar.NewSmtpProverHost(&sidecar.SmtpProverHostArgs{
		Prover: prover, Mailbox: mailbox, SidecarId: identity.SidecarId, MailEnabled: consented,
		Settings: send.Settings, Clock: send.Clock, Log: log,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := host.Idle(ctx); err != nil {
		return nil, nil, fmt.Errorf("prepare the enrolled device's fixture prover: %w", err)
	}
	store := sidecartest.NewFakeStore().Root()
	pins := sidecar.NewSmtpPinStore(store, send.Settings, send.Clock, log)
	policy := sidecar.NewSmtpTlsPolicy(sidecar.NewSmtpDane(send.Anchors, send.Clock, nil),
		sidecar.NewSmtpMtaSts(send.Zone, send.World.MtaStsTransport(), store, send.Settings, send.Clock),
		pins, sidecar.NewSmtpTlsAllowanceStore(store, send.Settings, send.Clock), nil, send.Zone, send.Roots, send.Settings, send.Clock)
	sender, err := sidecar.NewSmtpSender(&sidecar.SmtpSenderArgs{
		Dialer: dialer, Prover: prover, Policy: policy, Pins: pins, Mailbox: mailbox,
		Dkim:         sidecar.NewSmtpDkimKeys(newM9WorldSecrets(), publisher, send.Settings, send.Clock, log),
		MemberDevice: func(id sidecar.Id) bool { return memberKey(id) != nil },
		Measure:      host.Measure, ReadyKeySets: host.ReadyKeySets, SendHold: host.HoldForSend,
		Settings: send.Settings, Clock: send.Clock, Log: log,
	})
	if err != nil {
		return nil, nil, err
	}
	runner, err := sidecar.NewSmtpOutboxRunner(&sidecar.SmtpOutboxRunnerArgs{
		Sender: sender, Mailbox: mailbox, SidecarId: identity.SidecarId, MemberDeviceKey: memberKey,
		Consented: consented, OwnCap: host.Cap, Settings: send.Settings, Clock: send.Clock, Log: log,
	})
	if err != nil {
		sender.Close()
		return nil, nil, err
	}
	return runner, sender.Close, nil
}

func checkS6Message(wire []byte, draft *sidecar.DaemonMailDraftParams) error {
	message, err := mail.ReadMessage(bytes.NewReader(wire))
	if err != nil {
		return err
	}
	fromAddress, err := message.Header.AddressList("From")
	if err != nil || len(fromAddress) != 1 || fromAddress[0].Address != draft.From {
		return errors.New("the message does not contain the submitted From address")
	}
	toAddress, err := message.Header.AddressList("To")
	if err != nil || len(toAddress) != 1 || toAddress[0].Address != draft.To[0] {
		return errors.New("the message does not contain the submitted To address")
	}
	body := message.Body
	if strings.EqualFold(message.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
		body = quotedprintable.NewReader(body)
	}
	content, err := io.ReadAll(body)
	if err != nil || message.Header.Get("Subject") != draft.Subject || strings.TrimRight(string(content), "\r\n") != draft.Text {
		return errors.New("the message does not contain the submitted subject and body")
	}
	return nil
}

func checkS6Deliveries(ctx context.Context, result *sidecar.SmtpSendResult, draft *sidecar.DaemonMailDraftParams,
	destinations []s6Destination, recipients []string, mxs []*sidecartest.ScriptedMx, dataCap uint64,
	repo *sidecar.EvsRepo, depositor sidecar.Id, sendId sidecar.Id) error {
	if len(result.Domains) != len(destinations) {
		return fmt.Errorf("the mailbox records %d outcomes for %d destination domains", len(result.Domains), len(destinations))
	}
	var delivered []byte
	for i, destination := range destinations {
		outcome := result.Domains[i]
		if outcome.Domain != destination.Domain || outcome.Outcome != destination.Outcome ||
			outcome.Mode != destination.mode || outcome.TlsLevel != destination.tlsLevel {
			return fmt.Errorf("the mailbox outcome for %s is %+v", destination.Domain, outcome)
		}
		mx := mxs[i]
		switch destination.Outcome {
		case sidecar.SmtpOutcomeSent:
			transactions := mx.Transactions()
			if len(transactions) != 1 {
				return fmt.Errorf("the CHUNKING MX received %d transactions", len(transactions))
			}
			tx := transactions[0]
			if mx.Connections() != 1 || !tx.Secure || tx.Mode != sidecar.SmtpModeBdat ||
				!slices.Equal(tx.Recipients, []string{"<" + recipients[i] + ">"}) {
				return errors.New("the CHUNKING MX did not accept one BDAT delivery to its sole envelope recipient over TLS")
			}
			if err := checkS6Message(tx.Message, draft); err != nil {
				return fmt.Errorf("CHUNKING MX delivery: %w", err)
			}
			if id, ok := sidecar.MailOutboxSendIdOf(tx.Message); !ok || id != sendId ||
				slices.ContainsFunc(draft.Bcc, func(address string) bool { return bytes.Contains(tx.Message, []byte(address)) }) {
				return errors.New("the delivered copy did not keep its submit id or contained a Bcc address")
			}
			delivered = tx.Message
		case sidecar.SmtpOutcomeTlsRefused:
			if err := sidecartest.CheckS6StoppedMx(mx, false); err != nil {
				return fmt.Errorf("unauthenticated MX: %w", err)
			}
			if err := checkS6Dsn(ctx, repo, depositor, draft.From, recipients[i], destination.Domain, sidecar.SmtpTlsRefusalStatus, ""); err != nil {
				return fmt.Errorf("TLS refusal DSN: %w", err)
			}
		case sidecar.SmtpOutcomeTooLarge:
			if err := sidecartest.CheckS6StoppedMx(mx, true); err != nil {
				return fmt.Errorf("DATA MX: %w", err)
			}
			// The sender assembled one RFC 5322 message for both domains. DATA adds one dot per dot-starting line.
			dotLines := bytes.Count(delivered, []byte("\r\n."))
			dataSize := uint64(len(delivered) + dotLines)
			if dotLines == 0 || dataSize <= dataCap || outcome.ByteCount != dataSize || outcome.CapByteCount != dataCap {
				return fmt.Errorf("DATA result counts %d of %d bytes, want %d of %d from the BDAT copy and its %d dot-starting lines",
					outcome.ByteCount, outcome.CapByteCount, dataSize, dataCap, dotLines)
			}
			need := fmt.Sprintf("The message is %d bytes, over the %d bytes", dataSize, dataCap)
			if err := checkS6Dsn(ctx, repo, depositor, draft.From, recipients[i], destination.Domain, "5.3.4", need); err != nil {
				return fmt.Errorf("DATA ceiling DSN: %w", err)
			}
		}
	}
	return nil
}

func checkS6Dsn(ctx context.Context, repo *sidecar.EvsRepo, depositor sidecar.Id, sender, recipient, domain, status, sizeText string) error {
	count := 0
	verify := func(_ *sidecar.EvsDeposit, body io.Reader) error {
		count++
		plaintext, err := io.ReadAll(body)
		if err != nil {
			return err
		}
		message, trailer, err := MailWorldSplitDeposit(plaintext)
		if err != nil {
			return err
		}
		dsn, err := mail.ReadMessage(bytes.NewReader(message))
		if err != nil {
			return err
		}
		to, err := dsn.Header.AddressList("To")
		if err != nil || len(to) != 1 || to[0].Address != sender || dsn.Header.Get("Subject") != "Undelivered mail to "+domain ||
			!slices.Equal(trailer.GetRecipients(), []string{sender}) {
			return errors.New("the DSN does not name the sender and failed domain")
		}
		failure := "\r\nFinal-Recipient: rfc822; " + recipient + "\r\nAction: failed\r\nStatus: " + status + "\r\n"
		if bytes.Count(message, []byte("\r\nFinal-Recipient:")) != 1 || !bytes.Contains(message, []byte(failure)) ||
			(sizeText != "" && !bytes.Contains(message, []byte(sizeText))) {
			return errors.New("the DSN does not contain the expected failure for just the refused recipient")
		}
		return nil
	}
	if err := repo.ReadDeposits(ctx, depositor, 0, verify); err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("the mailbox has %d DSN deposits from the sender", count)
	}
	return nil
}

// Records the edge-visible MX wire on the scenario capture, and checks release order when given a verifier.
type s6MxDialer struct {
	world    *sidecartest.MxWorld
	verifier *sidecartest.FakeSmtpProofVerifier
	capture  *sidecartest.PrivacyCapture

	mu    sync.Mutex
	conns []*s6MxConn
}

func (self *s6MxDialer) DialMx(ctx context.Context, sending, mx netip.Addr) (net.Conn, error) {
	conn, err := self.world.DialMx(ctx, sending, mx)
	if err != nil {
		return nil, err
	}
	observed := &s6MxConn{Conn: conn, verifier: self.verifier}
	self.mu.Lock()
	self.conns = append(self.conns, observed)
	self.mu.Unlock()
	self.capture.AddSource(observed.privacyItems)
	return observed, nil
}

func (self *s6MxDialer) check() error {
	self.mu.Lock()
	defer self.mu.Unlock()
	sessions := self.verifier.Sessions()
	if len(sessions) != 1 || len(self.conns) != 1 {
		return fmt.Errorf("observed %d proof sessions and %d MX connections", len(sessions), len(self.conns))
	}
	session := sessions[0]
	var clientRecords, released, parts int
	credit := 3
	var held []byte
	releasedByEnvelopeProof := false
	for _, call := range session.Calls() {
		switch call.Method {
		case "ClientRecord":
			clientRecords++
			if parts == 1 && 3 < clientRecords && len(call.Released) == 0 {
				held = call.Data
			}
		case "VerifyPart":
			if call.Err != nil {
				return fmt.Errorf("proof part %d refused: %w", call.Part.Index, call.Err)
			}
			parts++
			if call.Part.FirstRecord <= call.Part.LastRecord {
				credit += int(call.Part.LastRecord - call.Part.FirstRecord + 1)
			}
			if call.Part.Index == 2 && len(held) != 0 {
				releasedByEnvelopeProof = slices.ContainsFunc(call.Released, func(record []byte) bool { return bytes.Equal(record, held) })
			}
		}
		released += len(call.Released)
		if released > credit {
			return fmt.Errorf("verifier released %d TLS records with credit for %d at %s", released, credit, call.Method)
		}
	}
	conn := self.conns[0]
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.releaseErr != nil {
		return conn.releaseErr
	}
	if !releasedByEnvelopeProof {
		return errors.New("no envelope record was held and then released by its proof")
	}
	if parts < 3 || !session.MailForwarded() || released <= 3 || released != clientRecords || released != conn.tlsRecords {
		return fmt.Errorf("verified %d parts, released %d of %d client TLS records and wrote %d to the MX", parts, released, clientRecords, conn.tlsRecords)
	}
	return nil
}

type s6MxConn struct {
	net.Conn
	verifier *sidecartest.FakeSmtpProofVerifier

	mu         sync.Mutex
	in         bytes.Buffer
	out        bytes.Buffer
	startTls   bool
	tlsRecords int
	releaseErr error
}

func (self *s6MxConn) Read(p []byte) (int, error) {
	n, err := self.Conn.Read(p)
	self.mu.Lock()
	defer self.mu.Unlock()
	self.in.Write(p[:n])
	return n, err
}

func (self *s6MxConn) Write(p []byte) (int, error) {
	self.mu.Lock()
	self.out.Write(p)
	if self.startTls && self.verifier != nil {
		record := self.tlsRecords
		sessions := self.verifier.Sessions()
		var released [][]byte
		if len(sessions) == 1 {
			released = sessions[0].Released()
		}
		if record >= len(released) || !bytes.Equal(p, released[record]) {
			self.releaseErr = fmt.Errorf("the edge wrote TLS record %d to the MX before the verifier released it", record+1)
			err := self.releaseErr
			self.mu.Unlock()
			return 0, err
		}
		self.tlsRecords++
	} else if bytes.HasSuffix(self.out.Bytes(), []byte("STARTTLS\r\n")) {
		self.startTls = true
	}
	self.mu.Unlock()
	return self.Conn.Write(p)
}

func (self *s6MxConn) privacyItems() []*sidecartest.PrivacyItem {
	self.mu.Lock()
	defer self.mu.Unlock()
	return []*sidecartest.PrivacyItem{
		{Class: sidecartest.PrivacyClassHandler, Name: "smtpedge MX read", Body: bytes.Clone(self.in.Bytes())},
		{Class: sidecartest.PrivacyClassHandler, Name: "smtpedge MX write", Body: bytes.Clone(self.out.Bytes())},
	}
}

type s6StubDialer struct {
	sidecar.SmtpEdgeDialer
	capture *sidecartest.PrivacyCapture
}

func (self *s6StubDialer) DialSmtpEdge(ctx context.Context) (sidecar.SmtpEdgeStream, error) {
	stream, err := self.SmtpEdgeDialer.DialSmtpEdge(ctx)
	if err != nil {
		return nil, err
	}
	captured := &s6StubStream{SmtpEdgeStream: stream}
	self.capture.AddSource(captured.privacyItems)
	return captured, nil
}

type s6StubStream struct {
	sidecar.SmtpEdgeStream
	mu         sync.Mutex
	fromDevice bytes.Buffer
	toDevice   bytes.Buffer
}

func (self *s6StubStream) Write(p []byte) (int, error) {
	n, err := self.SmtpEdgeStream.Write(p)
	self.mu.Lock()
	defer self.mu.Unlock()
	self.fromDevice.Write(p[:n])
	return n, err
}

func (self *s6StubStream) Read(p []byte) (int, error) {
	n, err := self.SmtpEdgeStream.Read(p)
	self.mu.Lock()
	defer self.mu.Unlock()
	self.toDevice.Write(p[:n])
	return n, err
}

func (self *s6StubStream) privacyItems() []*sidecartest.PrivacyItem {
	self.mu.Lock()
	defer self.mu.Unlock()
	return []*sidecartest.PrivacyItem{
		{Class: sidecartest.PrivacyClassHandler, Name: "smtpedge stream from the device", Body: bytes.Clone(self.fromDevice.Bytes())},
		{Class: sidecartest.PrivacyClassHandler, Name: "smtpedge stream to the device", Body: bytes.Clone(self.toDevice.Bytes())},
	}
}
