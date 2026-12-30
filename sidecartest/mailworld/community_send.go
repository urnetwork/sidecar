//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-137's send case on T2 (§22.8; §14.4, §14.5, §15.4 and §15.5 on Community; D-SMTP-24, D-MAIL-17; owner decision
// 816; STORAGE-814 T76): mail to a Community network with no store indexer, from a sidecar that sends it as §14's
// outbound path sends any internet mail, waits in its sender's outbox while the network's one receiver is offline and
// lands once that receiver serves. A MailCommunityWorld, its receiver D, beside an SmtpSendWorld on its clock:
//
//	sender   one prover host of the sending network (SmtpSendWorld.AddHost): its runner takes the member's o/ entries
//	         and its SmtpSender sends them through SMTP's stub edge, the FakeSmtpProver's crypto/tls client speaking to
//	         the MX, and its or/ outcomes are the sending mailbox's (FakeSmtpMailbox)
//	mx       the Community network's domain, signed, in the send world's MxWorld: its one MX the router's host
//	         (MailWorldSettings.MxHost) at an RFC 5737 address, its TLSA DANE-EE over D's key, the key D publishes, so
//	         the sender reaches TL1 and checks the key the receiver holds, as a sender on the internet would
//	dial     the edge's dial to that address is a sender's connection through the lb to the world's router (MailWorld's
//	         connect) from the edge's sending address; any other address dials the MxWorld's own servers
//	quiet    the router answers STARTTLS's 220 only once its quiet time has passed on the world's clock, which nothing
//	         else moves while a pass runs: RunOnce runs the pass in the background and moves the clock to each wait the
//	         router arms at its quiet time, until the pass ends
//	hold     with no device serving the router holds the handshake for a woken receiver (§15.6): RunOnce moves the clock
//	         through the hold too, from find to find, to its end
//
// Who sends is another network's sidecar: mail from another URnetwork network, Community or not, travels as internet
// mail through smtpedge and mxedge (§22.8's FS-137 row), and this world's receiver, D, takes it as it takes any
// sender's. A sender of the network's own internet mail is §14.5's on the network's own store (smtp_outbox.go's holder
// row), whose sends reach their MXs the same way. Nothing sleeps: a step waits on the router, a timer of the world's
// clock or the pass's end. Names are .example and addresses RFC 5737's.

package mailworld

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mxedgeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The Community network's MX address in the send world: an RFC 5737 address.
var mailCommunitySendMxAddress = netip.MustParseAddr("198.51.100.37")

// The sending host's DATA cap: past every message the case sends.
const mailCommunitySendCap = 1024 * 1024

// The world (see the file header). Its exported fields are set once, by NewMailCommunitySendWorld.
type MailCommunitySendWorld struct {
	// The Community network: D, its island store and the router.
	Community *MailCommunityWorld
	// The sending network's outbound path, on the Community world's clock.
	Send *sidecartest.SmtpSendWorld
	// The sending network's prover host.
	Host *sidecartest.SmtpSendHost
	// The Community network's domain, which its addresses are under.
	Domain string
}

// The world over community (see the file header): its domain signed in the send world with D's TLSA, the edge's dial
// to its MX the router's. D is not started.
func NewMailCommunitySendWorld(community *MailCommunityWorld) *MailCommunitySendWorld {
	t := community.t
	t.Helper()
	mailSettings := community.Mail.Settings()
	self := &MailCommunitySendWorld{Community: community, Domain: mailSettings.Label + "." + mailSettings.Root}
	self.Send = sidecartest.NewSmtpSendWorld(t, &sidecartest.SmtpSendWorldSettings{
		Clock: community.Mail.Clock,
		MxDialer: func(world *sidecartest.MxWorld, verifier *sidecartest.FakeSmtpProofVerifier) sidecar.SmtpMxDialer {
			return &mailCommunitySendDialer{community: community, world: world}
		},
	})
	if err := self.Send.World.AddZone(self.Domain, nil); err != nil {
		t.Fatal(err)
	}
	mxHost := mailSettings.MxHost()
	if err := self.Send.World.SetMx(self.Domain, &sidecar.SmtpMxHost{Preference: 10, Host: mxHost}); err != nil {
		t.Fatal(err)
	}
	tlsa := &sidecar.SmtpTlsaRecord{Usage: 3, Selector: 1, MatchingType: 1, Data: community.Receiver.Keys.SpkiSha256()}
	if err := self.Send.World.AddMx(mxHost, mailCommunitySendMxAddress, nil, tlsa); err != nil {
		t.Fatal(err)
	}
	self.Host = self.Send.AddHost(sidecartest.SmtpSendWorldProver(mailCommunitySendCap), nil, nil)
	return self
}

// A message from the sending network to the Community network's first address, its subject naming what it is.
func (self *MailCommunitySendWorld) Message(subject string) *sidecar.SmtpOutboundMessage {
	recipient := self.Community.Mail.Settings().Addresses[0]
	return self.Send.Message([]string{recipient}, nil, "", subject, "For the network's mailbox.\r\n")
}

// Queues message at the sending mailbox's o/, signed by the sending host, as its composing device writes it.
func (self *MailCommunitySendWorld) Queue(message *sidecar.SmtpOutboundMessage) {
	self.Community.t.Helper()
	self.Send.Queue(self.Host, message)
}

// The outcome the sending mailbox's or/ holds for the Community network's domain, nil for none.
func (self *MailCommunitySendWorld) Outcome(message *sidecar.SmtpOutboundMessage) *sidecar.SmtpDomainOutcome {
	self.Community.t.Helper()
	return self.Send.Outcome(message, self.Domain)
}

// One outbox pass of the sending host (the file header's quiet and hold rows): the clock moved to each STARTTLS quiet
// time the router arms while it runs and to each find of its wake hold, and nothing else.
func (self *MailCommunitySendWorld) RunOnce() *sidecar.SmtpOutboxPass {
	t := self.Community.t
	t.Helper()
	clock := self.Community.Mail.Clock
	quiet := mxedgeservice.DefaultMxEdgeSettings().StartTlsQuietTimeout
	type outcome struct {
		pass *sidecar.SmtpOutboxPass
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		pass, err := self.Host.Runner.RunOnce(context.Background())
		done <- outcome{pass: pass, err: err}
	}()
	stepTimeout := self.Community.Mail.settings.StepTimeout
	deadline := time.After(stepTimeout)
	// the first miss of the session the router serves now, where it finds no receiver
	first := self.Community.missCount()
	for {
		changed := self.Community.notifier.watch()
		pending, added := clock.WatchTimers()
		quietAt := clock.Now().Add(quiet)
		findTime, _, held := self.Community.holdFindTime(first)
		for _, at := range pending {
			quietEnds := at.Equal(quietAt)
			if quietEnds {
				first = self.Community.missCount()
			}
			if quietEnds || held && at.Equal(findTime) {
				clock.AdvanceTo(at)
				deadline = time.After(stepTimeout)
				break
			}
		}
		select {
		case result := <-done:
			if result.err != nil {
				t.Fatalf("the sending host's pass: %v", result.err)
			}
			return result.pass
		case <-added:
		case <-changed:
		case <-deadline:
			t.Fatalf("the sending host's pass never ended; %s", self.Community.snapshot())
			return nil
		}
	}
}

// The edge's dialer (the file header's dial row).
type mailCommunitySendDialer struct {
	community *MailCommunityWorld
	world     *sidecartest.MxWorld
}

// See sidecar.SmtpMxDialer: the router for the Community network's MX, the MxWorld for any other.
func (self *mailCommunitySendDialer) DialMx(ctx context.Context, sendingAddress netip.Addr, mxAddress netip.Addr) (net.Conn, error) {
	if mxAddress != mailCommunitySendMxAddress {
		return self.world.DialMx(ctx, sendingAddress, mxAddress)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return self.community.Mail.connect(sendingAddress), nil
}
