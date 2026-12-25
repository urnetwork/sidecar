//go:build !sidecar_http && !ios_extension && !js

// The Sidecar's remote sender (mail_remote_prover.go's prove row; STORAGE-814.md T77): on a paired desktop with a
// prover, an SmtpSender of its own over the receiver's filing, composed as the mail component's desktop sender is
// (mail_component_smtp.go): its resolver first, which a test binary must name (MailSendSettings.ResolverFactory), then
// a prover host measuring on this device, its pins, policy and DKIM keys in this device's own sealed store and
// secrets, and the generation's ur/smtpedge socket. The envelope sender is the one the receiver named in file_sent's
// reply, the bounce address its mailbox holds, so Envelope is not asked here (a strict-mode MX host mapped while a
// proved send retries is not followed: incomplete). The prover host fetches proof transcripts while this device's mail
// place is remote, the person sending through it, as a device that enabled mail does.

package sidecar

import (
	"context"
	"sync"
	"testing"
)

// Registers the Sidecar's remote sender with the proving of paired sends.
func init() {
	mailRemoteSidecarSenderFor = newMailRemoteSidecarSender
}

// The Sidecar's sender over filing (see the file header): ErrMailUnbound until the mail component runs with the
// generation's parts. A part that fails ends what was built before it, the resolver last.
func newMailRemoteSidecarSender(client *MailClient, filing MailRemoteFiling) (MailRemoteSender, error) {
	sidecar := client.sidecar
	if sidecar == nil || sidecar.instance == nil || sidecar.settings == nil || sidecar.settings.Connect == nil ||
		sidecar.settings.Connect.SmtpProver == nil {
		return nil, ErrMailRemoteSendInternet
	}
	client.stateLock.Lock()
	run, _ := client.componentRun.(*mailComponentRun)
	client.stateLock.Unlock()
	if run == nil || run.env == nil || run.env.SidecarApi == nil || client.networkRow().Root == "" {
		return nil, ErrMailUnbound
	}
	env := run.env
	resolver, err := newMailSenderResolver(client.sendSettings(), testing.Testing())
	if err != nil {
		return nil, err
	}
	release := func() {
		if resolver.Close != nil {
			resolver.Close()
		}
	}
	composed := false
	defer func() {
		if !composed {
			release()
		}
	}()
	store, err := sidecar.LocalStore().Directory("smtp", "smtp")
	if err != nil {
		return nil, err
	}
	settings := client.smtpSenderSettings()
	clock := client.clock
	prover := sidecar.settings.Connect.SmtpProver
	mailbox := newMailRemoteSmtpMailbox(filing)
	paired := func() bool {
		state := client.remoteState()
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		return state.place != nil && state.place.Kind == MailPlaceRemote
	}
	host, err := NewSmtpProverHost(&SmtpProverHostArgs{
		Prover: prover, Mailbox: mailbox, SidecarId: client.sidecarId, MailEnabled: paired,
		Settings: settings, Clock: clock, Log: client.log,
	})
	if err != nil {
		return nil, err
	}
	pins := NewSmtpPinStore(store, settings, clock, client.log)
	policy := NewSmtpTlsPolicy(NewSmtpDane(resolver.Anchors, clock, nil), NewSmtpMtaSts(resolver.Doh, env.SidecarApi.Transport(), store, settings, clock),
		pins, NewSmtpTlsAllowanceStore(store, settings, clock), sidecar, resolver.Doh, nil, settings, clock)
	dkim := NewSmtpDkimKeys(sidecar.instance.secrets(client.networkId, SmtpDkimSecretsNamespace), env.SidecarApi, settings, clock, client.log)
	dkim.SetDomainAnswers(&SmtpDkimDomainAnswers{Doh: resolver.Doh, Root: client.networkRow().Root})
	sender, err := NewSmtpSender(&SmtpSenderArgs{
		Dialer: NewSidecarSmtpEdgeDialer(sidecar, settings), Prover: prover, Policy: policy, Pins: pins, Dkim: dkim,
		Mailbox: mailbox, SidecarId: client.sidecarId, MemberDevice: func(id Id) bool { return id == client.sidecarId },
		Measure: host.Measure, ReadyKeySets: host.ReadyKeySets, SendHold: host.HoldForSend,
		Events: sidecar.emitEvent, ReachGrant: client.smtpReachGrant, Store: store,
		Reach: func(note *RecordReachNote) error {
			record, err := sidecar.Record()
			if err != nil {
				return err
			}
			return record.Reach().Note(note)
		},
		Settings: settings, Clock: clock, Log: client.log,
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	composedSender := &mailRemoteSidecarSender{sender: sender, cancel: cancel, release: release}
	composedSender.workers.Go(func() { host.Run(ctx) })
	composed = true
	return composedSender, nil
}

// The Sidecar's remote sender: the SmtpSender and its prover host's run, ended together.
type mailRemoteSidecarSender struct {
	sender  *SmtpSender
	cancel  context.CancelFunc
	release func()
	workers sync.WaitGroup
}

// See MailRemoteSender.
func (self *mailRemoteSidecarSender) Send(ctx context.Context, message *SmtpOutboundMessage) (*SmtpSendResult, error) {
	return self.sender.Send(ctx, message)
}

// See MailRemoteSender: the sends, then the prover host, then the resolver.
func (self *mailRemoteSidecarSender) Close() {
	self.sender.Close()
	self.cancel()
	self.workers.Wait()
	self.release()
}
