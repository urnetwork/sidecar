//go:build sidecar_testhooks && !sidecar_http && !js && !ios && !ios_extension && !android && !sdk_mobile_bind

package mailworld

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"net/netip"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	s6PersonalDomain = "personal.example"
	s6SpamThreshold  = 200
)

var s6ReverseAliasPattern = regexp.MustCompile(`^r-[a-z2-7]{26}$`)
var s6VerificationCodePattern = regexp.MustCompile(`^[0-9]{6}$`)

// S6's forwarding clause. The route-enrolled mailbox device sends and confirms a code. It then
// forwards and relays incoming mail through the real MailClient component and the tier's SMTP sender.
func S6Forwarding(t testing.TB, settings *S6SendSettings) *sidecartest.Scenario {
	return &sidecartest.Scenario{Id: "S6", Run: func(ctx context.Context, run *sidecartest.ScenarioRun) error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		capture := run.Net.Capture()
		capture.ExpectMailForwardCode()
		sender, err := enrollS6Mailbox(ctx, t, run, settings)
		if err != nil {
			return err
		}
		defer sender.close()
		if sender.identity.SidecarId == sender.world.Owner.SidecarId || sender.reader.MemberId != sender.world.Owner.MemberId {
			return errors.New("the forwarding device and the mailbox owner must be distinct devices of one member")
		}

		mailSettings := sidecar.DefaultMailSettings()
		mailSettings.Receive.Enabled = false
		mailSettings.Ingest.MinPassInterval = 0
		mailSettings.Store.SpamScoreThreshold = s6SpamThreshold
		store, err := sender.device.Sidecar.LocalStore().Directory("mail", "mail")
		if err != nil {
			return err
		}
		client, err := sidecar.NewMailClient(&sidecar.MailClientArgs{
			NetworkId: sender.identity.NetworkId, SidecarId: sender.identity.SidecarId,
			Store: store, Settings: mailSettings, Clock: run.Net.Clock(), Log: capture.Logger("forwarding mailbox device"),
		})
		if err != nil {
			return err
		}
		defer client.Close()
		engine := sidecar.NewAclEngine(sender.identity.SidecarId, &m9WorldEngineStates{admission: sender.world.Admission}, nil, nil)
		if err := installM9Acl(ctx, sender.world.Admission, engine); err != nil {
			return err
		}
		sender.bind(client, engine)
		if err := attachM9Client(run.Net, client, &sidecar.SidecarEnv{Ctx: ctx, Identity: sender.identity, Store: store, Log: capture.Logger("forwarding component")}); err != nil {
			return fmt.Errorf("start the forwarding device's mail component: %w", err)
		}
		capture.AddSource(func() []*sidecartest.PrivacyItem {
			var items []*sidecartest.PrivacyItem
			for _, open := range sender.world.Mail.Opens() {
				if ingress, err := proto.Marshal(open.Ingress); err == nil {
					items = append(items, &sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassHandler, Name: "mxedge ingress", Body: ingress})
				}
				items = append(items,
					&sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassHandler, Name: "mxedge client hello", Body: open.HelloBytes},
					&sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassHandler, Name: "mxedge wire to receiver", Body: open.ReceiverRead()},
					&sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassHandler, Name: "mxedge wire from receiver", Body: open.ReceiverWrote()},
				)
			}
			return items
		})

		wire := &s6MxDialer{capture: capture}
		send := sidecartest.NewSmtpSendWorld(t, &sidecartest.SmtpSendWorldSettings{
			Clock: run.Net.Clock(), NetworkDomain: sender.world.Zone(), Capture: capture,
			Verifier: &sidecartest.FakeSmtpProofScript{MailForwardedAtClientRecord: 5},
			MxDialer: func(world *sidecartest.MxWorld, _ *sidecartest.FakeSmtpProofVerifier) sidecar.SmtpMxDialer {
				wire.world = world
				return wire
			},
		})
		personal := send.AddDomain(s6PersonalDomain, "mx."+s6PersonalDomain, netip.MustParseAddr("198.51.100.25"), nil, true)
		shop := send.AddDomain(M8SenderDomain, "mx."+M8SenderDomain, netip.MustParseAddr("198.51.100.76"), nil, true)
		targets := []S6SendTarget{
			{Domain: s6PersonalDomain, Outcome: sidecar.SmtpOutcomeSent},
			{Domain: s6PersonalDomain, Outcome: sidecar.SmtpOutcomeSent},
			{Domain: M8SenderDomain, Outcome: sidecar.SmtpOutcomeSent},
		}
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
		publisher := &M9WorldDkim{}
		runner, closeSender, err := s6SendRunner(ctx, send, dialer, mailbox, sender.identity, sender.consented, sender.memberKey,
			publisher, s6DefaultCap, nil, capture.Logger("forwarding SMTP sender"))
		if err != nil {
			return err
		}
		defer closeSender()

		burner, err := client.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "https://" + run.CanaryText("forwarded burner site") + ".example/signup"})
		if err != nil {
			return err
		}
		other, err := client.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "https://" + run.CanaryText("other burner site") + ".example/signup"})
		if err != nil {
			return err
		}
		sender.world.SyncReceiver()
		flow := &s6ForwardFlow{
			ctx: ctx, run: run, world: sender.world, client: client, mailbox: mailbox, runner: runner, publisher: publisher,
			personal: personal, shop: shop, burner: burner, burnerDomain: burner.Label + "." + sender.world.Zone(),
			forwardAddress: run.CanaryText("forwarding recipient local part") + "@" + s6PersonalDomain,
			original:       run.CanaryText("original sender local part") + "@" + M8SenderDomain,
		}
		if err := flow.confirm(); err != nil {
			return err
		}
		alias, err := flow.forward(other.Address)
		if err != nil {
			return err
		}
		if err := flow.relay(alias); err != nil {
			return err
		}
		if err := finishOnce(); err != nil {
			return err
		}
		send.World.Wait()
		if len(send.Verifier.Sessions()) != 3 || personal.Connections() != 2 || shop.Connections() != 1 {
			return errors.New("SMTP did not use one connection each for confirmation, forwarding and relay")
		}
		return nil
	}}
}

type s6ForwardFlow struct {
	ctx                                    context.Context
	run                                    *sidecartest.ScenarioRun
	world                                  *M8World
	client                                 *sidecar.MailClient
	mailbox                                sidecar.SmtpMailbox
	runner                                 *sidecar.SmtpOutboxRunner
	publisher                              *M9WorldDkim
	personal, shop                         *sidecartest.ScriptedMx
	burner                                 *sidecar.MailBurnerCreated
	burnerDomain, forwardAddress, original string
}

func (self *s6ForwardFlow) confirm() error {
	for _, address := range []string{"me@" + self.world.Root, "me@" + self.world.Zone(), "me@" + self.burnerDomain} {
		if _, err := self.client.SetForward(self.ctx, &sidecar.MailSetForwardArgs{Address: address, Burners: []string{self.burner.Label}}); !errors.Is(err, sidecar.ErrMailForwardAddressRefused) {
			return fmt.Errorf("a forwarding address under the network root: %v", err)
		}
	}
	if keys, err := self.mailbox.ListOutbox(self.ctx); err != nil || len(keys) != 0 {
		return fmt.Errorf("a refused forwarding address left %d queued entries: %v", len(keys), err)
	}
	pending, err := self.client.SetForward(self.ctx, &sidecar.MailSetForwardArgs{Address: self.forwardAddress, Burners: []string{self.burner.Label}})
	if err != nil {
		return fmt.Errorf("request forwarding confirmation: %w", err)
	}
	if pending.Send == nil || len(pending.Send.EffectKey) == 0 {
		return errors.New("the code was not queued")
	}
	if _, err := self.receive(self.original, self.burner.Address, "Before confirmation", "", nil, false); err != nil {
		return err
	}
	if keys, err := self.mailbox.ListOutbox(self.ctx); err != nil || len(keys) != 1 || !bytes.Equal(keys[0], pending.Send.EffectKey) {
		return fmt.Errorf("the outbox did not hold just the pending code: %v", err)
	}
	if err := self.send(pending.Send.EffectKey, s6PersonalDomain); err != nil {
		return err
	}
	transactions := self.personal.Transactions()
	if len(transactions) != 1 {
		return fmt.Errorf("the forwarding MX received %d code transactions", len(transactions))
	}
	message, body, err := self.readDelivery(transactions[0], "forward@"+self.burnerDomain, self.forwardAddress)
	if err != nil {
		return err
	}
	if message.Header.Get("Subject") != "Your forwarding code" {
		return errors.New("the confirmation has an unexpected subject")
	}
	line, _, _ := strings.Cut(body, "\n")
	code, found := strings.CutPrefix(strings.TrimSuffix(line, "\r"), "Enter this code to forward mail to this address: ")
	held := self.run.Net.HeldSecrets().Secrets("", "mail_forward_code")
	if !found || !s6VerificationCodePattern.MatchString(code) || len(held) != 1 || !bytes.Equal(held[0], []byte(code)) {
		return errors.New("the intended recipient's message does not contain the observed confirmation code")
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if _, err := self.client.ConfirmForward(self.ctx, wrong); !errors.Is(err, sidecar.ErrMailForwardCodeWrong) {
		return fmt.Errorf("a wrong forwarding code: %v", err)
	}
	if _, err := self.client.ConfirmForward(self.ctx, code); err != nil {
		return err
	}
	for _, device := range []*sidecar.MailClient{self.client, self.world.OwnerMail} {
		forward, err := device.Forward(self.ctx)
		if err != nil || forward.GetAddress() != self.forwardAddress ||
			!slices.Equal(forward.GetBurners(), []string{self.burner.Label}) || forward.GetVerifiedTimeMs() == 0 {
			return fmt.Errorf("a consented device did not see the mailbox's confirmed forwarding entry: %v", err)
		}
	}
	return nil
}

func (self *s6ForwardFlow) forward(otherBurner string) (string, error) {
	body := self.run.CanaryText("forwarded message body")
	subject := self.run.CanaryText("forwarded message subject")
	key, err := self.receive(self.original, self.burner.Address, subject, body, nil, true)
	if err != nil {
		return "", err
	}
	if err := self.send(key, s6PersonalDomain); err != nil {
		return "", err
	}
	transactions := self.personal.Transactions()
	if len(transactions) != 2 {
		return "", fmt.Errorf("the forwarding MX received %d transactions after forwarding", len(transactions))
	}
	message, err := mail.ReadMessage(bytes.NewReader(transactions[1].Message))
	if err != nil {
		return "", err
	}
	from, err := message.Header.AddressList("From")
	if err != nil || len(from) != 1 {
		return "", errors.New("the forwarded copy lacks its reverse alias")
	}
	alias := from[0].Address
	local, domain, _ := strings.Cut(alias, "@")
	if domain != self.burnerDomain || !s6ReverseAliasPattern.MatchString(local) {
		return "", errors.New("the forwarded copy used an unexpected reverse alias")
	}
	self.run.Net.Capture().Forbid("reverse alias address", []byte(alias))
	if err := self.checkReverseAlias(strings.TrimPrefix(local, "r-")); err != nil {
		return "", err
	}
	forwarded, text, err := self.readDelivery(transactions[1], alias, self.forwardAddress)
	if err != nil {
		return "", err
	}
	if forwarded.Header.Get("Subject") != subject || strings.TrimSpace(text) != body ||
		!slices.Equal(forwarded.Header[textproto.CanonicalMIMEHeaderKey(sidecar.MailForwardedHeader)], []string{"1"}) ||
		bytes.Contains(transactions[1].Message, []byte(self.original)) {
		return "", errors.New("the forwarded copy did not keep the subject, message and forwarding marker while removing the original sender")
	}
	zone := self.world.Mail.Zone
	zone.AddTxt("_dmarc.fail.example", "v=DMARC1; p=reject")
	zone.AddTxt("spam.example", "v=spf1 -all")
	for _, probe := range []struct{ from, recipient, subject, headers string }{
		{self.original, self.burner.Address, "Forwarded loop", sidecar.MailForwardedHeader + ": 1\r\n"},
		{"someone@fail.example", self.burner.Address, "DMARC failure", ""},
		{"someone@spam.example", self.burner.Address, "SPF spam score", ""},
		{self.original, otherBurner, "Burner without forwarding", ""},
	} {
		if _, err := self.receive(probe.from, probe.recipient, probe.subject, "", nil, false, probe.headers); err != nil {
			return "", err
		}
	}
	spamOnly, err := self.ingested("SPF spam score")
	if err != nil {
		return "", err
	}
	if spamOnly.GetSpamScore() < s6SpamThreshold || spamOnly.GetAuthResults().GetDmarc() == protocol.DmarcVerdict_DMARC_FAIL {
		return "", errors.New("the spam-only refusal did not exercise a high-scoring message without DMARC failure")
	}
	dmarcFailure, err := self.ingested("DMARC failure")
	if err != nil {
		return "", err
	}
	if dmarcFailure.GetAuthResults().GetDmarc() != protocol.DmarcVerdict_DMARC_FAIL {
		return "", errors.New("the DMARC refusal did not exercise a failing message")
	}
	return alias, nil
}

func (self *s6ForwardFlow) checkReverseAlias(token string) error {
	// The mailbox owner reads the alias and its key through a second device's EVS client.
	path, err := sidecar.MailReverseAliasPath(token)
	if err != nil {
		return err
	}
	var content bytes.Buffer
	if _, err := self.world.OwnerEvs.Repo(self.world.MailboxId).ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, &content); err != nil {
		return fmt.Errorf("read the delivered alias from the mailbox: %w", err)
	}
	record := &protocol.MailReverseAlias{}
	if err := proto.Unmarshal(content.Bytes(), record); err != nil || record.GetOriginalSender() != self.original ||
		record.GetBurnerAddress() != self.burner.Address {
		return fmt.Errorf("the stored reverse alias did not bind the original sender and burner: %v", err)
	}
	vault, err := self.world.OwnerMail.Vault()
	if err != nil {
		return fmt.Errorf("open the mailbox vault from its owner's device: %w", err)
	}
	key, err := vault.ReverseAliasKey(self.ctx)
	if err != nil {
		return fmt.Errorf("read the reverse alias key from its owner's device: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(strings.ToLower(self.original)))
	expected := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(mac.Sum(nil)[:16])
	if strings.ToLower(expected) != token {
		return errors.New("the mailbox owner's vault yields a different reverse alias for the same sender")
	}
	return nil
}

func (self *s6ForwardFlow) relay(alias string) error {
	zone := self.world.Mail.Zone
	newSigner := func(domain string) (*sidecartest.MailDkimSigner, error) {
		signer, err := sidecartest.NewMailDkimSigner(domain, "s1", sidecartest.MailDkimRsaSha256, sidecartest.MailDkimRsaKey(2048))
		if err == nil {
			zone.AddTxt(sidecartest.MailDkimKeyName("s1", domain), signer.KeyRecord())
			zone.AddTxt("_dmarc."+domain, "v=DMARC1; p=reject")
		}
		return signer, err
	}
	signer, err := newSigner(s6PersonalDomain)
	if err != nil {
		return err
	}
	other, err := newSigner("else.example")
	if err != nil {
		return err
	}
	body := self.run.CanaryText("relayed reply body")
	subject := self.run.CanaryText("relayed reply subject")
	key, err := self.receive(self.forwardAddress, alias, subject, body, signer, true)
	if err != nil {
		return err
	}
	if err := self.send(key, M8SenderDomain); err != nil {
		return err
	}
	transactions := self.shop.Transactions()
	if len(transactions) != 1 {
		return fmt.Errorf("the original sender's MX received %d transactions", len(transactions))
	}
	message, text, err := self.readDelivery(transactions[0], self.burner.Address, self.original)
	if err != nil {
		return err
	}
	if message.Header.Get("Subject") != subject || strings.TrimSpace(text) != body ||
		message.Header.Get(sidecar.MailForwardedHeader) != "" ||
		bytes.Contains(transactions[0].Message, []byte(self.forwardAddress)) {
		return errors.New("the relayed reply did not preserve its content without disclosing the forwarding address")
	}
	if _, err := self.receive("someone@else.example", alias, "Wrong sender with DMARC pass", "", other, false); err != nil {
		return err
	}
	if _, err := self.receive(self.forwardAddress, alias, "Right sender without DMARC pass", "", nil, false); err != nil {
		return err
	}
	wrongSender, err := self.ingested("Wrong sender with DMARC pass")
	if err != nil {
		return err
	}
	noDmarcPass, err := self.ingested("Right sender without DMARC pass")
	if err != nil {
		return err
	}
	if wrongSender.GetAuthResults().GetDmarc() != protocol.DmarcVerdict_DMARC_PASS ||
		noDmarcPass.GetAuthResults().GetDmarc() != protocol.DmarcVerdict_DMARC_FAIL {
		return errors.New("the two relay refusals did not exercise the expected DMARC results")
	}
	return nil
}

func (self *s6ForwardFlow) ingested(subject string) (*protocol.IndexEntry, error) {
	page, err := self.client.List(self.ctx, &sidecar.MailListArgs{Folder: sidecar.MailFolderAll})
	if err != nil {
		return nil, err
	}
	for _, item := range page.Entries {
		if item.Entry.GetSubject() == subject {
			return item.Entry, nil
		}
	}
	return nil, fmt.Errorf("the mailbox did not index %q", subject)
}

func (self *s6ForwardFlow) receive(from, recipient, subject, body string, signer *sidecartest.MailDkimSigner, wantQueued bool, extra ...string) ([]byte, error) {
	before, err := self.mailbox.ListOutbox(self.ctx)
	if err != nil {
		return nil, err
	}
	if body == "" {
		body = self.run.CanaryText("refused forwarding body")
	}
	messageId := self.run.CanaryText("incoming Message-ID")
	message := []byte("From: <" + from + ">\r\nTo: <" + recipient + ">\r\nSubject: " + subject +
		"\r\nDate: " + self.run.Net.Clock().Now().UTC().Format(time.RFC1123Z) + "\r\nMessage-ID: <" + messageId + "@sender.example>\r\n" +
		strings.Join(extra, "") + "\r\n" + body + "\r\n")
	if signer != nil {
		message, err = signer.Sign(message)
		if err != nil {
			return nil, err
		}
	}
	if err := ingestM9Mail(self.ctx, self.run.Net, self.client, func() error {
		reply := self.world.Mail.Send(M8Sender, self.world.Mail.Settings().MxHost(), from, []string{recipient}, message)
		if !reply.Is(250) {
			return fmt.Errorf("the receiver refused the incoming fixture message: %s", reply)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest for forwarding: %w", err)
	}
	after, err := self.mailbox.ListOutbox(self.ctx)
	if err != nil {
		return nil, err
	}
	var added [][]byte
	for _, key := range after {
		if !slices.ContainsFunc(before, func(existing []byte) bool { return bytes.Equal(key, existing) }) {
			added = append(added, key)
		}
	}
	if wantQueued && len(added) == 1 {
		return added[0], nil
	}
	if !wantQueued && len(added) == 0 {
		return nil, nil
	}
	return nil, fmt.Errorf("an incoming message opened %d outbox entries with forwarding expected=%t", len(added), wantQueued)
}

func (self *s6ForwardFlow) send(key []byte, domain string) error {
	pass, err := self.runner.RunOnce(self.ctx)
	if err != nil || pass.Sent != 1 {
		return fmt.Errorf("the forwarding outbox pass = %+v: %v", pass, err)
	}
	outcomes, err := self.mailbox.ReadOutcomes(self.ctx, key)
	if err != nil || len(outcomes) != 1 || outcomes[0].Domain != domain || outcomes[0].Outcome != sidecar.SmtpOutcomeSent ||
		outcomes[0].TlsLevel != sidecar.SmtpTlsLevelIndependentMx {
		return fmt.Errorf("the mailbox did not keep the expected successful forwarding outcome for %s: %v", domain, err)
	}
	return nil
}

func (self *s6ForwardFlow) readDelivery(tx *sidecartest.MxTransaction, sender, recipient string) (*mail.Message, string, error) {
	if !tx.Secure || tx.Mode != sidecar.SmtpModeBdat || !slices.Equal(tx.Recipients, []string{"<" + recipient + ">"}) {
		return nil, "", errors.New("the recipient MX did not receive the intended TLS transaction")
	}
	message, err := mail.ReadMessage(bytes.NewReader(tx.Message))
	if err != nil {
		return nil, "", err
	}
	for header, expected := range map[string]string{"From": sender, "To": recipient} {
		addresses, err := message.Header.AddressList(header)
		if err != nil || len(addresses) != 1 || addresses[0].Address != expected {
			return nil, "", fmt.Errorf("the delivered message does not have its expected %s address", header)
		}
	}
	selectors := self.publisher.Published(self.burnerDomain)
	if len(selectors) != 1 || message.Header.Get("Received") != "" {
		return nil, "", errors.New("the delivered message requires one published burner DKIM selector and no Received header")
	}
	key := selectors[0]
	clock := self.run.Net.Clock()
	zone := sidecartest.NewFakeMailZone(clock)
	zone.AddTxt(sidecartest.MailDkimKeyName(key.Selector, self.burnerDomain), "v=DKIM1; k=rsa; p="+base64.StdEncoding.EncodeToString(key.PublicKey))
	settings := sidecar.DefaultMailAuthSettings()
	auth := sidecar.NewMailAuthChecker(sidecar.NewMailDnsStub(zone, clock, settings), clock, settings)
	checked, err := auth.Check(self.ctx, &sidecar.MailAuthInput{Message: bytes.NewReader(tx.Message), Size: int64(len(tx.Message))})
	if err != nil {
		return nil, "", fmt.Errorf("check the delivered message's DKIM signatures: %w", err)
	}
	// Require the full message signature and the fixed SMTP prelude signature to verify.
	if len(checked.Dkim) != 2 || checked.DkimVerifiedCount != 2 {
		return nil, "", errors.New("the two DKIM signatures were not both verified")
	}
	for _, signature := range checked.Dkim {
		if signature.GetDomain() != self.burnerDomain || signature.GetSelector() != key.Selector ||
			signature.GetResult() != protocol.DkimVerdict_DKIM_PASS || !bytes.Equal(signature.GetPublicKey(), key.PublicKey) {
			return nil, "", fmt.Errorf("a delivered DKIM signature did not verify under the burner's published key: %s", signature.GetResult())
		}
	}
	body := message.Body
	if strings.EqualFold(message.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
		body = quotedprintable.NewReader(body)
	}
	content, err := io.ReadAll(body)
	return message, string(content), err
}
