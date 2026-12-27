//go:build !sidecar_http && !ios_extension

// Forwarding of a whole address, and what keeps every forward from harming anybody (§15.10's forwarding; mail_forward.go
// holds the code, the category's forward and the relay):
//
//	address  mail to one of the member's own addresses, an id's, an agent's or admin's, that the forward entry names goes
//	         on as a new message: From the address it came to, with the sender's name, Reply-To the sender, the original's
//	         subject, date, Message-ID, references and body, signed under the network's own name, and the mailbox's bounce
//	         address as its envelope. So the target's server checks our signature and our sender, never the sender's, and
//	         a refusal comes back to the mailbox and not to a stranger. Mail to the address at the network's own domain
//	         goes on as the address's
//	stays    mail past the spam threshold, failing DMARC, filed blocked, already forwarded, or from the target itself
//	day      a mailbox forwards at most DayMaxCount messages a UTC day, and no more than 1/DayShareDivisor of the internet
//	         messages the plan includes, so forwards never take the sends a person wants for themself. Both kinds count,
//	         in the forward entry, under the message's effect key, so a retry counts once. Past it a message stays in the
//	         mailbox alone and is counted as left
//	refused  the target's server refusing the newest RefusedMaxCount forwards for good pauses forwarding, since going on
//	         would only teach that server to distrust the network's name
//	stop     a message from the target, passing DMARC, with the subject stop, to the address its code or a forward came
//	         from pauses forwarding: every forward names that address in List-Unsubscribe, so the target's mail program
//	         has a button for it
//
// A pause ends only by a new code, so nobody but the target's reader starts it again. Nothing here logs an address (I-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The most bytes of a sender's name a forward's From carries.
const mailForwardNameMaxByteCount = 96

// The local part a code of a category comes from, and the subjects that end forwarding.
const mailForwardCodeLocalPart = "forward"

var mailForwardStopSubjects = []string{"stop", "unsubscribe"}

// The address of row's network that address names and mail may be forwarded or relayed for: a burner's, a reverse
// alias's, a name's or an admin's, one at the network's own domain read as the address beside it. False for any other.
func mailForwardRecipient(row NetworkLabelRow, address string) (MailRecipient, bool) {
	recipient, err := ParseMailRecipient(row.Root, address)
	if err != nil {
		custom, _, ok := mailCustomAddress(MailZone{Net: row.Label, Root: row.Root}, address)
		if !ok {
			return MailRecipient{}, false
		}
		recipient = custom
	}
	if !recipient.Zone.OfNetwork(row) {
		return MailRecipient{}, false
	}
	switch recipient.Kind {
	case MailAddressKindBurner, MailAddressKindReverseAlias, MailAddressKindName, MailAddressKindAdmin:
		return recipient, true
	}
	return MailRecipient{}, false
}

// Whether recipient is one of addresses, whichever name of the network each was written under.
func mailForwardNamesAddress(root string, addresses []string, recipient MailRecipient) bool {
	return slices.ContainsFunc(addresses, func(address string) bool {
		named, err := ParseMailRecipient(root, address)
		return err == nil && named.Kind == recipient.Kind && named.LocalPart == recipient.LocalPart && named.Zone.Scope == recipient.Zone.Scope
	})
}

// The label among labels that stands for label's category: itself, or one its address had before a rotation.
func mailForwardNamedLabel(labels []string, burners []*MailBurnerInfo, label string) bool {
	for range len(burners) + 1 {
		if label == "" {
			return false
		}
		if slices.Contains(labels, label) {
			return true
		}
		burner := mailBurnerLabeled(burners, label)
		if burner == nil {
			return false
		}
		label = burner.Predecessor
	}
	return false
}

// Whether forward names recipient's address or category.
func (self *MailClient) forwardsFrom(ctx context.Context, root string, forward *protocol.MailForward, recipient MailRecipient) (bool, error) {
	if recipient.BurnerLabel == "" {
		return mailForwardNamesAddress(root, forward.GetAddresses(), recipient), nil
	}
	if slices.Contains(forward.GetBurners(), recipient.BurnerLabel) {
		return true, nil
	}
	if len(forward.GetBurners()) == 0 {
		return false, nil
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return false, err
	}
	burners, err := config.Burners()
	if err != nil {
		return false, err
	}
	return mailForwardNamedLabel(forward.GetBurners(), burners, recipient.BurnerLabel), nil
}

// The member's own addresses, those whose mail comes to this mailbox and to no group's.
func (self *MailClient) forwardOwnAddresses(ctx context.Context) ([]string, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	lookups, err := self.Aliases(ctx)
	if err != nil {
		return nil, err
	}
	addresses := []string{}
	for _, lookup := range lookups {
		if !lookup.Known || lookup.MailboxRepoId != mailboxId {
			continue
		}
		switch lookup.Kind {
		case protocol.MailAddressKind_MAIL_ADDRESS_ID, protocol.MailAddressKind_MAIL_ADDRESS_AGENT, protocol.MailAddressKind_MAIL_ADDRESS_ADMIN:
			addresses = append(addresses, lookup.Address)
		}
	}
	return addresses, nil
}

// The labels of burners and the addresses among addresses as their records spell them, each this member's own, in order,
// at least one between them. ErrMailForwardBurnerRefused for any other.
func (self *MailClient) forwardSources(ctx context.Context, burners []string, addresses []string) ([]string, []string, error) {
	labels := []string{}
	if 0 < len(burners) || len(addresses) == 0 {
		var err error
		if labels, err = self.forwardBurnerLabels(ctx, burners); err != nil {
			return nil, nil, err
		}
	}
	named := []string{}
	if 0 < len(addresses) {
		row := self.forwardRow()
		own, err := self.forwardOwnAddresses(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, address := range addresses {
			recipient, ok := mailForwardRecipient(row, dnsAsciiLower(strings.TrimSpace(address)))
			at := -1
			if ok && recipient.BurnerLabel == "" {
				at = slices.IndexFunc(own, func(one string) bool { return mailForwardNamesAddress(row.Root, []string{one}, recipient) })
			}
			if at < 0 {
				return nil, nil, ErrMailForwardBurnerRefused
			}
			if !slices.Contains(named, own[at]) {
				named = append(named, own[at])
			}
		}
	}
	return labels, named, nil
}

// The network's row as the binding has it now.
func (self *MailClient) forwardRow() NetworkLabelRow {
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		return binding.Network()
	}
	return self.networkRow()
}

// Whether address may take this network's forwards: mailForwardAddressAllowed, and not at a domain of the network's own,
// whose mail would come straight back. A status that does not read refuses nothing, since MailForwardedHeader ends such a
// loop after its first turn.
func (self *MailClient) forwardTargetAllowed(ctx context.Context, address string) bool {
	if !mailForwardAddressAllowed(self.forwardRow().Root, address) {
		return false
	}
	binding, _, err := self.bound()
	if err != nil || binding.Api == nil {
		return true
	}
	status, err := binding.Api.MailStatus(ctx)
	if err != nil || status == nil {
		return true
	}
	_, domain, _ := strings.Cut(address, "@")
	return !slices.Contains(status.VerifiedDomains, domain) && !slices.Contains(status.StrictDomains, domain)
}

// Whether message, to recipient, is the target's word to stop.
func mailForwardStopAsked(forward *protocol.MailForward, message *MailMessage, recipient MailRecipient) bool {
	if recipient.Kind == MailAddressKindReverseAlias || message.Entry.GetAuthResults().GetDmarc() != protocol.DmarcVerdict_DMARC_PASS ||
		mailFromAddress(message.Entry.GetFrom()) != dnsAsciiLower(forward.GetAddress()) {
		return false
	}
	subject := strings.ToLower(strings.TrimSpace(message.Entry.GetSubject()))
	subject = strings.TrimSpace(strings.TrimPrefix(subject, "re:"))
	return slices.Contains(mailForwardStopSubjects, subject)
}

// The most messages this mailbox forwards a day: see the file header's day row. Limits that do not read stop nobody
// (owner decision 1496): the server holds the plan where it counts.
func (self *MailClient) forwardDayMaxCount(ctx context.Context) int64 {
	settings := self.forwardSettings()
	maxCount := int64(settings.DayMaxCount)
	binding, _, err := self.bound()
	if err != nil || binding.Api == nil {
		return maxCount
	}
	limits, err := binding.Api.Limits(ctx)
	if err != nil {
		return maxCount
	}
	switch limit := quotaLocalPlanLimit(limits, "smtp_connections_per_day"); {
	case limit == quotaLimitNone:
		return maxCount
	case limit <= 0:
		return 0
	default:
		return min(maxCount, max(1, limit/int64(settings.DayShareDivisor)))
	}
}

// The UTC day of now, as the forward entry counts it.
func mailForwardDay(now time.Time) uint32 {
	return uint32(max(now.Unix(), 0) / (24 * 60 * 60))
}

// Today's counts in forward. One of a day past tomorrow's was written under a clock that ran ahead, and counts for none.
func mailForwardDayCounts(forward *protocol.MailForward, today uint32) (count uint32, left uint32) {
	if forward.GetDay() < today || today+1 < forward.GetDay() {
		return 0, 0
	}
	return forward.GetDayCount(), forward.GetDayLeftCount()
}

// Whether the target's server refused each of the newest RefusedMaxCount forwards for good. A result not known, or gone
// with its record, is no refusal.
func (self *MailClient) forwardsRefused(ctx context.Context, store mailStore, forward *protocol.MailForward) (bool, error) {
	count := self.forwardSettings().RefusedMaxCount
	recent := forward.GetRecent()
	if len(recent) < count {
		return false, nil
	}
	mailbox := newMailSmtpMailbox(store, nil, nil, self.outboxSettings(), self.clock)
	for _, effectKey := range recent[len(recent)-count:] {
		outcomes, err := mailbox.ReadOutcomes(ctx, effectKey)
		if errors.Is(err, ErrSmtpMailboxNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if len(outcomes) == 0 || slices.ContainsFunc(outcomes, func(outcome *SmtpDomainOutcome) bool { return outcome.Outcome != SmtpOutcomeRefused }) {
			return false, nil
		}
	}
	return true, nil
}

// Rewrites the forward entry in store as change leaves it, nil removing it, each try from the entry as it stands: change
// is asked again where another device wrote it meanwhile, with nil for none. Its false writes nothing. The entry after.
func (self *MailClient) changeForward(ctx context.Context, store mailStore, change func(forward *protocol.MailForward) (*protocol.MailForward, bool, error)) (*protocol.MailForward, error) {
	settings := self.outboxSettings()
	for attempt := 0; ; attempt += 1 {
		standing, version, err := mailForwardRead(ctx, store, settings)
		if err != nil {
			return nil, err
		}
		next, write, err := change(standing)
		if err != nil || !write {
			return standing, err
		}
		file := &mailStoreWrite{Path: MailForwardPath, IfVersion: version}
		if next == nil {
			if version == 0 {
				return nil, nil
			}
			file.Remove = true
		} else if file.Content, err = (proto.MarshalOptions{Deterministic: true}).Marshal(next); err != nil {
			return nil, err
		}
		if _, err = store.Write(ctx, []*mailStoreWrite{file}); err == nil {
			return next, nil
		}
		if !mailStoreConflictOn(err, MailForwardPath) || settings.WriteRetryCount <= attempt {
			return nil, err
		}
	}
}

// Whether one more forward may go today, counted under effectKey before it is queued: see the file header's day and
// refused rows. A key counted already may go again, which the outbox settles under the one entry.
func (self *MailClient) admitForward(ctx context.Context, store mailStore, effectKey []byte) (bool, error) {
	settings, maxCount := self.forwardSettings(), self.forwardDayMaxCount(ctx)
	admitted := false
	_, err := self.changeForward(ctx, store, func(forward *protocol.MailForward) (*protocol.MailForward, bool, error) {
		admitted = false
		if forward == nil || forward.GetPause() != protocol.MailForwardPause_MAIL_FORWARD_PAUSE_UNSPECIFIED {
			return nil, false, nil
		}
		if slices.ContainsFunc(forward.GetRecent(), func(recent []byte) bool { return bytes.Equal(recent, effectKey) }) {
			admitted = true
			return nil, false, nil
		}
		refused, err := self.forwardsRefused(ctx, store, forward)
		if err != nil {
			return nil, false, err
		}
		now := self.clock.Now()
		if refused {
			forward.Pause, forward.PauseTimeMs = protocol.MailForwardPause_MAIL_FORWARD_PAUSE_REFUSED, uint64(max(now.UnixMilli(), 0))
			return forward, true, nil
		}
		today := mailForwardDay(now)
		count, left := mailForwardDayCounts(forward, today)
		if admitted = int64(count) < maxCount; admitted {
			count += 1
			forward.Recent = append(forward.Recent, bytes.Clone(effectKey))
			forward.Recent = forward.Recent[max(0, len(forward.Recent)-settings.RecentMaxCount):]
		} else {
			left += 1
		}
		forward.Day, forward.DayCount, forward.DayLeftCount = today, count, left
		return forward, true, nil
	})
	return admitted && err == nil, err
}

// Pauses forwarding at the target's word.
func (self *MailClient) stopForward(ctx context.Context, store mailStore) error {
	_, err := self.changeForward(ctx, store, func(forward *protocol.MailForward) (*protocol.MailForward, bool, error) {
		if forward == nil || forward.GetPause() == protocol.MailForwardPause_MAIL_FORWARD_PAUSE_STOPPED {
			return nil, false, nil
		}
		forward.Pause, forward.PauseTimeMs = protocol.MailForwardPause_MAIL_FORWARD_PAUSE_STOPPED, uint64(max(self.clock.Now().UnixMilli(), 0))
		return forward, true, nil
	})
	return err
}

// The From of a forward of a message from sender that came to own: the sender's name, or their address spelled out, over
// this network's own address, so it reads as whose mail it is and is signed as what it is.
func mailForwardFrom(sender *mail.Address, own string) string {
	name := strings.Join(strings.Fields(HarnessSanitizeLine(sender.Name)), " ")
	if name == "" {
		name = sender.Address
	}
	// no name that reads as another address
	name = strings.ReplaceAll(name, "@", " at ")
	for mailForwardNameMaxByteCount < len(name) {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return (&mail.Address{Name: strings.TrimSpace(name) + " (forwarded)", Address: own}).String()
}

// The header lines each forward carries beside the original's: the mark that ends loops, and the address the target
// stops it at.
func mailForwardMarks(stopAddress string, lineEnd []byte) string {
	return MailForwardedHeader + ": 1" + string(lineEnd) + "List-Unsubscribe: <mailto:" + stopAddress + "?subject=stop>" + string(lineEnd)
}

// original, which came to own from sender, as a forward to target: see the file header's address row. In a blob of budget
// the caller closes, its body read on at offsets. ErrMailBurnerHeaders for a header past its bound.
func (self *MailClient) forwardedAddressMessage(original BlobSource, sender *mail.Address, replyTo []*mail.Address, own string, target string, budget *BlobBudget) (*Blob, error) {
	headerMaxByteCount := DefaultMailBurnerHeadersSettings().HeaderMaxByteCount
	prefix, err := mailSourcePrefix(original, headerMaxByteCount+4)
	if err != nil {
		return nil, err
	}
	fields, lineEnd, bodyAt, err := mailBurnerSplitHead(prefix, int64(len(prefix)) == original.Size(), headerMaxByteCount)
	if err != nil {
		return nil, err
	}
	if len(replyTo) == 0 {
		replyTo = []*mail.Address{sender}
	}
	answers := []string{}
	for _, address := range replyTo {
		answers = append(answers, address.String())
	}
	_, domain, _ := strings.Cut(own, "@")
	rebuilt := &bytes.Buffer{}
	rebuilt.WriteString(mailForwardMarks(own, lineEnd))
	for _, line := range []string{"From: " + mailForwardFrom(sender, own), "To: " + target, "Reply-To: " + strings.Join(answers, ","+string(lineEnd)+" ")} {
		rebuilt.WriteString(line)
		rebuilt.Write(lineEnd)
	}
	named, dated := false, false
	for _, field := range fields {
		if slices.Contains(mailForwardKeptFields, field.name) {
			rebuilt.Write(field.raw)
			named = named || field.name == "message-id"
			dated = dated || field.name == "date"
		}
	}
	if !named {
		rebuilt.WriteString("Message-ID: <" + MailOutboxMessageId(newMailOutboxSendId(), domain) + ">")
		rebuilt.Write(lineEnd)
	}
	if !dated {
		rebuilt.WriteString("Date: " + self.clock.Now().UTC().Format(mailBurnerDateLayout))
		rebuilt.Write(lineEnd)
	}
	rebuilt.Write(lineEnd)
	return writeBlob(self.store, budget, func(writer *BlobWriter) error {
		if _, err := writer.Write(rebuilt.Bytes()); err != nil {
			return err
		}
		_, err := io.Copy(writer, io.NewSectionReader(original, int64(bodyAt), original.Size()-int64(bodyAt)))
		return err
	})
}

// The address row for one message, header its own and sender whom it is from, which the forward row let through.
func (self *MailClient) forwardAddressed(ctx context.Context, store mailStore, message *MailMessage, forward *protocol.MailForward, recipient MailRecipient, original BlobSource, header mail.Header, sender *mail.Address) (mailForwardDecision, error) {
	recipient.Zone.Net = self.forwardRow().Label
	replyTo, err := header.AddressList("Reply-To")
	if err != nil {
		replyTo = nil
	}
	outgoing, err := self.forwardedAddressMessage(original, sender, replyTo, recipient.Address(), forward.GetAddress(), self.newBlobBudget())
	if errors.Is(err, ErrMailBurnerHeaders) {
		return mailForwardRefused, nil
	}
	if err != nil {
		return mailForwardNone, err
	}
	defer outgoing.Close()
	return self.queueCountedForward(ctx, store, message.Id, forward.GetAddress(), outgoing, 0)
}

// Queues a forward of the message messageId, once the day's count takes it.
func (self *MailClient) queueCountedForward(ctx context.Context, store mailStore, messageId Id, target string, outgoing BlobSource, flags uint32) (mailForwardDecision, error) {
	effectKey := mailForwardEffectKey(mailForwardEffectKeyLabel, messageId)
	admitted, err := self.admitForward(ctx, store, effectKey)
	if err != nil {
		return mailForwardNone, err
	}
	if !admitted {
		return mailForwardLeft, nil
	}
	return mailForwardForwarded, self.queueForward(ctx, effectKey, target, outgoing, flags)
}
