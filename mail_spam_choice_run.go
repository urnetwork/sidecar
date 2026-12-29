//go:build !ios_extension && !sidecar_http

// The spam model at work (mail_spam_choice.go). After each pass of the mail component a device of the person's looks at
// what came since the model was chosen, at most LookbackTime ago, and asks the model about each message that the fixed
// limits leave to it.
//
//	this device's  asked by every device that has one: a question costs nothing, and yields to the person's own calls.
//	any other      asked by one device at a time, which holds the choice's lease, for at most DayMaxCount messages in 24
//	               hours over all of the person's devices.
//	no answer      nothing is written, and the message is asked about later. The page says why (MailSpamResult.NotHere).

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Starts the generation's looks at new mail: one at each wake, which the component's passes send, and one at the time the
// last look named. stop ends and joins them.
func (self *MailClient) startSpamModel(run *mailComponentRun) (stop func()) {
	ctx, cancel := context.WithCancel(run.ctx)
	run.spamModelWake = make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// a look cut short, or a model that doesn't answer here, is not tried before its time, whatever wakes it
		var retryTime time.Time
		mailRunPasses(ctx, self.clock, time.Second, run.spamModelWake, func() time.Duration {
			if self.mailWaits() || self.onlyWoken() {
				return 0
			}
			return self.passSpamModel(ctx, &retryTime)
		})
	}()
	return func() {
		cancel()
		<-done
	}
}

// Asks for a look soon. Never blocks.
func (self *mailComponentRun) wakeSpamModel() {
	select {
	case self.spamModelWake <- struct{}{}:
	default:
	}
}

// Keeps why the last question got no answer, for the page. Whether that is news.
func (self *mailSpamParts) setFailure(err error) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	before, _ := mailSpamNotHere(self.failure)
	after, _ := mailSpamNotHere(err)
	self.failure = err
	return before != after
}

// Whether the limits kept a message from the model before.
func (self *mailSpamParts) isLimited(messageId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.limited[messageId]
}

// Remembers that the limits keep a message from the model, until the app is opened again.
func (self *mailSpamParts) limit(messageId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.limited == nil || mailSpamLimitedMaxCount <= len(self.limited) {
		self.limited = map[Id]bool{}
	}
	self.limited[messageId] = true
}

// Most messages remembered so: past it they are looked up anew.
const mailSpamLimitedMaxCount = 4096

// One look where something is to be asked. How long until the next, 0 where only a wake brings it.
func (self *MailClient) passSpamModel(ctx context.Context, retryTime *time.Time) time.Duration {
	now := self.clock.Now()
	if now.Before(*retryTime) {
		return retryTime.Sub(now)
	}
	vault, err := self.Vault()
	if err != nil {
		return 0
	}
	choice, err := vault.spamChoice(ctx)
	if err != nil || choice.Model == "" {
		return 0
	}
	settings := vault.settings.spamChoiceSettings()
	candidates, err := self.spamCandidates(ctx, vault, choice, settings)
	if err != nil || len(candidates) == 0 {
		return 0
	}
	more := settings.AskMaxCount < len(candidates)
	candidates = candidates[:min(len(candidates), settings.AskMaxCount)]
	judge := self.spamJudge()
	err = judge.ready(ctx, choice.Model)
	wait := settings.ModelCheckInterval
	if err == nil && choice.Model != MailSpamModelDevice {
		candidates, wait, err = self.leaseSpamModel(ctx, vault, choice.Model, candidates)
	}
	if err == nil && 0 < len(candidates) {
		err = self.askSpamModel(ctx, judge, choice.Model, candidates)
		wait = settings.RetryInterval
	}
	if ctx.Err() != nil {
		return 0
	}
	if self.spam.setFailure(err) {
		self.changedMailBlocks()
	}
	switch {
	case err == nil && more && 0 < len(candidates):
		return time.Second
	case err == nil && 0 < len(candidates):
		return 0
	}
	if notHere, _ := mailSpamNotHere(err); err != nil && (notHere == "" || notHere == MailSpamNotReached) {
		wait = settings.RetryInterval
	}
	*retryTime = self.clock.Now().Add(wait)
	return wait
}

// Takes the choice's lease for this device, and of candidates those that the day's bound still allows, counted now. None
// and a wait where another device holds the lease.
func (self *MailClient) leaseSpamModel(ctx context.Context, vault *MailVault, model string, candidates []*MailViewEntry) ([]*MailViewEntry, time.Duration, error) {
	settings := vault.settings.spamChoiceSettings()
	wait := time.Duration(0)
	count := 0
	_, err := vault.changeSpamChoice(ctx, func(choice *mailSpamChoice) error {
		now := self.clock.Now()
		wait, count = 0, 0
		if choice.Model != model {
			return errMailSpamLease
		}
		if left := time.UnixMilli(choice.LeaseUntil).Sub(now); 0 < left && choice.LeaseDevice != self.sidecarId {
			wait = min(left, settings.LeaseTimeout)
			return errMailSpamLease
		}
		asked := choice.askedToday(now)
		if asked == 0 {
			choice.DayStart = now.UnixMilli()
		}
		count = min(len(candidates), settings.DayMaxCount-asked)
		if count <= 0 {
			return errMailSpamDayLimit
		}
		choice.DayCount = asked + count
		choice.LeaseDevice, choice.LeaseUntil = self.sidecarId, now.Add(settings.LeaseTimeout).UnixMilli()
		return nil
	})
	if errors.Is(err, errMailSpamLease) {
		return nil, max(wait, time.Second), nil
	}
	if err != nil {
		return nil, settings.ModelCheckInterval, err
	}
	return candidates[:count], 0, nil
}

// Another device asks the model now, or it was changed meanwhile.
var errMailSpamLease = errors.New("another device asks the spam model")

// Asks the model about each of candidates and writes what it said, until one gets no answer.
func (self *MailClient) askSpamModel(ctx context.Context, judge mailSpamJudge, model string, candidates []*MailViewEntry) error {
	settings := self.settings.Vault.spamChoiceSettings()
	changed := false
	defer func() {
		if changed {
			self.changedMailBlocks()
		}
	}()
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	book, err := vault.blockBook(ctx)
	if err != nil {
		return err
	}
	// one that can't be read holds up no other
	var readErr error
	answered := false
	for _, candidate := range candidates {
		ref := MailMessageRef{Month: MailYearMonthOf(candidate.Entry.GetTime()), Id: mailEntryId(candidate.Entry)}
		read, err := self.Read(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
		if errors.Is(err, ErrMailViewEntryAbsent) {
			continue
		}
		if err != nil {
			readErr = err
			continue
		}
		// no model reads a code or a link that signs somebody in (harness_mail_signin.go), whatever the switch for agents says
		if signIn := MailSignInClassify(read.Entry.GetFrom(), read.Entry.GetSubject(), read.Text, read.Entry.GetOneTimeCode()); signIn.Class != MailSignInNone {
			self.spam.limit(ref.Id)
			continue
		}
		// nor a list's that the person keeps, which only the message itself names
		kept, err := self.spamListKept(ctx, book.decisions, ref, read)
		if err != nil {
			readErr = err
			continue
		}
		if kept {
			self.spam.limit(ref.Id)
			continue
		}
		spam, name, err := judge.spam(ctx, model, mailSpamQuestion(settings, read))
		if err != nil {
			return err
		}
		label := mailLabelSpamChecked
		if spam && name != "" {
			label = mailSpamModelLabel(name)
		}
		// what the person did with it while the model read counts, and leaves it where they have it
		view, _, _, err := self.inboxView(nil)
		if err != nil {
			return err
		}
		if now, err := view.Entry(ctx, ref.Month, ref.Id); err != nil || !mailSpamOpen(now) {
			label = mailLabelSpamChecked
		}
		if err := self.setListRuleLabel(ctx, ref, label, true); err != nil && !errors.Is(err, ErrMailViewEntryAbsent) {
			return err
		}
		answered = true
		changed = changed || label != mailLabelSpamChecked
	}
	if !answered {
		return readErr
	}
	return nil
}

// Whether a message is of a list that the person keeps in Block Wizard, held to the rule of a Keep at ingest (§15.9):
// a signature aligned with its one From address passed at reception. Without one, anybody could name a kept list.
func (self *MailClient) spamListKept(ctx context.Context, decisions map[string]*mailBlockDecision, ref MailMessageRef, read *MailReadResult) (bool, error) {
	keeps := func(list string) bool {
		record := decisions[mailBlockSender{Kind: "list", Value: list}.key()]
		if record == nil {
			return false
		}
		record = record.effective()
		return record.Finished != 0 && record.Card.Decision == "keep"
	}
	sender, err := mail.ParseAddress(read.Entry.GetFrom())
	if err != nil {
		return false, nil
	}
	address, domain := mailBlockAddress(sender.Address)
	if address == "" {
		return false, nil
	}
	_, parts, err := self.bound()
	if err != nil {
		return false, err
	}
	content, _, err := parts.store(read.RepoId).ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer content.Close()
	// what reception sealed stands before the message's own bytes
	size := int64(read.Entry.GetSize())
	offset := content.Size() - size
	limit := DefaultMailParseSettings().HeaderMaxByteCount
	if size <= 0 || offset <= 0 || int64(limit) < offset {
		return false, nil
	}
	header, err := mailUnsubscribeHeader(io.NewSectionReader(content, offset, size), limit)
	if err != nil || len(header.Values("From")) != 1 {
		return false, nil
	}
	if !slices.ContainsFunc(header.Values("List-Id"), func(value string) bool {
		list := mailBlockList(self.settings.Vault.blockSettings(), value)
		return list != "" && keeps(list)
	}) {
		return false, nil
	}
	prefix := make([]byte, offset)
	if _, err := content.ReadAt(prefix, 0); err != nil {
		return false, err
	}
	// a list's Keep asks for no DMARC pass, so the passes count whatever it came to
	passes, _ := mailUnsubscribeSealedPasses(prefix)
	return slices.ContainsFunc(passes, func(pass mailUnsubscribeSigner) bool { return mailBlockAligned(pass.domain, domain) }), nil
}

// Whether the model may still say something of a message: it is in the Inbox folder, the person neither opened it nor
// decided on it, and no model read it.
func mailSpamOpen(entry *MailViewEntry) bool {
	flags := entry.Flags
	if flags == nil {
		flags = &MailFlags{}
	}
	return !entry.Spam && !flags.Seen && !flags.Trash && !flags.VerdictSpam && !flags.VerdictNotSpam && flags.SpamModel == "" &&
		!flags.HasLabel(MailLabelSent) && !flags.HasLabel(MailLabelArchive) && !flags.HasLabel(mailLabelSpamChecked)
}

// The messages that the fixed limits leave to the model, the newest first: one more than a look takes where there are
// more. Never one with a sign-in code, a category's, a member's, a returned mail, or one from somebody that the person
// wrote to or keeps, or has in contacts that this device reads (MailBinding.ContactAddresses, which nothing binds, so no
// page says it of contacts). One whose sender check failed counts as nobody's. A sign-in link in the text ends it later,
// once the message is read (askSpamModel).
func (self *MailClient) spamCandidates(ctx context.Context, vault *MailVault, choice *mailSpamChoice, settings *MailSpamChoiceSettings) ([]*MailViewEntry, error) {
	if self.sidecar != nil {
		release, err := self.sidecar.awaitWorkItem(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
	}
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return nil, err
	}
	since := uint64(max(choice.Since, self.clock.Now().Add(-settings.LookbackTime).UnixMilli(), 0))
	root := self.inboxRoot()
	var kinds map[string]string
	var known *mailSpamKnown
	candidates := []*MailViewEntry{}
	args := &MailListArgs{Folder: MailFolderInbox}
	for {
		page, err := view.List(ctx, args)
		if err != nil {
			return nil, err
		}
		for _, entry := range page.Entries {
			if entry.Entry == nil || entry.Waiting {
				continue
			}
			if entry.Entry.GetTime() < since || settings.AskMaxCount < len(candidates) {
				return candidates, nil
			}
			messageId := mailEntryId(entry.Entry)
			if !mailSpamOpen(entry) || entry.Entry.GetOneTimeCode() != "" || !MailEntryUntrusted(entry.Entry) || self.spam.isLimited(messageId) {
				continue
			}
			if kinds == nil {
				kinds = self.inboxAddressKinds(ctx)
			}
			switch message := mailInboxMessageOf(entry, root, kinds); message.AddressKind {
			case "admin", "id", "group":
			default:
				self.spam.limit(messageId)
				continue
			}
			if known == nil {
				if known, err = self.spamKnown(ctx, vault, view); err != nil {
					return nil, err
				}
			}
			// a failed sender check says that somebody else wrote it
			if entry.Entry.GetAuthResults().GetDmarc() != protocol.DmarcVerdict_DMARC_FAIL && known.has(entry.Entry.GetFrom()) {
				self.spam.limit(messageId)
				continue
			}
			candidates = append(candidates, entry)
		}
		if page.Next == nil {
			return candidates, nil
		}
		args.After = page.Next
	}
}

// The senders whose mail no model reads.
type mailSpamKnown struct {
	// whom the person wrote to and their contacts, as sent_to keeps an address
	addresses map[uint64]bool
	// what they keep in Block Wizard
	decisions map[string]*mailBlockDecision
}

// The people the person wrote to, over the months their sent mail is listed for, their contacts, and the senders they
// keep.
func (self *MailClient) spamKnown(ctx context.Context, vault *MailVault, view *MailView) (*mailSpamKnown, error) {
	book, err := vault.blockBook(ctx)
	if err != nil {
		return nil, err
	}
	known := &mailSpamKnown{addresses: map[uint64]bool{}, decisions: book.decisions}
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	if binding.ContactAddresses != nil {
		contacts, err := binding.ContactAddresses(ctx)
		if err != nil {
			return nil, err
		}
		for _, contact := range contacts {
			known.addresses[mailSentToKey(contact)] = true
		}
	}
	cutoff := uint64(max(self.clock.Now().AddDate(0, 0, -vault.settings.blockSettings().ScanDays).UnixMilli(), 0))
	args := &MailListArgs{Folder: MailFolderSent}
	for {
		page, err := view.List(ctx, args)
		if err != nil {
			return nil, err
		}
		for _, entry := range page.Entries {
			if entry.Entry.GetTime() < cutoff {
				return known, nil
			}
			for _, key := range entry.Entry.GetSentTo() {
				known.addresses[key] = true
			}
		}
		if page.Next == nil {
			return known, nil
		}
		args.After = page.Next
	}
}

// Whether from, a From header's value, is one of them. A name alone is nobody.
func (self *mailSpamKnown) has(from string) bool {
	parsed, err := mail.ParseAddress(from)
	if err != nil {
		return false
	}
	address, domain := mailBlockAddress(parsed.Address)
	if address == "" {
		return false
	}
	if self.addresses[mailSentToKey(address)] {
		return true
	}
	senders := []mailBlockSender{{Kind: "address", Value: address}}
	for strings.Contains(domain, ".") {
		senders = append(senders, mailBlockSender{Kind: "domain", Value: domain})
		_, domain, _ = strings.Cut(domain, ".")
	}
	return slices.ContainsFunc(senders, func(sender mailBlockSender) bool {
		record := self.decisions[sender.key()]
		if record == nil {
			return false
		}
		record = record.effective()
		return record.Finished != 0 && record.Card.Decision == "keep"
	})
}
