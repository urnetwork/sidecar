//go:build !ios_extension && !sidecar_http

// "Done with this login" (UI-157, D-UI-165; DESIGN.md §15.9): the one way a person ends a login that has a burner's
// address. ReviewLoginEnd says what will happen, and EndLogin, after the person's one confirmation on the device, does it
// in this order, each step shown as it ends (LoginEndState):
//
//	unsubscribe  from the lists that the login's own site signed, by §15.9.2's rules but one: a list needn't have mailed
//	             three times, since the person gave this site the address and it is burned next. Every other gate stands:
//	             not spam, DMARC passed, and one List-Unsubscribe that an aligned signature covers. Mail from anyone else
//	             gets no answer. Each list is asked once, in the way the wizard asks it (mail_unsubscribe.go,
//	             mail_block_worker.go), and never again, so nothing is written into bw/
//	burn         MailClient.Burn, whatever came of the lists: the mail stops either way. A burn that fails ends the act
//	             there, so that the login stays as long as its address can take mail
//	trash        the login goes to Trash for TrashPeriod (mail_vault_trash.go), from which PutBackVaultEntry takes it.
//	             A burned address never comes back
//
//	kept         an address that other logins use too stays, and so do its lists: the login alone goes to Trash
//	the person   the yes is theirs, on the device: an app calls this once its device confirmed it, ur daemon asks for the
//	             computer's unlock itself (mail_login_end_daemon.go), and `ur burner done` goes through that. No tool and
//	             no agent's session reaches it. The confirmation stands for the POSTs too, each an outward action of
//	             kind 30 that passes the gate as exactly the action made here (record_gate.go)
//	again        EndLogin after a step failed goes on with what is left. The state of an act is this process's own: after
//	             a restart the review reads what still stands
//	paired       a device paired with a receiver has the receiver do all of it (MailRemoteCallLoginEnd)
//
// Nothing here logs an address, a site or a list. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One list of the login's site, from its newest message that can be answered.
type mailLoginEndList struct {
	entry  *MailViewEntry
	method string
	target string
}

// A login, its address and what goes with it.
type mailLoginEndPlan struct {
	entryId Id
	entry   *protocol.VaultEntry
	// the address's burner label
	label string
	// the site's registrable domains
	sites []string
	// the other logins at the label, by name and id
	keptFor []string
	keptIds []Id
	lists   []*mailLoginEndList
}

// Whether the address is left alone.
func (self *mailLoginEndPlan) keeps() bool {
	return 0 < len(self.keptIds)
}

// Whether the address was burned before.
func (self *mailLoginEndPlan) burned() bool {
	return self.entry.GetState() == protocol.VaultEntryState_VAULT_ENTRY_BURNED
}

// The hash of what the person is shown and can't be undone: the login, its address, its site and who else uses the
// address. How many lists there are may change with each mail, and what a step before did is no change.
func (self *mailLoginEndPlan) review() string {
	digest := sha256.New()
	for _, part := range append([]string{"login-end", self.entryId.String(), self.entry.GetAddress()}, self.sites...) {
		digest.Write([]byte(part))
		digest.Write([]byte{0})
	}
	for _, entryId := range self.keptIds {
		digest.Write(entryId[:])
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// The steps as they stand before a tap: what is left to do, and what an act before this one did, nil for none.
func (self *mailLoginEndPlan) state(earlier *MailLoginEndState) MailLoginEndState {
	state := MailLoginEndState{Unsubscribe: MailLoginEndWaiting, Burn: MailLoginEndWaiting, Delete: MailLoginEndWaiting}
	if self.keeps() || self.burned() {
		state.Unsubscribe, state.Burn = MailLoginEndSkipped, MailLoginEndSkipped
	} else if len(self.lists) == 0 {
		state.Unsubscribe = MailLoginEndSkipped
	}
	if earlier == nil || self.keeps() {
		return state
	}
	if earlier.Unsubscribe == MailLoginEndDone || earlier.Unsubscribe == MailLoginEndFailed {
		// asked once, and never again
		state.Unsubscribe, state.UnsubscribeReason = earlier.Unsubscribe, earlier.UnsubscribeReason
	}
	if earlier.Burn == MailLoginEndDone || earlier.Burn == MailLoginEndFailed && !self.burned() {
		state.Burn = earlier.Burn
	}
	if earlier.Delete == MailLoginEndFailed {
		state.Delete = MailLoginEndFailed
	}
	return state
}

// What EndLogin will do with the login at entryId. ErrMailClientInvalid for one with no burner's address of this network,
// ErrMailVaultEntryAbsent where none stands, in Trash too.
func (self *MailClient) ReviewLoginEnd(ctx context.Context, entryId Id) (*MailLoginEndReview, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		answer, err := remote.loginEnd(ctx, &mailRemoteLoginEndRequest{Act: mailRemoteLoginEndReview, EntryId: entryId})
		if err != nil {
			return nil, err
		}
		if answer.Review == nil {
			return nil, ErrMailRemoteRefused
		}
		return answer.Review, nil
	}
	plan, err := self.planLoginEnd(ctx, entryId)
	if err != nil {
		return nil, err
	}
	review := &MailLoginEndReview{
		EntryId: entryId, Site: mailVaultLoginName(plan.entry), Address: plan.entry.GetAddress(), KeptFor: plan.keptFor,
		ListCount: len(plan.lists), Review: plan.review(),
	}
	if sites := mailFillSites(plan.entry, "", 1); len(sites) != 0 {
		review.SiteUrl = sites[0]
	}
	earlier := self.heldLoginEnd(entryId)
	if earlier != nil && earlier.Running {
		review.State = *earlier
	} else {
		review.State = plan.state(earlier)
	}
	if review.State.Unsubscribe == MailLoginEndSkipped {
		review.ListCount = 0
	}
	return review, nil
}

// The steps of the act on entryId while it runs and after it, the zero state where this process ran none.
func (self *MailClient) LoginEndState(ctx context.Context, entryId Id) (*MailLoginEndState, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		answer, err := remote.loginEnd(ctx, &mailRemoteLoginEndRequest{Act: mailRemoteLoginEndState, EntryId: entryId})
		if err != nil {
			return nil, err
		}
		if answer.State == nil {
			return nil, ErrMailRemoteRefused
		}
		return answer.State, nil
	}
	if held := self.heldLoginEnd(entryId); held != nil {
		return held, nil
	}
	return &MailLoginEndState{}, nil
}

// Ends the login at entryId as its person confirmed it (the file header): where each step stands after it. A failed
// unsubscribe is in the state and no error. The error is what kept the address from being burned or the login from going
// to Trash, and the state beside it says what was done before. Once begun it goes on to its end, whether or not the
// caller still waits.
func (self *MailClient) EndLogin(ctx context.Context, entryId Id, args *MailLoginEndArgs) (*MailLoginEndState, error) {
	if entryId == (Id{}) || args == nil || !args.Confirmed || args.Review == "" {
		return nil, ErrMailClientInvalid
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		answer, err := remote.loginEnd(ctx, &mailRemoteLoginEndRequest{Act: mailRemoteLoginEndEnd, EntryId: entryId, Review: args.Review})
		if err != nil {
			return nil, err
		}
		return answer.State, answer.refusal()
	}
	plan, err := self.planLoginEnd(ctx, entryId)
	if err != nil {
		return nil, err
	}
	if plan.review() != args.Review {
		return nil, ErrMailLoginEndChanged
	}
	note, state, err := self.beginLoginEnd(plan)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.inboxSettings().loginEndSettings().Timeout)
	defer cancel()
	err = self.runLoginEnd(ctx, plan, state, note)
	state.Running = false
	note(state)
	return state, err
}

// The steps in their order, note called as each begins and ends.
func (self *MailClient) runLoginEnd(ctx context.Context, plan *mailLoginEndPlan, state *MailLoginEndState, note func(state *MailLoginEndState)) error {
	if state.Unsubscribe == MailLoginEndWaiting {
		state.Unsubscribe = MailLoginEndWorking
		note(state)
		state.Unsubscribe = MailLoginEndDone
		if reason := self.leaveLoginLists(ctx, plan); reason != "" {
			state.Unsubscribe, state.UnsubscribeReason = MailLoginEndFailed, reason
		}
		note(state)
	}
	if state.Burn == MailLoginEndWaiting || state.Burn == MailLoginEndFailed {
		state.Burn = MailLoginEndWorking
		note(state)
		testHookBarrier("mail.login_end.burn.before", "")
		err := self.Burn(ctx, plan.label)
		testHookBarrier("mail.login_end.burn.after", "")
		if err != nil {
			state.Burn = MailLoginEndFailed
			return err
		}
		state.Burn = MailLoginEndDone
	}
	state.Delete = MailLoginEndWorking
	note(state)
	vault, err := self.Vault()
	if err == nil {
		testHookBarrier("mail.login_end.trash.before", "")
		err = vault.trashEntry(ctx, plan.entryId)
		testHookBarrier("mail.login_end.trash.after", "")
	}
	if err != nil {
		state.Delete = MailLoginEndFailed
		return err
	}
	state.Delete = MailLoginEndDone
	return nil
}

// The login at entryId with what goes with it, read afresh.
func (self *MailClient) planLoginEnd(ctx context.Context, entryId Id) (*mailLoginEndPlan, error) {
	if entryId == (Id{}) {
		return nil, ErrMailClientInvalid
	}
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	entries, err := vault.VaultEntries(ctx)
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(entries, func(entry *protocol.VaultEntry) bool { return bytes.Equal(entry.GetEntryId(), entryId[:]) })
	if index < 0 {
		return nil, ErrMailVaultEntryAbsent
	}
	plan := &mailLoginEndPlan{entryId: entryId, entry: entries[index]}
	if !strings.Contains(plan.entry.GetAddress(), "@") {
		return nil, ErrMailClientInvalid
	}
	if plan.label, err = self.burnerLabelOf(plan.entry.GetAddress()); err != nil {
		return nil, ErrMailClientInvalid
	}
	for i, entry := range entries {
		if i == index || !strings.Contains(entry.GetAddress(), "@") {
			continue
		}
		if label, err := self.burnerLabelOf(entry.GetAddress()); err != nil || label != plan.label {
			continue
		}
		keptId, err := IdFromBytes(entry.GetEntryId())
		if err != nil {
			continue
		}
		plan.keptFor = append(plan.keptFor, mailVaultLoginName(entry))
		plan.keptIds = append(plan.keptIds, keptId)
	}
	plan.sites = mailLoginEndSites(plan.entry)
	if plan.burned() && plan.keeps() {
		// the address is gone already, for all of them: there is nothing to keep
		plan.keptFor, plan.keptIds = nil, nil
	}
	if plan.keeps() || plan.burned() || len(plan.sites) == 0 {
		return plan, nil
	}
	plan.lists, err = self.loginLists(ctx, plan)
	return plan, err
}

// The registrable domains of the login's own site: none that unrelated people share.
func mailLoginEndSites(entry *protocol.VaultEntry) []string {
	sites := []string{}
	for _, value := range entry.GetUrls() {
		origin := mailFillOrigin(value, true)
		if origin == "" {
			continue
		}
		host, _, _ := strings.Cut(strings.TrimPrefix(origin, "https://"), ":")
		site, ok := mailRegistrableDomain(host)
		if ok && !mailBlockPublicInbox(site) && !slices.Contains(sites, site) {
			sites = append(sites, site)
		}
	}
	slices.Sort(sites)
	return sites
}

// The lists of the login's site that mailed its address in the wizard's window and may be left, each by its newest
// message that says how, the newest list first.
func (self *MailClient) loginLists(ctx context.Context, plan *mailLoginEndPlan) ([]*mailLoginEndList, error) {
	view, mailbox, parts, err := self.inboxView(nil)
	if err != nil {
		return nil, err
	}
	blockSettings := self.settings.Vault.blockSettings()
	settings := self.inboxSettings().loginEndSettings()
	cutoff := self.clock.Now().AddDate(0, 0, -blockSettings.ScanDays)
	root := self.inboxRoot()
	store := parts.store(mailbox)
	type found struct {
		list *mailLoginEndList
		at   uint64
	}
	keyLists := map[string]*found{}
	for _, folder := range []MailFolder{MailFolderInbox, MailFolderArchive, MailFolderTrash} {
		args := &MailListArgs{Folder: folder}
		for args != nil {
			page, err := view.List(ctx, args)
			if err != nil {
				return nil, err
			}
			older := false
			for _, entry := range page.Entries {
				if entry.Waiting || entry.RepoId != mailbox || entry.Entry == nil {
					continue
				}
				if time.UnixMilli(int64(entry.Entry.GetTime())).Before(cutoff) {
					older = true
					break
				}
				message := mailInboxMessageOf(entry, root, nil)
				if message.BurnerLabel != plan.label || message.AddressKind != string(MailAddressKindBurner) ||
					mailUnsubscribeEvidence(entry, message) != nil || !plan.signedBySite(mailFromDomain(entry.Entry.GetFrom())) {
					continue
				}
				item, err := self.readLoginList(ctx, store, blockSettings, entry, message)
				if err != nil {
					return nil, err
				}
				if item == nil || item.unsubscribe != "post" && item.unsubscribe != "mailto" {
					continue
				}
				address, domain := mailBlockAddress(item.address)
				if address == "" || !plan.signedBySite(domain) {
					continue
				}
				key := "address:" + address
				if item.list != "" {
					key = "list:" + item.list
				}
				if held := keyLists[key]; held == nil || held.at < entry.Entry.GetTime() {
					keyLists[key] = &found{list: &mailLoginEndList{entry: entry, method: item.unsubscribe, target: item.target}, at: entry.Entry.GetTime()}
				}
			}
			if older || page.Next == nil {
				break
			}
			args = &MailListArgs{Folder: folder, After: page.Next}
		}
	}
	newest := make([]*found, 0, len(keyLists))
	for _, held := range keyLists {
		newest = append(newest, held)
	}
	slices.SortFunc(newest, func(a *found, b *found) int {
		if a.at != b.at {
			if a.at < b.at {
				return 1
			}
			return -1
		}
		return strings.Compare(a.list.target, b.list.target)
	})
	lists := []*mailLoginEndList{}
	for _, held := range newest {
		same := slices.ContainsFunc(lists, func(list *mailLoginEndList) bool { return list.target == held.list.target })
		if !same && len(lists) < settings.ListMaxCount {
			lists = append(lists, held.list)
		}
	}
	return lists, nil
}

// Whether domain, a From's, is the login's own site.
func (self *mailLoginEndPlan) signedBySite(domain string) bool {
	site, ok := mailRegistrableDomain(domain)
	return ok && slices.Contains(self.sites, site)
}

// The header and evidence of one message, nil where its header reads two ways.
func (self *MailClient) readLoginList(ctx context.Context, store mailStore, settings *MailBlockSettings, entry *MailViewEntry, message *MailInboxMessage) (*mailBlockMessage, error) {
	ref, err := ParseMailMessageRef(message.Id)
	if err != nil {
		return nil, err
	}
	content, _, err := store.ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return nil, err
	}
	defer content.Close()
	item, _, err := mailBlockReadOwn(ctx, settings, content, entry, message, true)
	if errors.Is(err, ErrMailUnsubscribeHeader) {
		return nil, nil
	}
	return item, err
}

// Asks each list once, a few at a time, within UnsubscribeTimeout: "" where every one was left, else why not.
func (self *MailClient) leaveLoginLists(ctx context.Context, plan *mailLoginEndPlan) string {
	settings := self.inboxSettings().loginEndSettings()
	ctx, cancel := context.WithTimeout(ctx, settings.UnsubscribeTimeout)
	defer cancel()
	reasons := make([]string, len(plan.lists))
	slots := make(chan struct{}, settings.ListConcurrentCount)
	var lists sync.WaitGroup
	for i, list := range plan.lists {
		lists.Go(func() {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				reasons[i] = MailLoginEndOffline
				return
			}
			defer func() { <-slots }()
			defer self.noteUnsubscribing()()
			if list.method == "mailto" {
				reasons[i] = self.leaveListByMail(ctx, plan, list)
			} else {
				reasons[i] = self.leaveListByPost(ctx, list)
			}
		})
	}
	lists.Wait()
	for _, reason := range []string{MailLoginEndRefused, MailLoginEndNoAnswer, MailLoginEndOffline} {
		if slices.Contains(reasons, reason) {
			return reason
		}
	}
	return ""
}

// One POST of RFC 8058's form (mail_unsubscribe.go), under the person's confirmation of the whole act: "" where the
// list took it, else why not.
func (self *MailClient) leaveListByPost(ctx context.Context, list *mailLoginEndList) string {
	binding, parts, err := self.bound()
	if err != nil || binding.Gate == nil {
		return MailLoginEndOffline
	}
	fetcher, open, err := self.unsubscribeEgress()
	if err != nil {
		return MailLoginEndOffline
	}
	ref := MailMessageRef{Month: MailYearMonthOf(list.entry.Entry.GetTime()), Id: mailEntryId(list.entry.Entry)}
	content, _, err := parts.store(list.entry.RepoId).ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return MailLoginEndOffline
	}
	defer content.Close()
	parseSettings := self.settings.Ingest.Parse
	if parseSettings == nil {
		parseSettings = DefaultMailParseSettings()
	}
	prepared, err := prepareMailUnsubscribe(ctx, list.entry, content, parseSettings, fetcher)
	if err != nil || prepared.target.String() != list.target {
		return MailLoginEndOffline
	}
	stored, err := mailUnsubscribeAction(list.entry.RepoId, ref, prepared)
	if err != nil {
		return MailLoginEndOffline
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		return MailLoginEndOffline
	}
	state := self.unsubscribeState()
	state.registerLookup(binding.Gate)
	settings := self.inboxSettings().unsubscribeSettings()
	action.Effect = &mailUnsubscribeEffect{entries: state.entries, post: func(ctx context.Context) (int, error) {
		return fetcher.postUnsubscribe(ctx, prepared.target, open, settings)
	}}
	if err := binding.Gate.Authorize(withMailLoginEndAction(ctx, action), action, nil); err != nil {
		return MailLoginEndOffline
	}
	result, err := mailUnsubscribeOutcome(action.Outcome)
	switch {
	case errors.Is(err, ErrSidecarEffectNotDone):
		return MailLoginEndOffline
	case err != nil || result.State == MailUnsubscribeStateQueued:
		return MailLoginEndNoAnswer
	case result.State == MailUnsubscribeStateSent:
		return ""
	}
	return MailLoginEndRefused
}

// One mail to a list that takes no POST, from the login's own address and before that is burned: "" once the list's
// server took it, else why not. A mail that hasn't gone within the time isn't sent at all.
func (self *MailClient) leaveListByMail(ctx context.Context, plan *mailLoginEndPlan, list *mailLoginEndList) string {
	args, err := mailBlockReply(list.target)
	if err != nil || self.mailWaits() {
		return MailLoginEndOffline
	}
	args.From = plan.entry.GetAddress()
	if _, err := self.replyBurner(ctx, args.From); err != nil {
		return MailLoginEndOffline
	}
	send, err := self.planSendDraft(ctx, args, plan.label)
	if err != nil || len(send.outsideRecipients()) != 1 {
		return MailLoginEndOffline
	}
	mailbox, _, err := self.sendMailbox()
	if err != nil {
		return MailLoginEndOffline
	}
	settings := self.inboxSettings().loginEndSettings()
	key := mailSendStandingEffectKey()
	deadline := self.clock.Now().Add(settings.UnsubscribeTimeout)
	result, err := self.deliverSend(ctx, send, &mailSendContent{draft: args, replyDeadline: deadline}, key, "")
	if err != nil || len(result.EffectKey) == 0 {
		return MailLoginEndOffline
	}
	self.markBurnerReplying(ctx, plan.label)
	for {
		if reason, known := mailLoginEndSent(ctx, mailbox, key); known {
			return reason
		}
		select {
		case <-self.clock.After(settings.SentInterval):
		case <-ctx.Done():
			// the mail is taken back, and one that went meanwhile counts
			after, cancel := context.WithTimeout(context.WithoutCancel(ctx), settings.UnsubscribeTimeout)
			defer cancel()
			if err := mailbox.RemoveOutbox(after, key); err != nil && !errors.Is(err, ErrSmtpMailboxNotFound) {
				self.log.Warningf("[mail]an unsubscribe by mail that waited too long wasn't taken back: %v", err)
			}
			if reason, known := mailLoginEndSent(after, mailbox, key); known {
				return reason
			}
			return MailLoginEndNoAnswer
		}
	}
}

// What came of the mail under key, false while it waits.
func mailLoginEndSent(ctx context.Context, mailbox *mailSmtpMailbox, key []byte) (string, bool) {
	_, outcomes, err := mailbox.ReadSendOutcomes(ctx, key)
	if err != nil {
		return "", false
	}
	for _, outcome := range outcomes {
		switch outcome.Outcome {
		case SmtpOutcomeSent, SmtpOutcomeUnconfirmed:
			return "", true
		case SmtpOutcomeRefused, SmtpOutcomeFailed, SmtpOutcomeTooLarge, SmtpOutcomeTlsRefused, SmtpOutcomeCancelled:
			return MailLoginEndRefused, true
		}
	}
	return "", false
}

// A copy of the act held for entryId, nil for none.
func (self *MailClient) heldLoginEnd(entryId Id) *MailLoginEndState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.loginEnds[entryId]
	if held == nil {
		return nil
	}
	state := *held
	return &state
}

// Holds the act on plan's login as running: note keeps a copy of each state, and the state it begins with.
func (self *MailClient) beginLoginEnd(plan *mailLoginEndPlan) (func(state *MailLoginEndState), *MailLoginEndState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	earlier := self.loginEnds[plan.entryId]
	if earlier != nil && earlier.Running {
		return nil, nil, ErrMailLoginEndRunning
	}
	state := plan.state(earlier)
	state.Running = true
	if self.loginEnds == nil {
		self.loginEnds = map[Id]*MailLoginEndState{}
	}
	held := state
	self.loginEnds[plan.entryId] = &held
	return func(state *MailLoginEndState) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := *state
		self.loginEnds[plan.entryId] = &held
	}, &state, nil
}

// The member's logins in Trash, the last deleted first (mail_vault_trash.go), with no secret of theirs.
func (self *MailClient) TrashedVaultEntries(ctx context.Context) ([]*MailTrashedLogin, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		answer, err := remote.loginEnd(ctx, &mailRemoteLoginEndRequest{Act: mailRemoteLoginEndTrash})
		if err != nil {
			return nil, err
		}
		return answer.Trash, nil
	}
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.trashedLogins(ctx, self.inboxSettings().loginEndSettings().TrashPeriod)
}

// Takes the login at entryId out of Trash: ErrMailVaultEntryAbsent where it isn't there any more.
func (self *MailClient) PutBackVaultEntry(ctx context.Context, entryId Id) error {
	if entryId == (Id{}) {
		return ErrMailClientInvalid
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		_, err = remote.loginEnd(ctx, &mailRemoteLoginEndRequest{Act: mailRemoteLoginEndPutBack, EntryId: entryId})
		return err
	}
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	if err := vault.untrashEntry(ctx, entryId, self.inboxSettings().loginEndSettings().TrashPeriod); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.loginEnds[entryId]; held != nil && !held.Running {
		delete(self.loginEnds, entryId)
	}
	return nil
}

// Deletes the logins whose time in Trash ended, at most once every PurgeInterval. Nothing on a device that may not read
// the vault.
func (self *MailClient) purgeTrashedLogins(ctx context.Context) error {
	settings := self.inboxSettings().loginEndSettings()
	now := self.clock.Now()
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.trashPurged.IsZero() && now.Before(self.trashPurged.Add(settings.PurgeInterval)) {
			return false
		}
		self.trashPurged = now
		return true
	}()
	if !due {
		return nil
	}
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	if err := vault.purgeTrashed(ctx, settings.TrashPeriod); !errors.Is(err, ErrMailVaultNotConsented) {
		return err
	}
	return nil
}

// login_end's acts (MailRemoteCallLoginEnd).
const (
	mailRemoteLoginEndReview  = "review"
	mailRemoteLoginEndEnd     = "end"
	mailRemoteLoginEndState   = "state"
	mailRemoteLoginEndTrash   = "trash"
	mailRemoteLoginEndPutBack = "put_back"
)

// login_end's request.
type mailRemoteLoginEndRequest struct {
	Act     string `json:"act"`
	EntryId Id     `json:"entry_id"`
	Review  string `json:"review,omitempty"`
}

// login_end's reply: what the act asked for.
type mailRemoteLoginEndAnswer struct {
	Review *MailLoginEndReview `json:"review,omitempty"`
	State  *MailLoginEndState  `json:"state,omitempty"`
	Trash  []*MailTrashedLogin `json:"trash,omitempty"`
	// Why nothing was done, or why the act stopped, State saying where: changed, running or failed.
	Refused string `json:"refused,omitempty"`
}

// login_end's refusals.
const (
	mailRemoteLoginEndChanged = "changed"
	mailRemoteLoginEndRunning = "running"
	mailRemoteLoginEndFailed  = "failed"
)

// The refusal as the caller reads it.
func (self *mailRemoteLoginEndAnswer) refusal() error {
	switch self.Refused {
	case "":
		if self.State == nil {
			return ErrMailRemoteRefused
		}
		return nil
	case mailRemoteLoginEndChanged:
		return ErrMailLoginEndChanged
	case mailRemoteLoginEndRunning:
		return ErrMailLoginEndRunning
	}
	return ErrMailRemoteRefused
}

// One login_end call to the receiver, never answered from the cache.
func (self *mailRemoteCall) loginEnd(ctx context.Context, request *mailRemoteLoginEndRequest) (*mailRemoteLoginEndAnswer, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	content, err := mailRemoteJson(request)
	if err != nil {
		return nil, err
	}
	if request.Act != mailRemoteLoginEndEnd {
		// the call has the time that an act needs (mailRemoteCall.send), and a read none of it
		bounded, cancel := context.WithTimeout(ctx, self.client.remoteSettings().CallTimeout)
		defer cancel()
		ctx = bounded
	}
	reply, err := self.send(ctx, MailRemoteCallLoginEnd, content)
	if request.Act == mailRemoteLoginEndEnd || request.Act == mailRemoteLoginEndPutBack {
		if cache := self.client.remoteCache(); cache != nil {
			if _, offline := EvsHolderOfflineOf(err); !offline {
				cache.DropViews()
			}
		}
	}
	if err != nil {
		return nil, err
	}
	answer := &mailRemoteLoginEndAnswer{}
	if err := mailRemoteReplyInto(reply, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// login_end on the receiver, for a consented device of its person: that device confirmed the act with them.
func (self *MailClient) serveLoginEnd(ctx context.Context, request *mailRemoteLoginEndRequest) (*mailRemoteLoginEndAnswer, error) {
	if (request.EntryId == Id{}) != (request.Act == mailRemoteLoginEndTrash) || (request.Review != "") != (request.Act == mailRemoteLoginEndEnd) {
		return nil, ErrMailClientInvalid
	}
	answer := &mailRemoteLoginEndAnswer{}
	var err error
	switch request.Act {
	case mailRemoteLoginEndReview:
		answer.Review, err = self.ReviewLoginEnd(ctx, request.EntryId)
	case mailRemoteLoginEndState:
		answer.State, err = self.LoginEndState(ctx, request.EntryId)
	case mailRemoteLoginEndTrash:
		answer.Trash, err = self.TrashedVaultEntries(ctx)
	case mailRemoteLoginEndPutBack:
		err = self.PutBackVaultEntry(ctx, request.EntryId)
		self.noteRemoteServed()
	case mailRemoteLoginEndEnd:
		answer.State, err = self.EndLogin(ctx, request.EntryId, &MailLoginEndArgs{Review: request.Review, Confirmed: true})
		self.noteRemoteServed()
		switch {
		case errors.Is(err, ErrMailLoginEndChanged):
			answer.Refused, err = mailRemoteLoginEndChanged, nil
		case errors.Is(err, ErrMailLoginEndRunning):
			answer.Refused, err = mailRemoteLoginEndRunning, nil
		case err != nil && answer.State != nil:
			answer.Refused, err = mailRemoteLoginEndFailed, nil
		}
	default:
		return nil, ErrMailClientInvalid
	}
	if err != nil {
		return nil, err
	}
	return answer, nil
}
