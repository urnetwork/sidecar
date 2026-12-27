//go:build !sidecar_http && !ios_extension

// The mail component's trash (§15.7: "Admins shred trash after 30 days"; D-MAIL-5; DESIGN-UI B12): what runs
// MailEraser's shred (mail_erase_trash.go) on a person's own devices, so a message they deleted is erased though no
// screen is open and nobody asks.
//
//	admin    each pass of the component files this device's RepoAdmin{add} for the member's mailbox where it has none
//	         yet (MailRepos.EnsureRepoAdmin), so every consented device that is not read-only erases, not only the one
//	         that turned mail on. One whose mailbox key has not come yet files it at a later pass
//	repos    the member's mailbox, and each group or admin inbox this device administers, whose f/ holds the trash its
//	         admins set (mail_flags.go), at the installed state
//	when     once a TrashShredInterval, a day, for each repo, by the time of its last whole shred, which the component's
//	         sealed store keeps, so a device opened after longer shreds at its first pass and one opened again the same
//	         day does not. A kept time ahead of the clock counts as none. Our server's time of that shred is kept
//	         beside it, for the dates below
//	resume   a due repo's open erasures are finished first (MailEraser.Resume), with this device's journal of those cut
//	         off before their first ERASE. A shred that failed, that was cut off or whose erasure waits keeps no time, so it
//	         goes on at the next start, or here after TrashRetryInterval, or at the time the erasure names if later. One
//	         that ends short with no time to try again, as where evs doesn't show a part of it, is tried again with the
//	         next day's, and the trash goes on beside it
//	still    a trash that is not emptied, and messages that could not be erased whole, are told to the person who looks
//	         into Trash and in the log, with the reason (mail_trash_status.go)
//	dates    a trash is dated by our server's time where it is known, and one that a clock ahead dated counts its days
//	         from this device's first look at it, as every trash does where the network's own devices hold its storage
//	         (mail_trash_dates.go). Until api told who holds it, no trash is judged, and the next look comes soon
//	clock    an erasure cannot be taken back, so a device whose clock our server has not confirmed since the app started,
//	         or whose clock is ahead, erases no trash and looks again after TrashRetryInterval (mail_erase_trash.go's
//	         clock row). An erasure already begun goes on all the same
//	apart    on a goroutine of its own, joined as the generation ends, so mail comes and goes while it runs. On an app
//	         host each repo is a work item that ends as the app pauses (Sidecar.untilWorkPauses), so it never holds the
//	         app open: what it was at goes on when the app is next open
//	off      whether mail is on says nothing here: the mailbox stands though this device, or the network, turned mail
//	         off, and its trash runs its 30 days. A mailbox read-only in a downgrade's grace waits until it has moved
//	many     two admin devices shredding at once erase a message once: an ERASE whose keys are gone commits nothing,
//	         and each reads what the other's took before its next
//	told     each erasure's standing goes out as §5.4's erasure event, and the view's months it took from are read again.
//	         Nothing logged names a message (I-13)
//
// connect legs only, ur.io's page Worker among them, a full member device (owner decision 794) that runs the component
// while its page is open. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"
)

const (
	// Under the component's store a directory a repo, holding the erasures this device journaled (mail_erase_index.go).
	mailTrashJournalDirectoryPrefix = "erasures-"
	// Under it a directory a repo, holding the dates this device gave its trash (mail_trash_dates.go).
	mailTrashDatesDirectoryPrefix = "trash-"
)

// How long until a look where who holds the storage is not known yet is made again. Our server has answered by then, so
// its answer about the storage, asked for as the app starts, is seconds away.
const mailTrashStorageWait = 15 * time.Second

// Whether the store the mail repos stand in is our servers', by api's own answer for this enrollment since the app
// started and by the store that evs, this device's client, reaches: false for known before both. The mode kept from an
// earlier run says nothing here, since the storage may have moved since and an erasure cannot be taken back.
func (self *Sidecar) mailStorageHosted(evs *EvsClient) (hosted bool, known bool) {
	networkId := self.enrolledNetworkId()
	if networkId == nil || evs == nil {
		return false, false
	}
	mode, _, _ := self.storageModeForNetwork(networkId)
	return mode == StorageModeHosted && evs.ReachesHostedStore(), mode != ""
}

// Makes this device an admin of the member's mailbox where it may be one and is not (the file header's admin row).
func (self *MailClient) passRepoAdmin(run *mailComponentRun) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return
	}
	if _, err := repos.EnsureRepoAdmin(run.ctx, mailboxId); err != nil && run.ctx.Err() == nil {
		self.log.Warningf("[mail]this device is no admin of the mailbox yet: %v", err)
	}
}

// Starts the generation's shreds: a look at once, one at each wake, which the component's passes send, and one at the
// time the last look named. stop ends and joins them.
func (self *MailClient) startTrash(run *mailComponentRun) (stop func()) {
	ctx, cancel := context.WithCancel(run.ctx)
	run.trashWake = make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// a repo whose shred failed or waits is not tried before its time, whatever wakes the look
		retryTimes := map[Id]time.Time{}
		mailRunPasses(ctx, self.clock, 0, run.trashWake, func() time.Duration {
			return self.passTrash(ctx, retryTimes)
		})
	}()
	return func() {
		cancel()
		<-done
	}
}

// Asks for a look soon. Never blocks.
func (self *mailComponentRun) wakeTrash() {
	select {
	case self.trashWake <- struct{}{}:
	default:
	}
}

// One look: each repo this device administers shredded where it is due. How long until a repo that failed or waits is
// due again, 0 for none: the component's passes bring the rest.
func (self *MailClient) passTrash(ctx context.Context, retryTimes map[Id]time.Time) time.Duration {
	binding, parts, state, err := self.state()
	if err != nil || self.mailWaits() || self.onlyWoken() {
		return 0
	}
	authority := &MailEraseAclAuthority{Engine: binding.Engine, Clock: self.clock}
	repoIds := self.trashRepoIds(state, authority)
	if len(repoIds) == 0 {
		return 0
	}
	shredTimes := self.trashShredTimes()
	self.followTrashNotes(repoIds, shredTimes)
	wait := time.Duration(0)
	for _, repoId := range repoIds {
		now := self.clock.Now()
		if shredTime, ok := shredTimes[repoId]; ok && !now.Before(shredTime.deviceTime) && now.Before(shredTime.deviceTime.Add(self.settings.TrashShredInterval)) {
			continue
		}
		if !now.Before(retryTimes[repoId]) {
			waiting, unerasedCount, err := self.shredRepoTrash(ctx, binding, parts, authority, repoId)
			if ctx.Err() != nil {
				return 0
			}
			if err == nil && waiting == nil {
				delete(retryTimes, repoId)
				self.noteTrashEmptied(repoId, now, unerasedCount)
				shredTime := mailTrashShredTime{deviceTime: now}
				if binding.ServerTime != nil {
					shredTime.serverTime, _ = binding.ServerTime()
				}
				shredTimes[repoId] = shredTime
				// what this device administers no more is forgotten with it
				maps.DeleteFunc(shredTimes, func(keptId Id, _ mailTrashShredTime) bool { return !slices.Contains(repoIds, keptId) })
				if err := self.keepTrashShredTimes(shredTimes); err != nil {
					self.log.Warningf("[mail]trash %s: the shred's time was not kept: %v", repoId, err)
				}
				continue
			}
			retryInterval := self.settings.TrashRetryInterval
			if errors.Is(err, ErrMailTrashStorageUnsure) {
				retryInterval = min(retryInterval, mailTrashStorageWait)
			}
			self.noteTrashLeft(repoId, waiting, err)
			now = self.clock.Now()
			retryTimes[repoId] = now.Add(retryInterval)
			if waiting != nil && retryTimes[repoId].Before(waiting.NextTry) {
				retryTimes[repoId] = waiting.NextTry
			}
		}
		if left := retryTimes[repoId].Sub(now); wait == 0 || left < wait {
			wait = left
		}
	}
	return wait
}

// The mail repos this device may erase in at state: the member's mailbox and the standing group and admin inboxes it
// administers, the mailbox first.
func (self *MailClient) trashRepoIds(state *AclState, authority MailEraseAuthority) []Id {
	repoIds := []Id{}
	mailboxId, err := self.mailboxId()
	if err == nil && authority.Erases(mailboxId, self.sidecarId) {
		repoIds = append(repoIds, mailboxId)
	}
	for _, row := range state.Rows().GetRepos() {
		if !AclRepoIsInbox(row) || !mailRepoStands(row) {
			continue
		}
		if repoId, err := IdFromBytes(row.GetRepoId()); err == nil && authority.Erases(repoId, self.sidecarId) {
			repoIds = append(repoIds, repoId)
		}
	}
	return repoIds
}

// The repo's eraser as this device uses it, its journal and its dates in the mail component's store.
func (self *MailClient) repoEraser(binding *MailBinding, parts mailClientParts, authority MailEraseAuthority, repoId Id) (*MailEraser, error) {
	journal, err := self.store.Directory(mailTrashJournalDirectoryPrefix+repoId.String(), "")
	if err != nil {
		return nil, err
	}
	dates, err := self.store.Directory(mailTrashDatesDirectoryPrefix+repoId.String(), "")
	if err != nil {
		return nil, err
	}
	return parts.eraser(repoId, &MailEraserArgs{
		SidecarId: self.sidecarId, Authority: authority, Purge: &mailTrashPurge{client: self}, Journal: journal, TrashDates: dates, Clock: self.clock,
		ServerTime: binding.ServerTime, HostedStorage: binding.HostedStorage, Log: self.log,
		Progress: func(erasure *SidecarErasure) {
			if binding.Event == nil {
				return
			}
			if event, err := newSidecarErasureEvent(repoId, erasure); err == nil {
				binding.Event(event)
			}
		},
	})
}

// One repo's open erasures finished and its trash shredded, as one work item: the erasure that ended it short of done,
// waiting for its allowance or for another device's turn, nil where none did, and how many messages it could not erase
// whole. An open erasure of a month that does not read is passed over as such a month is, its error returned at the end.
func (self *MailClient) shredRepoTrash(ctx context.Context, binding *MailBinding, parts mailClientParts, authority MailEraseAuthority, repoId Id) (*MailErasure, int, error) {
	if self.sidecar != nil {
		release, err := self.sidecar.awaitWorkItem(ctx)
		if err != nil {
			return nil, 0, err
		}
		defer release()
		itemCtx, stop := self.sidecar.untilWorkPauses(ctx)
		defer stop()
		ctx = itemCtx
	}
	eraser, err := self.repoEraser(binding, parts, authority, repoId)
	if err != nil {
		return nil, 0, err
	}
	// a call ends at its first erasure that holds up the next
	unfinished := func(erasures []*MailErasure) *MailErasure {
		if index := slices.IndexFunc(erasures, (*MailErasure).holdsUp); 0 <= index {
			return erasures[index]
		}
		return nil
	}
	resumed, unread := eraser.Resume(ctx)
	if unread != nil && !mailTrashMonthUnread(unread) {
		return nil, 0, unread
	}
	if erasure := unfinished(resumed); erasure != nil {
		return erasure, 0, nil
	}
	shred, err := eraser.ShredTrash(ctx)
	if shred != nil {
		for _, month := range shred.Months {
			self.invalidateMonth(repoId, month)
		}
	}
	if err = errors.Join(err, unread); err != nil {
		return nil, 0, err
	}
	unerasedIds := map[Id]bool{}
	for _, erasure := range slices.Concat(resumed, shred.Erasures) {
		if erasure.State != MailErasureDone {
			for _, messageId := range erasure.MessageIds {
				unerasedIds[messageId] = true
			}
		}
	}
	return unfinished(shred.Erasures), len(unerasedIds) + shred.Refused, nil
}

// This device's copies of erased messages (MailLocalPurge): the messages agents just read, and IMAP's names of them
// where it runs. The lists read the repo's erasures themselves (MailView).
type mailTrashPurge struct {
	client *MailClient
}

// See MailLocalPurge.
func (self *mailTrashPurge) PurgeMail(ctx context.Context, repoId Id, messageIds []Id) error {
	keptReads, imapStores := func() (*mailKeptReads, []*MailImapStore) {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		return self.client.keptReads, slices.Collect(maps.Values(self.client.imapStores))
	}()
	keptReads.forgetErased(repoId, messageIds)
	for _, imapStore := range imapStores {
		if err := imapStore.PurgeMail(ctx, repoId, messageIds); err != nil {
			return err
		}
	}
	return nil
}
