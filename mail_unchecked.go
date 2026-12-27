//go:build !ios_extension && !sidecar_http

// The logins and the mail that a removed device had deleted, where no device can tell whether the person meant it
// (D-UI-102, D-UI-73; evs_erase_judged.go). Such a deletion destroys and hides nothing by itself. The person is asked, on
// one line for each removed device, and only their answer does anything:
//
//	delete   everything the line counts goes for good, as a deletion of this device's own: the logins first, then the
//	         mail, a month's messages at a time. What storage makes wait stays, is counted as left, and is asked about
//	         again. A message whose own deletion began goes on in the trash's pass (mail_component_trash.go)
//	keep     nothing goes. This device notes what was kept, in the mail component's sealed store, and doesn't ask about
//	         it again. What the same device is found to have deleted besides is asked about
//	shown    an answer names what the person was shown, by its hash: one that came to more or less since does nothing,
//	         and neither does one about a login of which another version stands now. A message is written once, under its
//	         id. Each login is compared again as its deletion begins, and the first that changed ends the answer
//	newer    a login that was changed or used after that device deleted it isn't what it deleted: it stays, and nobody
//	         is asked about it (MailVault.UncheckedDeletions)
//	the person  the yes is theirs, on the device: an app calls this once its device confirmed it, ur daemon asks for the
//	         computer's unlock itself before anything is deleted (mail_unchecked_daemon.go), and `ur mail deletions` goes
//	         through that. No tool and no agent's session reaches it
//	whose    the member's own mailbox and logins. A team inbox keeps its mail: what a colleague's removed device
//	         deleted there is not one person's to answer
//	paired   a device paired with a receiver has the receiver do all of it (MailRemoteCallUnchecked), and the receiver
//	         keeps the note
//
// Nothing here logs an address, a site or a message. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
)

const (
	// What the person kept, in the mail component's store, and the most bytes of it.
	mailUncheckedKeptFileName     = "unchecked-kept.json"
	mailUncheckedKeptMaxByteCount = 16 * 1024 * 1024
	// How many logins a line names.
	mailUncheckedNameMaxCount = 20
)

// The kept items' ids.
type mailUncheckedKeptFile struct {
	Kept []Id `json:"kept"`
}

// What one removed device had deleted and nobody answered about yet.
type mailUncheckedItems struct {
	logins     []*MailVaultUncheckedEntry
	loginNames []string
	messages   []MailUncheckedMessage
}

// The hash of what the person is shown.
func (self *mailUncheckedItems) review(sidecarId Id) string {
	digest := sha256.New()
	digest.Write([]byte("mail-unchecked\x00"))
	digest.Write(sidecarId[:])
	logins := slices.SortedFunc(slices.Values(self.logins), func(a *MailVaultUncheckedEntry, b *MailVaultUncheckedEntry) int {
		return a.EntryId.Cmp(b.EntryId)
	})
	digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(logins))))
	for _, login := range logins {
		digest.Write(login.EntryId[:])
		digest.Write(binary.BigEndian.AppendUint64(nil, login.Version))
	}
	messageIds := []Id{}
	for _, message := range self.messages {
		messageIds = append(messageIds, message.MessageId)
	}
	slices.SortFunc(messageIds, Id.Cmp)
	for _, messageId := range messageIds {
		digest.Write(messageId[:])
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// What removed devices had deleted and nobody can check, one row a device, by name. ErrMailVaultNotConsented on a device
// that may not read the person's logins.
func (self *MailClient) UncheckedDeletions(ctx context.Context) ([]*MailUncheckedReview, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		answer, err := remote.unchecked(ctx, &mailRemoteUncheckedRequest{Act: mailRemoteUncheckedList})
		if err != nil {
			return nil, err
		}
		return answer.Reviews, nil
	}
	items, _, err := self.uncheckedItems(ctx, false)
	if err != nil {
		return nil, err
	}
	names := map[Id]string{}
	if self.sidecar != nil && len(items) != 0 {
		names = self.sidecar.deviceNames()
	}
	reviews := []*MailUncheckedReview{}
	for sidecarId, item := range items {
		loginNames := item.loginNames[:min(len(item.loginNames), mailUncheckedNameMaxCount)]
		reviews = append(reviews, &MailUncheckedReview{
			SidecarId: sidecarId, Device: names[sidecarId], LoginCount: len(item.logins), MessageCount: len(item.messages),
			LoginNames: loginNames, LoginMoreCount: len(item.logins) - len(loginNames), Review: item.review(sidecarId),
		})
	}
	slices.SortFunc(reviews, func(a *MailUncheckedReview, b *MailUncheckedReview) int {
		if order := strings.Compare(a.Device, b.Device); order != 0 {
			return order
		}
		return a.SidecarId.Cmp(b.SidecarId)
	})
	return reviews, nil
}

// Does what the person answered about one removed device (see the file header). ErrMailUncheckedChanged where they were
// shown something else, and then nothing is done. An error after a part was deleted is none: what is left is counted.
func (self *MailClient) AnswerUncheckedDeletions(ctx context.Context, args *MailUncheckedAnswerArgs) (*MailUncheckedAnswered, error) {
	if args == nil || !args.Confirmed || args.SidecarId == (Id{}) || args.Review == "" || args.Answer != MailUncheckedDelete && args.Answer != MailUncheckedKeep {
		return nil, ErrMailClientInvalid
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		answer, err := remote.unchecked(ctx, &mailRemoteUncheckedRequest{
			Act: mailRemoteUncheckedAnswer, SidecarId: args.SidecarId, Answer: args.Answer, Review: args.Review,
		})
		switch {
		case err != nil:
			return nil, err
		case answer.Changed:
			return nil, ErrMailUncheckedChanged
		case answer.Answered == nil:
			return nil, ErrMailRemoteRefused
		}
		return answer.Answered, nil
	}
	items, kept, err := self.uncheckedItems(ctx, true)
	if err != nil {
		return nil, err
	}
	item := items[args.SidecarId]
	if item == nil || item.review(args.SidecarId) != args.Review {
		return nil, ErrMailUncheckedChanged
	}
	if args.Answer == MailUncheckedDelete {
		return self.deleteUnchecked(ctx, item)
	}
	for _, login := range item.logins {
		kept[login.EntryId] = true
	}
	for _, message := range item.messages {
		kept[message.MessageId] = true
	}
	file := &mailUncheckedKeptFile{Kept: slices.SortedFunc(maps.Keys(kept), Id.Cmp)}
	if err := mailTrashWriteFile(self.store, mailUncheckedKeptFileName, file); err != nil {
		return nil, err
	}
	return &MailUncheckedAnswered{}, nil
}

// What each removed device had deleted and nobody answered about, and the ids that the person kept and that are still in
// question: a kept one that went since is forgotten at the next answer. fresh reads the logins as they are now, past
// every cache, for an answer.
func (self *MailClient) uncheckedItems(ctx context.Context, fresh bool) (map[Id]*mailUncheckedItems, map[Id]bool, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, nil, err
	}
	deletions, err := vault.UncheckedDeletions(ctx, fresh)
	if err != nil {
		return nil, nil, err
	}
	keptBefore := map[Id]bool{}
	file := &mailUncheckedKeptFile{}
	if mailTrashReadFile(self.store, mailUncheckedKeptFileName, mailUncheckedKeptMaxByteCount, file) {
		for _, id := range file.Kept {
			keptBefore[id] = true
		}
	}
	items := map[Id]*mailUncheckedItems{}
	kept := map[Id]bool{}
	// the row to add id to, nil where the person kept it
	rowOf := func(sidecarId Id, id Id) *mailUncheckedItems {
		if keptBefore[id] {
			kept[id] = true
			return nil
		}
		if items[sidecarId] == nil {
			items[sidecarId] = &mailUncheckedItems{}
		}
		return items[sidecarId]
	}
	for _, deletion := range deletions {
		for _, login := range deletion.Entries {
			row := rowOf(deletion.EraserSidecarId, login.EntryId)
			if row == nil {
				continue
			}
			row.logins = append(row.logins, login)
			if login.entry != nil {
				if name := mailVaultLoginName(login.entry); name != "" {
					row.loginNames = append(row.loginNames, name)
				}
			}
		}
	}
	eraser, _, err := self.mailboxEraser()
	if err != nil {
		return nil, nil, err
	}
	if eraser != nil {
		erasures, err := eraser.UncheckedErasures(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, erasure := range erasures {
			for _, message := range erasure.Messages {
				if row := rowOf(erasure.EraserSidecarId, message.MessageId); row != nil {
					row.messages = append(row.messages, message)
				}
			}
		}
	}
	for _, item := range items {
		slices.Sort(item.loginNames)
	}
	return items, kept, nil
}

// The eraser of the member's own mailbox and that mailbox's repo, nil where this device may not erase there.
func (self *MailClient) mailboxEraser() (*MailEraser, Id, error) {
	binding, parts, err := self.bound()
	if err != nil {
		return nil, Id{}, err
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, Id{}, err
	}
	authority := &MailEraseAclAuthority{Engine: binding.Engine, Clock: self.clock}
	if !authority.Erases(mailboxId, self.sidecarId) {
		return nil, mailboxId, nil
	}
	eraser, err := self.repoEraser(binding, parts, authority, mailboxId)
	return eraser, mailboxId, err
}

// Deletes item for good, the logins and then the mail, until all of it went, storage makes the next wait or a login
// turns out to be another than the person was shown. ErrMailUncheckedChanged where that is so of the first.
func (self *MailClient) deleteUnchecked(ctx context.Context, item *mailUncheckedItems) (*MailUncheckedAnswered, error) {
	answered := &MailUncheckedAnswered{LoginLeftCount: len(item.logins), MessageLeftCount: len(item.messages)}
	err := func() error {
		vault, err := self.Vault()
		if err != nil {
			return err
		}
		for _, login := range item.logins {
			err := vault.deleteEntryAt(ctx, login.EntryId, login.Version)
			if errors.Is(err, errMailVaultEntryChanged) {
				return ErrMailUncheckedChanged
			}
			if err != nil && !errors.Is(err, ErrMailVaultPartLeft) && !errors.Is(err, ErrMailVaultEntryAbsent) {
				return err
			}
			// with a part left the login is gone all the same, and the ingestor's passes go on with the rest
			answered.LoginCount += 1
			answered.LoginLeftCount -= 1
		}
		eraser, mailboxId, err := self.mailboxEraser()
		if err != nil || eraser == nil {
			return err
		}
		monthIds := map[MailYearMonth][]Id{}
		for _, message := range item.messages {
			monthIds[message.Month] = append(monthIds[message.Month], message.MessageId)
		}
		for _, month := range slices.Sorted(maps.Keys(monthIds)) {
			erasedCount, held, err := eraser.eraseBatches(ctx, month, monthIds[month])
			answered.MessageCount += erasedCount
			answered.MessageLeftCount -= erasedCount
			if 0 < erasedCount {
				self.invalidateMonth(mailboxId, month)
			}
			if err != nil || held {
				return err
			}
		}
		return nil
	}()
	if err != nil {
		if answered.LoginCount == 0 && answered.MessageCount == 0 {
			return nil, err
		}
		self.log.Warningf("[mail]what a removed device had deleted went in part, %d logins and %d messages left: %v", answered.LoginLeftCount, answered.MessageLeftCount, err)
	}
	return answered, nil
}

// Erases messageIds of month for good, a batch at a time: how many went, and whether an erasure holds up the next. A
// batch that is refused is tried again with half its messages, so that one no erasure can destroy is passed over alone.
func (self *MailEraser) eraseBatches(ctx context.Context, month MailYearMonth, messageIds []Id) (int, bool, error) {
	batchCount, err := self.shredBatchCount(ctx)
	if err != nil {
		return 0, false, err
	}
	erasedCount, size := 0, batchCount
	for 0 < len(messageIds) {
		batch := messageIds[:min(len(messageIds), size)]
		erasure, err := self.Erase(ctx, month, batch)
		if erasure == nil && mailTrashBatchRefused(err) {
			if size = max(len(batch)/2, 1); len(batch) == 1 {
				messageIds, size = messageIds[1:], batchCount
			}
			continue
		}
		if erasure != nil {
			erasedCount += len(batch)
		}
		if err != nil {
			return erasedCount, false, err
		}
		messageIds, size = messageIds[len(batch):], batchCount
		if erasure.holdsUp() {
			return erasedCount, true, nil
		}
	}
	return erasedCount, false, nil
}

// unchecked's acts (MailRemoteCallUnchecked).
const (
	mailRemoteUncheckedList   = "list"
	mailRemoteUncheckedAnswer = "answer"
)

// unchecked's request.
type mailRemoteUncheckedRequest struct {
	Act       string              `json:"act"`
	SidecarId Id                  `json:"sidecar_id"`
	Answer    MailUncheckedAnswer `json:"answer,omitempty"`
	Review    string              `json:"review,omitempty"`
}

// unchecked's reply: what the act asked for.
type mailRemoteUncheckedReply struct {
	Reviews  []*MailUncheckedReview `json:"reviews,omitempty"`
	Answered *MailUncheckedAnswered `json:"answered,omitempty"`
	// What the person was shown changed: nothing was done.
	Changed bool `json:"changed,omitempty"`
}

// One unchecked call to the receiver, never answered from the cache.
func (self *mailRemoteCall) unchecked(ctx context.Context, request *mailRemoteUncheckedRequest) (*mailRemoteUncheckedReply, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	content, err := mailRemoteJson(request)
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallUnchecked, content)
	if request.Act == mailRemoteUncheckedAnswer {
		if cache := self.client.remoteCache(); cache != nil {
			if _, offline := EvsHolderOfflineOf(err); !offline {
				cache.DropViews()
			}
		}
	}
	if err != nil {
		return nil, err
	}
	answer := &mailRemoteUncheckedReply{}
	if err := mailRemoteReplyInto(reply, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// unchecked on the receiver, for a consented device of its person: that device confirmed the answer with them.
func (self *MailClient) serveUnchecked(ctx context.Context, request *mailRemoteUncheckedRequest) (*mailRemoteUncheckedReply, error) {
	reply := &mailRemoteUncheckedReply{}
	var err error
	switch request.Act {
	case mailRemoteUncheckedList:
		reply.Reviews, err = self.UncheckedDeletions(ctx)
	case mailRemoteUncheckedAnswer:
		reply.Answered, err = self.AnswerUncheckedDeletions(ctx, &MailUncheckedAnswerArgs{
			SidecarId: request.SidecarId, Answer: request.Answer, Review: request.Review, Confirmed: true,
		})
		self.noteRemoteServed()
		if errors.Is(err, ErrMailUncheckedChanged) {
			reply.Changed, err = true, nil
		}
	default:
		return nil, ErrMailClientInvalid
	}
	if err != nil {
		return nil, err
	}
	return reply, nil
}
