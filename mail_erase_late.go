//go:build !ios_extension

// A format-1 ingest writes the file ref, while an ERASE destroys keys on the erasure ref.
// Their commits have no common CAS. A signed mail ERASE therefore remains a tombstone after
// completion: another admin can recover a late body's new slots from its verified history,
// and finish the i/ and search-index rewrites under the same erasure id after either device stops.
// What a first ERASE left of a long history goes the same way (mail_erase.go's rest row): to the walk, a key no ERASE
// destroyed is late whichever it was.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// An ERASE whose keys were gone and whose message note never committed.
var errMailEraseUncommitted = errors.New("mail erasure did not commit its message note")

// The repo's committed ERASEs, as one step of the eraser reads them on, every admin's among them. Not safe for concurrent
// use.
type mailEraseCommitted struct {
	erasures []*EvsErasure
	// Every key they destroyed.
	keys map[EvsErasedKey]bool
	// The erasure ref's version read through.
	through uint64
}

// The ERASEs committed so far.
func (self *MailEraser) readCommitted(ctx context.Context) (*mailEraseCommitted, error) {
	committed := &mailEraseCommitted{keys: map[EvsErasedKey]bool{}}
	return committed, self.readOn(ctx, committed)
}

// Adds the ERASEs committed since.
func (self *MailEraser) readOn(ctx context.Context, committed *mailEraseCommitted) error {
	erasures, err := self.store.Erasures(ctx, committed.through)
	if err != nil {
		return err
	}
	for _, erasure := range erasures {
		committed.erasures = append(committed.erasures, erasure)
		committed.through = max(committed.through, erasure.Version)
		for _, key := range erasure.destroyedKeys() {
			committed.keys[*key] = true
		}
	}
	return nil
}

// The ids messages name, in their order.
func mailErasedMessageIds(messages []mailErasedMessage) []Id {
	messageIds := make([]Id, 0, len(messages))
	for _, message := range messages {
		messageIds = append(messageIds, message.MessageId)
	}
	return messageIds
}

// Later notes can extend the document-version and chunk bounds of the same message.
func mailMergeErasedMessages(messages []mailErasedMessage, more []mailErasedMessage) []mailErasedMessage {
	for _, message := range more {
		position := slices.IndexFunc(messages, func(prior mailErasedMessage) bool {
			return prior.Month == message.Month && prior.MessageId == message.MessageId
		})
		if position < 0 {
			messages = append(messages, message)
			continue
		}
		messages[position].Version = max(messages[position].Version, message.Version)
		messages[position].ChunkCount = max(messages[position].ChunkCount, message.ChunkCount)
	}
	return messages
}

// A walk of a message's m/ path, or of a deposit of it, that came to a key no ERASE destroyed.
type mailLateWalk struct {
	walk *evsEraseWalk
	// The message's place among the erasure's.
	index     int
	isDeposit bool
	// The first version naming such a key, which the walk gave last.
	version *EvsHistoryVersion
}

// The walks of messages' m/ paths where bodies, and of their deposits where deposits, that name a key no ERASE
// destroyed, each at its first such version, in the messages' order. Nothing is destroyed. True where one ended above its
// path's oldest versions with every key it came to gone.
func (self *MailEraser) lateWalks(ctx context.Context, erasureId Id, messages []mailErasedMessage, committed *mailEraseCommitted, bodies bool, deposits bool) ([]*mailLateWalk, bool, error) {
	stretches := func(ctx context.Context) ([]*evsErasedStretch, error) {
		return evsErasedStretchesOf(committed.erasures, erasureId, self.sidecarId), nil
	}
	depositWalks := map[Id][]*evsEraseWalk{}
	if deposits {
		var err error
		if depositWalks, err = self.depositWalks(ctx, mailErasedMessageIds(messages), stretches); err != nil {
			return nil, false, err
		}
	}
	late := []*mailLateWalk{}
	unreached := false
	for index, message := range messages {
		walks := []*mailLateWalk{}
		if bodies {
			walks = append(walks, &mailLateWalk{walk: self.pathWalk(MailMessagePath(message.Month, message.MessageId), stretches), index: index})
		}
		for _, walk := range depositWalks[message.MessageId] {
			walks = append(walks, &mailLateWalk{walk: walk, index: index, isDeposit: true})
		}
		for _, each := range walks {
			for each.version == nil {
				version, err := each.walk.next(ctx)
				if !each.isDeposit && errors.Is(err, ErrEvsPathAbsent) {
					break
				}
				if errors.Is(err, ErrEvsSlotKeysIncomplete) {
					unreached = true
					break
				}
				if err != nil {
					return nil, false, err
				}
				if version == nil {
					break
				}
				if slices.ContainsFunc(version.SlotIds, func(slotId Id) bool {
					return !committed.keys[EvsErasedKey{SlotId: slotId, KeyIndex: mailVaultSlotKeyIndex}]
				}) {
					each.version = version
					continue
				}
				each.walk.cover(version, version)
			}
			if each.version != nil {
				late = append(late, each)
			}
		}
	}
	return late, unreached, nil
}

// Destroys what walks come to, a portion an ERASE, each naming the messages whose keys it takes. Where ends, the last
// says complete, unless a walk ended above its path's oldest versions, which it answers. The keys of a body count as gone only where an ERASE the ref shows named them. A deposit's may be gone
// without one, as a CONSUME's slot delete takes them.
func (self *MailEraser) eraseWalks(ctx context.Context, erasureId Id, messages []mailErasedMessage, walks []*mailLateWalk, committed *mailEraseCommitted, ends bool) (bool, error) {
	named := []mailErasedMessage{}
	bodyKeys := map[EvsErasedKey]bool{}
	hasDeposits := false
	send := func(keys []*EvsErasedKey, stretch *evsErasedStretch, complete bool) error {
		if hasDeposits {
			testHookBarrier("mail.erase.deposit.before", "")
		} else {
			testHookBarrier("mail.erase.late.before", "")
		}
		err := self.store.Erase(ctx, &EvsEraseArgs{
			ErasureId: erasureId, Keys: keys, Complete: complete, Note: mailErasureNote(named, nil), stretch: stretch,
		})
		if hasDeposits {
			testHookBarrier("mail.erase.deposit.after", "")
		} else {
			testHookBarrier("mail.erase.late.after", "")
		}
		if err != nil {
			return err
		}
		// NOTHING_TO_ERASE also answers success. Verify the keys on the committed ref
		// before declaring a body destroyed or moving on to its derived copies.
		if err := self.readOn(ctx, committed); err != nil {
			return err
		}
		for _, key := range keys {
			if bodyKeys[*key] && !committed.keys[*key] {
				return errMailEraseUncommitted
			}
			committed.keys[*key] = true
		}
		named, hasDeposits = nil, false
		return nil
	}
	portions := newMailErasePortions(self.store, func(keys []*EvsErasedKey, stretch *evsErasedStretch) error { return send(keys, stretch, false) })
	portions.erased = committed.keys
	unreached := false
	for _, each := range walks {
		for version := each.version; version != nil; {
			added, err := portions.add(each.walk, version)
			if err != nil {
				return unreached, err
			}
			if added {
				if message := messages[each.index]; !slices.Contains(named, message) {
					named = append(named, message)
				}
				hasDeposits = hasDeposits || each.isDeposit
				for _, slotId := range version.SlotIds {
					bodyKeys[EvsErasedKey{SlotId: slotId, KeyIndex: mailVaultSlotKeyIndex}] = !each.isDeposit
				}
			}
			version, err = each.walk.next(ctx)
			if errors.Is(err, ErrEvsSlotKeysIncomplete) {
				// what it came to goes with the rest
				unreached = true
				break
			}
			if err != nil {
				return unreached, err
			}
		}
	}
	if len(portions.keys) == 0 {
		// another admin's ERASE took the rest meanwhile
		return unreached, nil
	}
	return unreached, send(portions.keys, walks[len(walks)-1].walk.stretch(), ends && !unreached)
}

// What one look over an erasure's messages found, and left.
type mailEraseLate struct {
	// The messages, with the versions the index is told.
	messages []mailErasedMessage
	// An ERASE says the erasure complete.
	isComplete bool
	// Something was destroyed, so what is derived from it is looked at again.
	isLate bool
	// A path's oldest versions couldn't be read, so nothing may say complete.
	isUnreached bool
}

// Reconciles every authenticated m/ history against the keys already destroyed, and those of the messages' deposits too
// where deposits, for an erasure whose ERASEs may have left some. A body that appeared after inventory reopens the erasure,
// even if its deposit-only ERASE said complete. The original note survives any interruption before the new ERASEs.
// Afterwards their notes carry the actual version for the index rewrite and the ordinary parts recovery. An erasure that
// read complete stays so where evs stopped showing a path's oldest versions and nothing it shows is late.
func (self *MailEraser) eraseLate(ctx context.Context, erasureId Id, messages []mailErasedMessage, committed *mailEraseCommitted, index *mailEraseIndex, complete bool, deposits bool) (*mailEraseLate, error) {
	walks, unreached, err := self.lateWalks(ctx, erasureId, messages, committed, true, deposits)
	if err != nil {
		return nil, err
	}
	if len(walks) == 0 {
		return &mailEraseLate{messages: messages, isComplete: complete, isUnreached: unreached && !complete}, nil
	}
	messages = slices.Clone(messages)
	if index != nil {
		for _, each := range walks {
			message := &messages[each.index]
			if message.ChunkCount != 0 {
				// The signed deposit note bounded every chunk of this message. Its
				// actual creation version may exceed the estimate at the first CUT.
				if !each.isDeposit {
					message.Version = max(message.Version, each.walk.standingVersion)
				}
				continue
			}
			version, depositByteCount := each.walk.standingVersion, uint64(0)
			if each.isDeposit {
				version, depositByteCount = 0, each.version.paddedSize
			}
			path := MailMessagePath(message.Month, message.MessageId)
			if message.Version, message.ChunkCount, err = self.documentOf(ctx, index, path, version, depositByteCount); err != nil {
				return nil, err
			}
		}
		if _, err := self.cut(ctx, index, erasureId, messages); err != nil {
			return nil, err
		}
	}
	ends := false
	if index == nil {
		// If no derived rows remain, the last of these destructive ERASEs itself can end a format-1
		// erasure. That format has no completion-only ERASE.
		segments, err := self.segmentsListing(ctx, messages)
		if err != nil {
			return nil, err
		}
		orphans, err := self.orphansOf(ctx, erasureId, committed.keys)
		if err != nil {
			return nil, err
		}
		ends = !unreached && len(segments) == 0 && len(orphans) == 0
	}
	isShort, err := self.eraseWalks(ctx, erasureId, messages, walks, committed, ends)
	if err != nil {
		return nil, err
	}
	unreached = unreached || isShort
	return &mailEraseLate{
		messages: messages, isComplete: ends && !unreached && mailErasureComplete(committed.erasures, erasureId), isLate: true, isUnreached: unreached,
	}, nil
}

// An admin's ingest loop is woken by either ref and also runs at startup and on its timer.
// An already consumed deposit and a formerly completed erasure both remain discoverable.
func (self *MailIngestor) reconcileErased(ctx context.Context) error {
	if self.eraser == nil || !self.eraser.allowed() || !self.erased.hasMessages() {
		return nil
	}
	var mainVersion, erasureVersion uint64
	if source, ok := self.repo.(*mailIngestEvsRepo); ok {
		refId, err := source.repo.resolveRefId(ctx, nil, nil)
		if err != nil {
			return err
		}
		head, err := source.repo.readHeadAlone(ctx, refId, true)
		if err != nil {
			return err
		}
		mainVersion = head.Version
		self.erased.stateLock.Lock()
		erasureVersion = self.erased.through
		self.erased.stateLock.Unlock()
		if mainVersion == self.reconciledMain && erasureVersion == self.reconciledErasure {
			return nil
		}
	}
	steps, err := self.eraser.Resume(ctx)
	if err != nil || slices.ContainsFunc(steps, func(step *MailErasure) bool { return step.State != MailErasureDone }) {
		return err
	}
	// An erasure the pass left journaled moves neither ref when it can go on, so the next pass has to try it.
	waits, err := self.eraser.journal.waits()
	if err == nil && !waits {
		self.reconciledMain, self.reconciledErasure = mainVersion, erasureVersion
	}
	return err
}

// The same current, verified repo-admin check EVS applies to ERASE and CLOSURE.
func (self *mailIngestEvsRepo) Erases(repoId Id, sidecarId Id) bool {
	if repoId != self.repo.repoId {
		return false
	}
	state, err := self.repo.client.verifier.config()
	if err != nil {
		return false
	}
	row := state.Repo(repoId)
	return row != nil && evsRepoAdmin(state, row, sidecarId)
}
