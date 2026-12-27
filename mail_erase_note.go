//go:build !ios_extension

// What a mail erasure's ERASEs say they destroyed, and a device's view of them (§15.7's erasure, §11.12's reconcile
// row; MAIL-M7-15, MAIL-M7-16): the caller's part of an ERASE's sealed note (evs_erase.go), which mail writes as
// paths, one a line, as the vault writes its entries' (mail_vault.go), so a reader tells the two by the path.
//
//	m/<yyyymm>/<h>/<id>   a message whose own keys this ERASE destroys: its body's, and an unconsumed deposit's. In a
//	                      format-2 mailbox the line goes on " <version> <chunks>", decimal: the m/ path's version and
//	                      how many chunk documents the search index holds of it at most, which is what the erasure's
//	                      CUT lists (§11.14; MAIL-M10-02), so a device that resumes the erasure with the body gone
//	                      can still commit a CUT a full erasure set made wait
//	i/<yyyymm>/<n>        an i/ segment whose replaced chain's keys this ERASE destroys, after the CLOSURE that wrote
//	                      the segment again without the erasure's messages
//
// A note with any other line is another writer's, a vault's among them, and names nothing of mail's. mailErasedView is
// what ingest and the eraser keep of the erasure ref between reads: every message a committed ERASE named, with its
// erasure's id, read on from the version the last read reached. An erased message is never written again (FS-13).
//
// On every leg but the extension's. Package-level functions and mailErasedView are safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// One message a mail ERASE's note names.
type mailErasedMessage struct {
	Month     MailYearMonth
	MessageId Id
	// A format-2 mailbox's: the m/ path's version and the most chunk documents the search index holds of it, which
	// the erasure's CUT lists. Both 0 in a format-1 mailbox, whose note names the path alone.
	Version    uint64
	ChunkCount uint32
}

// The message's line of a note: its path, and in a format-2 mailbox its version and chunk count after it.
func (self mailErasedMessage) noteLine() string {
	path := MailMessagePath(self.Month, self.MessageId)
	if self.ChunkCount == 0 {
		return path
	}
	return path + " " + strconv.FormatUint(self.Version, 10) + " " + strconv.FormatUint(uint64(self.ChunkCount), 10)
}

// A note's message line read back, false for any other line: the path alone, or the path, a version and a chunk
// count, each a canonical decimal above zero.
func parseMailErasedMessage(line string) (mailErasedMessage, bool) {
	fields := strings.Split(line, " ")
	if len(fields) != 1 && len(fields) != 3 {
		return mailErasedMessage{}, false
	}
	month, messageId, ok := parseMailMessagePath(fields[0])
	if !ok {
		return mailErasedMessage{}, false
	}
	message := mailErasedMessage{Month: month, MessageId: messageId}
	if len(fields) == 1 {
		return message, true
	}
	version, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil || version == 0 {
		return mailErasedMessage{}, false
	}
	chunkCount, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil || chunkCount == 0 {
		return mailErasedMessage{}, false
	}
	message.Version, message.ChunkCount = version, uint32(chunkCount)
	if message.noteLine() != line {
		return mailErasedMessage{}, false
	}
	return message, true
}

// One i/ segment a mail ERASE's note names.
type mailErasedSegment struct {
	Month MailYearMonth
	N     uint64
}

// The month and id of an m/<yyyymm>/<h>/<id> path as MailMessagePath spells it, false for any other.
func parseMailMessagePath(path string) (MailYearMonth, Id, bool) {
	rest, ok := strings.CutPrefix(path, mailMessageFamily+"/")
	if !ok {
		return 0, Id{}, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		return 0, Id{}, false
	}
	month, ok := ParseMailYearMonth(parts[0])
	if !ok {
		return 0, Id{}, false
	}
	messageId, ok := parseMailVaultEntryName(parts[2])
	if !ok || MailMessagePath(month, messageId) != path {
		return 0, Id{}, false
	}
	return month, messageId, true
}

// The month and number of an i/<yyyymm>/<n> path as MailIndexPath spells it, false for any other.
func parseMailIndexPath(path string) (MailYearMonth, uint64, bool) {
	rest, ok := strings.CutPrefix(path, mailIndexFamily+"/")
	if !ok {
		return 0, 0, false
	}
	monthText, numberText, ok := strings.Cut(rest, "/")
	if !ok {
		return 0, 0, false
	}
	month, ok := ParseMailYearMonth(monthText)
	if !ok {
		return 0, 0, false
	}
	n, ok := ParseMailSegmentNumber(numberText)
	if !ok || MailIndexPath(month, n) != path {
		return 0, 0, false
	}
	return month, n, true
}

// The caller's note of a mail ERASE: each message whose own keys it destroys, then each i/ segment whose replaced
// chain's keys it destroys, one a line.
func mailErasureNote(messages []mailErasedMessage, segments []mailErasedSegment) []byte {
	lines := make([]string, 0, len(messages)+len(segments))
	for _, message := range messages {
		lines = append(lines, message.noteLine())
	}
	for _, segment := range segments {
		lines = append(lines, MailIndexPath(segment.Month, segment.N))
	}
	return []byte(strings.Join(lines, "\n"))
}

// A mail ERASE's note opened to what it names; false for a note of another shape, a vault's or an empty one among
// them, which names nothing of mail's.
func parseMailErasureNote(note []byte) ([]mailErasedMessage, []mailErasedSegment, bool) {
	if len(note) == 0 {
		return nil, nil, false
	}
	messages := []mailErasedMessage{}
	segments := []mailErasedSegment{}
	for _, line := range strings.Split(string(note), "\n") {
		if message, ok := parseMailErasedMessage(line); ok {
			messages = append(messages, message)
			continue
		}
		if month, n, ok := parseMailIndexPath(line); ok {
			segments = append(segments, mailErasedSegment{Month: month, N: n})
			continue
		}
		return nil, nil, false
	}
	return messages, segments, true
}

// One repo's erased messages as a device holds them between reads of its erasure ref.
type mailErasedView struct {
	stateLock sync.Mutex
	// Each message a committed mail ERASE named, with its month and that erasure's id.
	messageErasureIds map[Id]Id
	messageMonths     map[Id]MailYearMonth
	// Each message a mail ERASE names that nobody here can vouch for (evs_erase_judged.go): it stays as it is.
	unchecked map[Id]*mailUncheckedMessage
	// The erasure ref's version the view read through.
	through uint64
	// Whether a read of the ref reached its head yet, which an empty ref leaves no other sign of.
	synced bool
}

// A message named by an ERASE that nobody here can vouch for.
type mailUncheckedMessage struct {
	month    MailYearMonth
	eraserId Id
	// Its key was found gone: an honest erasure destroyed it at once.
	gone bool
}

// A view that read nothing yet.
func newMailErasedView() *mailErasedView {
	return &mailErasedView{messageErasureIds: map[Id]Id{}, messageMonths: map[Id]MailYearMonth{}, unchecked: map[Id]*mailUncheckedMessage{}}
}

// Reads the erasure ref on from where the view reached, through erasures (EvsRepo.ReadErasures), and gives the
// ERASEs it had not seen, oldest first. One that nobody here can vouch for is not among them, and erases nothing.
func (self *mailErasedView) refresh(ctx context.Context, erasures func(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)) ([]*EvsErasure, error) {
	through := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.through
	}()
	read, err := erasures(ctx, through)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	fresh := []*EvsErasure{}
	// another refresh may have read on meanwhile
	held := self.through
	for _, erasure := range read {
		if erasure.Version <= held {
			continue
		}
		self.through = max(self.through, erasure.Version)
		messages, _, ok := parseMailErasureNote(erasure.Note)
		if erasure.Unchecked {
			for _, message := range messages {
				if self.unchecked[message.MessageId] == nil {
					self.unchecked[message.MessageId] = &mailUncheckedMessage{month: message.Month, eraserId: erasure.EraserSidecarId}
				}
			}
			continue
		}
		fresh = append(fresh, erasure)
		if !erasure.Completion && ok {
			for _, message := range messages {
				self.messageErasureIds[message.MessageId] = erasure.ErasureId
				self.messageMonths[message.MessageId] = message.Month
			}
		}
	}
	self.synced = true
	return fresh, nil
}

// The message as an ERASE nobody here can vouch for names it, false where none does or another ERASE took it.
func (self *mailErasedView) uncheckedMessage(messageId Id) (mailUncheckedMessage, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	message := self.unchecked[messageId]
	if _, erased := self.messageErasureIds[messageId]; erased || message == nil {
		return mailUncheckedMessage{}, false
	}
	return *message, true
}

// Whether such a message opens no more in store: gone, as after any erasure, and nothing to alarm about or to ask.
func (self *mailErasedView) uncheckedGone(ctx context.Context, store mailStore, messageId Id) (bool, error) {
	message, named := self.uncheckedMessage(messageId)
	if !named || message.gone {
		return message.gone, nil
	}
	// the version is opened whole before its size is held to the bound
	_, _, err := store.Read(ctx, MailMessagePath(message.month, messageId), 1)
	if err == nil || errors.Is(err, ErrMailStoreTooLarge) {
		return false, nil
	}
	if !mailBodyGone(err) {
		return false, err
	}
	if errors.Is(err, ErrEvsErased) {
		// a key gone stays gone; a message not there yet may still be a deposit
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.unchecked[messageId].gone = true
	}
	return true, nil
}

// Whether a read of a message failed for want of the message: its key gone, or no version there.
func mailBodyGone(err error) bool {
	return errors.Is(err, ErrEvsErased) || errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsObjectMissing) || errors.Is(err, ErrEvsSealInvalid)
}

// What the ERASEs of one device name in a mailbox that nobody here can vouch for: that device was removed, and whether
// the person signed them on it nobody can tell. The mail stays, and to erase it is an erasure of this device's own.
type MailUncheckedErasure struct {
	EraserSidecarId Id
	// The messages that still open, by month and id.
	Messages []MailUncheckedMessage
}

// One of its messages.
type MailUncheckedMessage struct {
	Month     MailYearMonth
	MessageId Id
}

// The mail in store that such ERASEs name and that still opens, one row a device, in id order.
func (self *mailErasedView) uncheckedErasures(ctx context.Context, store mailStore) ([]*MailUncheckedErasure, error) {
	messageIds := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.SortedFunc(maps.Keys(self.unchecked), Id.Cmp)
	}()
	eraserIdErasures := map[Id]*MailUncheckedErasure{}
	for _, messageId := range messageIds {
		message, named := self.uncheckedMessage(messageId)
		if !named {
			continue
		}
		if gone, err := self.uncheckedGone(ctx, store, messageId); err != nil {
			return nil, err
		} else if gone {
			continue
		}
		erasure := eraserIdErasures[message.eraserId]
		if erasure == nil {
			erasure = &MailUncheckedErasure{EraserSidecarId: message.eraserId}
			eraserIdErasures[message.eraserId] = erasure
		}
		erasure.Messages = append(erasure.Messages, MailUncheckedMessage{Month: message.month, MessageId: messageId})
	}
	return slices.SortedFunc(maps.Values(eraserIdErasures), func(a *MailUncheckedErasure, b *MailUncheckedErasure) int {
		return a.EraserSidecarId.Cmp(b.EraserSidecarId)
	}), nil
}

// The erasure ref's version the view read through.
func (self *mailErasedView) readThrough() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.through
}

// Whether the view holds every ERASE up to the erasure ref's version learned: what stands for a read of the ref while
// its holder is away. A view that never reached the ref's head holds none.
func (self *mailErasedView) holdsThrough(learned uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.synced && learned <= self.through
}

// Marks a message erased ahead of the next read: the eraser's own ERASE, as it commits.
func (self *mailErasedView) note(month MailYearMonth, messageId Id, erasureId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.messageErasureIds[messageId] = erasureId
	self.messageMonths[messageId] = month
}

// Whether a committed ERASE named the message, and that erasure's id.
func (self *mailErasedView) erased(messageId Id) (Id, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	erasureId, ok := self.messageErasureIds[messageId]
	return erasureId, ok
}

// Every erased message's id.
func (self *mailErasedView) messageIds() map[Id]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := make(map[Id]bool, len(self.messageErasureIds))
	for messageId := range self.messageErasureIds {
		ids[messageId] = true
	}
	return ids
}

// Whether the erasure ref named any mail, including in a completed erasure.
func (self *mailErasedView) hasMessages() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.messageErasureIds) != 0
}
