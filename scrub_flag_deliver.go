//go:build !ios_extension && !sidecar_http

// How the flags on a Team's record reach the Team's Owners and Admins and an entry's author (DESIGN-COMPUTE §37.21; QD-2051;
// scrub_flag.go has what one says): as an ApprovalDelivery each (§8.8), the one statement a member's device seals to
// another member's, so no server learns more than that one device had something for another.
//
//	send      a notice for each device of each recipient, whole, sealed to its current ReaderKey under an info of its own
//	          (record_approval_deliver.go's fileDelivery). One is filed where what it says changed since the last, and
//	          again after ScrubSettings.TeamFlagRenewTimeout while it says anything, since a notice older than
//	          TeamFlagLifeTimeout counts for nothing. A device told nothing yet is told nothing of nothing
//	pending   while somebody has it on none of their devices. One that does not land, its ReaderKey missing, gkm or api
//	          away or the day's statements used up, is filed again after ApprovalActivateRetryWait, doubled each time up
//	          to ApprovalActivateRetryLimit
//	from      a consented, approval-capable device, the only one whose delivery a verifier takes. On another it waits:
//	          the list is shared, so another device of the person's finds the same entries and sends its own
//	received  the newest notice of each sending device, read from the log as record_approval_open.go reads an answer. The
//	          log says when another came, and the review looks again
//
// Nothing here creates, derives or unwraps a key, and nothing of a value is in reach. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The info of a notice's HPKE, apart from an answer's (approvalDeliveryInfo).
	scrubFlagDeliveryInfo = "urnetwork-sidecar-v1/redaction-flags"
	// The notes of the notices this device filed, in the core's secrets, by the device each is for.
	scrubFlagFiledPrefix = "redaction-flag/filed/"
)

// Gives every enrolled record's review its route.
func init() {
	recordSidecarFlags = func(owner *Sidecar, record *SidecarRecord) scrubFlagRoute {
		return newScrubFlagDelivery(owner, record)
	}
}

// The newest notice of one device, and where in the log it is.
type scrubFlagHeld struct {
	n      uint64
	timeMs int64
	notice *scrubFlagNotice
}

// See scrubFlagRoute.
type scrubFlagDelivery struct {
	sidecar *Sidecar
	record  *SidecarRecord
	clock   Clock
	// the list's, read at each use
	settings func() *ScrubSettings
	// where a recipient's ReaderKey is read, nil for gkm
	recipientKeys approvalDeliveryKeys
	// the network's log and this device's own ReaderKeys, nil before an identity
	source func() (Id, approvalDeliverySource, func() ([]*approvalDeliveryKey, error))
	retry  sidecarRetryLoop

	// one telling at a time, so the last one told is of the last look
	tellLock sync.Mutex

	stateLock sync.Mutex
	// what every device is to have been told, by device, of the Team's record logId, and who hears whether some is not
	logId   Id
	notices map[Id]*scrubFlagTold
	pending func(waits bool)
	// since when, and until when, nothing of it is owed; zero while something is
	settledAt    time.Time
	settledUntil time.Time
	// the wait before the next round, zero while nothing is owed, and what ends it
	wait     time.Duration
	stopWake func() bool

	receivedLock sync.Mutex
	// how far the log was read whole, and the deliveries past it that were opened or dropped, by position
	read  uint64
	taken map[uint64]bool
	// by the device that sent it
	signerIdHeld map[Id]*scrubFlagHeld
	// no read before this after one that failed
	readAgainAt time.Time
	// the log whose entries wake the review, and what ends that
	followed *ConfigClient
	unfollow func()
}

var _ scrubFlagRoute = (*scrubFlagDelivery)(nil)

// The route of record's review on owner.
func newScrubFlagDelivery(owner *Sidecar, record *SidecarRecord) *scrubFlagDelivery {
	var deliveries *sidecarApprovalDeliveries
	return &scrubFlagDelivery{
		sidecar: owner, record: record, clock: owner.clock,
		settings: func() *ScrubSettings {
			if list := owner.activeRedactions(); list != nil {
				return list.Settings()
			}
			return DefaultScrubSettings()
		},
		source: func() (Id, approvalDeliverySource, func() ([]*approvalDeliveryKey, error)) {
			if deliveries == nil {
				deliveries, _ = owner.approvalDeliveries().(*sidecarApprovalDeliveries)
			}
			if deliveries == nil {
				return Id{}, nil, nil
			}
			return deliveries.sidecarId, deliveries.source(), deliveries.keys
		},
		taken: map[uint64]bool{}, signerIdHeld: map[Id]*scrubFlagHeld{},
	}
}

// See scrubFlagRoute.
func (self *scrubFlagDelivery) send(logId Id, notices map[Id]*scrubFlagTold, pending func(waits bool)) {
	same, stands := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		now := self.clock.Now()
		same := self.logId == logId && maps.EqualFunc(self.notices, notices, func(a *scrubFlagTold, b *scrubFlagTold) bool {
			return a.memberId == b.memberId && bytes.Equal(a.text, b.text)
		})
		self.logId, self.notices, self.pending = logId, maps.Clone(notices), pending
		return same, same && now.Before(self.settledUntil) && !now.Before(self.settledAt)
	}()
	if stands {
		// the record's pass comes by every few seconds, and nothing is owed until then
		pending(false)
		return
	}
	if self.tell() && !(same && self.waits()) {
		self.start()
	}
}

// Whether a round is set already, or runs.
func (self *scrubFlagDelivery) waits() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopWake != nil
}

// Says whether somebody is still to be told, and answers whether a notice is owed to any device.
func (self *scrubFlagDelivery) tell() bool {
	self.tellLock.Lock()
	defer self.tellLock.Unlock()
	look, err := self.look(false)
	owes := err != nil || len(look.owed) != 0
	pending := func() func(waits bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.settledAt, self.settledUntil = self.clock.Now(), time.Time{}
		if !owes {
			self.settledUntil = look.renewAt
		}
		return self.pending
	}()
	if pending != nil {
		pending(err != nil || look.untold)
	}
	return owes
}

// How the notices stand (look).
type scrubFlagLook struct {
	// those not delivered yet, by their devices' ids
	owed []*sealedDelivery
	// when the first that is delivered has to be sent again
	renewAt time.Time
	// whether somebody with an entry to be told of has it on none of their devices
	untold bool
}

// Reads how the notices stand by the notes of what was filed (the file header's send row). A device that has what it is
// to have loses the notes of what it had before, so what it hears next is judged by the last alone. files is a round's
// look, which marks the notes of what it is about to file again.
func (self *scrubFlagDelivery) look(files bool) (*scrubFlagLook, error) {
	logId, notices := func() (Id, map[Id]*scrubFlagTold) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.logId, self.notices
	}()
	secrets := self.sidecar.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	settings := self.settings()
	now := self.clock.Now()
	// how much of its life a notice still has when it is sent again
	left := settings.TeamFlagLifeTimeout - settings.TeamFlagRenewTimeout
	look := &scrubFlagLook{owed: []*sealedDelivery{}, renewAt: now.Add(settings.TeamFlagRenewTimeout)}
	// by the member to be told of an entry, whether a device of theirs has it
	told := map[Id]bool{}
	for _, deviceId := range slices.SortedFunc(maps.Keys(notices), Id.Cmp) {
		text, memberId := notices[deviceId].text, notices[deviceId].memberId
		notice, err := parseScrubFlagNotice(text, settings.TeamFlagEntryCount)
		if err != nil {
			return nil, err
		}
		empty := len(notice.Entries) == 0
		name := approvalDeliveryNoteName(scrubFlagFiledPrefix, deviceId, text)
		filed, err := secrets.List(scrubFlagFiledPrefix + hex.EncodeToString(deviceId.Bytes()) + "/")
		if err != nil {
			return nil, err
		}
		if empty && len(filed) == 0 {
			continue
		}
		if _, ok := told[memberId]; !ok && !empty {
			told[memberId] = false
		}
		note := readApprovalDeliveryNote(secrets, name)
		// something else was filed after it, so the device was told that last, or will be
		superseded := note != nil && slices.ContainsFunc(filed, func(other string) bool {
			later := readApprovalDeliveryNote(secrets, other)
			return other != name && later != nil && note.notAfterMs < later.notAfterMs
		})
		if note != nil && note.done && !superseded {
			dueAt := time.UnixMilli(note.notAfterMs).Add(-left)
			if empty || now.Before(dueAt) {
				for _, before := range filed {
					if before != name {
						if err := secrets.Delete(before); err != nil {
							return nil, err
						}
					}
				}
				if !empty {
					told[memberId] = true
					if dueAt.Before(look.renewAt) {
						look.renewAt = dueAt
					}
				}
				continue
			}
		}
		if !empty && note != nil && !superseded && (note.done || note.statementId == [sha256.Size]byte{}) {
			// the device has it still, and is to have it for longer
			told[memberId] = true
		}
		if files && note != nil && note.done {
			// it landed once and has to again: a note of nothing filed says so
			if err := writeApprovalDeliveryNote(secrets, name, &approvalDeliveryNote{notAfterMs: note.notAfterMs}); err != nil {
				return nil, err
			}
		}
		look.owed = append(look.owed, &sealedDelivery{
			requesterId: deviceId, logId: logId, info: scrubFlagDeliveryInfo, text: text,
			notePrefix: scrubFlagFiledPrefix, noteName: name, notAfterMs: now.Add(settings.TeamFlagLifeTimeout).UnixMilli(),
		})
	}
	for _, has := range told {
		look.untold = look.untold || !has
	}
	return look, nil
}

// Whether this device may sign a delivery at all (acl_statement_delivery.go's signer row).
func (self *scrubFlagDelivery) signs() bool {
	authority := self.sidecar.authority()
	if authority == nil {
		return false
	}
	own, ok := self.sidecar.approvalCapableAdmission(authority)
	return ok && self.sidecar.consentedFor(authority, own.MemberId)
}

// Has a round run, a poll interval from now.
func (self *scrubFlagDelivery) start() {
	self.retry.start(self.sidecar, self.sidecar.settings.Mcp.ApprovalPollInterval, self.round)
}

// One round: files each notice that is owed, says what is left, and has the next run after the wait where some is.
func (self *scrubFlagDelivery) round(ctx context.Context) (bool, error) {
	look, err := self.look(true)
	if errors.Is(err, ErrSidecarNoIdentity) {
		return false, err
	}
	if err != nil {
		self.sidecar.log.Warningf("[redact]the notices of the Team's record: %s", err)
		look = &scrubFlagLook{}
	}
	if !self.signs() {
		look.owed = nil
	}
	for _, delivery := range look.owed {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := self.sidecar.fileDelivery(ctx, self.recipientKeys, delivery); err != nil && !errors.Is(err, errApprovalDeliveryPending) {
			self.sidecar.log.Warningf("[redact]a notice of the Team's record is not delivered yet to %s: %s", delivery.requesterId, err)
		}
	}
	self.again(self.tell())
	return false, nil
}

// Has a round run once the wait is over, twice as long as the one before, where something is owed.
func (self *scrubFlagDelivery) again(owed bool) {
	settings := self.sidecar.settings.Mcp
	stopBefore := func() func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		stopBefore := self.stopWake
		self.stopWake = nil
		if !owed {
			self.wait = 0
			return stopBefore
		}
		self.wait = max(settings.ApprovalActivateRetryWait, min(2*self.wait, settings.ApprovalActivateRetryLimit))
		self.stopWake = ClockAfterFuncAt(self.clock, self.clock.Now().Add(self.wait), self.start)
		return stopBefore
	}()
	if stopBefore != nil {
		stopBefore()
	}
}

// See scrubFlagRoute.
func (self *scrubFlagDelivery) received(ctx context.Context) []*scrubFlagReceived {
	self.receivedLock.Lock()
	defer self.receivedLock.Unlock()
	if now := self.clock.Now(); !now.Before(self.readAgainAt) {
		self.readAgainAt = time.Time{}
		if err := self.readWithLock(ctx); err != nil {
			// a locked keychain, or a head that is away: what was read stands, and the rest comes at a later look
			self.readAgainAt = now.Add(self.sidecar.settings.Mcp.ApprovalActivateRetryWait)
			ClockAfterFuncAtAsync(self.clock, self.readAgainAt, self.record.writer.signal)
			if self.sidecar.log.V(1).Enabled() {
				self.sidecar.log.Infof("[redact]the notices of the Team's record: %s", err)
			}
		}
	}
	received := []*scrubFlagReceived{}
	for _, signerId := range slices.SortedFunc(maps.Keys(self.signerIdHeld), Id.Cmp) {
		if held := self.signerIdHeld[signerId]; len(held.notice.Entries) != 0 {
			received = append(received, &scrubFlagReceived{signerId: signerId, notice: held.notice})
		}
	}
	return received
}

// Opens what the log carries for this device past the last look, and forgets what is past its life.
func (self *scrubFlagDelivery) readWithLock(ctx context.Context) error {
	sidecarId, source, keysOf := self.source()
	if source == nil {
		return nil
	}
	if client, ok := source.(*ConfigClient); ok {
		self.followWithLock(client, sidecarId)
	}
	settings := self.settings()
	oldestMs := self.clock.Now().Add(-settings.TeamFlagLifeTimeout).UnixMilli()
	maps.DeleteFunc(self.signerIdHeld, func(_ Id, held *scrubFlagHeld) bool { return held.timeMs < oldestMs })
	deliveries, through, err := source.approvalDeliveries(ctx, sidecarId, self.read)
	var keys []*approvalDeliveryKey
	for _, delivery := range deliveries {
		if self.taken[delivery.n] {
			continue
		}
		if delivery.timeMs < oldestMs {
			self.taken[delivery.n] = true
			continue
		}
		if keys == nil {
			owned, keysErr := keysOf()
			if keysErr != nil {
				// a locked keychain: the log is read again from here once it opens
				return errors.Join(err, keysErr)
			}
			keys = owned
		}
		text, openErr := openDelivery(scrubFlagDeliveryInfo, delivery, sidecarId, keys)
		if openErr != nil && !errors.Is(openErr, errApprovalDeliveryUnopened) {
			return errors.Join(err, openErr)
		}
		self.taken[delivery.n] = true
		if openErr != nil {
			// an answer to an approval (record_approval_open.go), or nothing this device can open
			continue
		}
		notice, parseErr := parseScrubFlagNotice(text, settings.TeamFlagEntryCount)
		if parseErr != nil {
			err = errors.Join(err, parseErr)
			continue
		}
		if held := self.signerIdHeld[delivery.signerId]; held == nil || held.n < delivery.n {
			self.signerIdHeld[delivery.signerId] = &scrubFlagHeld{n: delivery.n, timeMs: delivery.timeMs, notice: notice}
		}
	}
	self.read = max(self.read, through)
	maps.DeleteFunc(self.taken, func(n uint64, _ bool) bool { return n <= self.read })
	return err
}

// Has client's log wake the record's pass, and with it the review, at each delivery to this device.
func (self *scrubFlagDelivery) followWithLock(client *ConfigClient, sidecarId Id) {
	if self.followed == client {
		return
	}
	if self.unfollow != nil {
		self.unfollow()
	}
	self.followed = client
	self.unfollow = client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		delivery := &protocol.ApprovalDelivery{}
		if entry.Applied && entry.Signed.GetType() == uint32(bridge.SignedType_SIGNED_APPROVAL_DELIVERY) &&
			proto.Unmarshal(entry.Signed.GetBody(), delivery) == nil && bytes.Equal(delivery.GetRequesterSidecarId(), sidecarId.Bytes()) {
			self.record.writer.signal()
		}
	})
}
