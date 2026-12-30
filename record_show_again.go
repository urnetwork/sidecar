//go:build !ios_extension && !sidecar_http

// A person's "Show them again" (RECORD.md section 8; DESIGN-UI.md D-UI-102): what the erasures of removed devices that
// nobody here can vouch for hide in a log, and the act that brings it back. The other answer, "Keep them erased", is the
// ordinary erasure of the same entries (record_erase.go). How readers take the answer is in record_hidden_answer.go.
//
//	list    HiddenTexts: one row for each such device, with the texts it hides and a digest of just those
//	who     a person, confirmed on /dev/tty or in an app's UI, on a device that approves and writes its own stream of the
//	        log: in a vault one of its owner's, elsewhere a log admin's. An Owner's or Admin's device files its own
//	        RepoAdmin{add} in the Team record with the first such act, as with the first erasure. No MCP tool reaches it,
//	        and a caller with a harness process among its ancestors is refused
//	what    shown_again entries that name the device and those of the asked entries it hides now. Where the digest is of
//	        another set than is hidden now, nothing is written: the person saw something else
//	after   the entry is journaled when ShowAgain returns and leaves as every entry does. With evs in reach the texts are
//	        back at once, here; on another device at its next sync
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The request names no device.
	ErrRecordShowAgainInvalid = errors.New("record show again: invalid request")
	// The act is a person's: it takes a confirmed command, with no harness process among its ancestors.
	ErrRecordShowAgainUnconfirmed = errors.New("record show again: not confirmed by a person")
	// No reader would take this device's word: it approves nothing, or doesn't write its own stream of the log.
	ErrRecordShowAgainDevice = errors.New("record show again: not from this device")
	// The device hides none of the entries now.
	ErrRecordShowAgainNothing = errors.New("record show again: that device hides none of these")
	// What it hides isn't what the person was shown.
	ErrRecordShowAgainChanged = errors.New("record show again: what that device hides has changed")
)

// What the erasures of one removed device hide in a log.
type RecordHiddenDevice struct {
	EraserSidecarId Id `json:"eraser_sidecar_id"`
	// The hidden entries, in id order, and the runs they are of.
	EntryIds []Id `json:"entry_ids"`
	RunCount int  `json:"run_count"`
	// A digest of the log, the device and the entries: ShowAgain takes it, so that it shows what the person saw.
	Review string `json:"review"`
}

// What is hidden in one log.
type RecordHiddenList struct {
	LogId Id `json:"log_id"`
	// In id order.
	Devices []*RecordHiddenDevice `json:"devices"`
	// This device may show them again.
	CanShow bool `json:"can_show"`
}

// Which texts a person has shown again.
type RecordShowAgainArgs struct {
	// nil for the vault of this device's member.
	LogId           *Id
	EraserSidecarId Id
	// Of what the device hides, these alone, a message with its parts; all of it where empty.
	EntryIds []Id
	// RecordHiddenDevice.Review of a list of the same EntryIds; "" doesn't compare.
	Review string
	// A person confirmed the act on /dev/tty or in an app's UI (§5.8).
	Confirmed bool
	// The caller has a harness process among its ancestors, or its ancestry can't be read.
	HarnessAncestor bool
	// As RecordEraseArgs.Statements.
	Statements EvsFileStatementFunction
}

// What came of it.
type RecordShownAgain struct {
	LogId           Id   `json:"log_id"`
	EraserSidecarId Id   `json:"eraser_sidecar_id"`
	EntryIds        []Id `json:"entry_ids"`
	// The answer waits on this device to be sent, and some of the texts stay hidden until it is.
	Waiting bool `json:"waiting,omitempty"`
}

// The digest of what a device hides.
func recordHiddenReview(logId Id, eraserId Id, entryIds []Id) string {
	hash := sha256.New()
	hash.Write([]byte("sidecar-hidden-texts-v1"))
	hash.Write(logId.Bytes())
	hash.Write(eraserId.Bytes())
	for _, entryId := range entryIds {
		hash.Write(entryId.Bytes())
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// What each device hides in the log as last read, of entryIds alone unless empty.
func (self *RecordReader) hiddenDevices(logId Id, entryIds []Id) []*RecordHiddenDevice {
	asked := map[Id]bool{}
	for _, entryId := range entryIds {
		asked[entryId] = true
	}
	entryRunIds := func() map[Id]string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entryRunIds := map[Id]string{}
		log := self.logs[logId]
		if log == nil || log.hidden == nil {
			return entryRunIds
		}
		for _, entry := range log.shownWithLock() {
			if entry.State == RecordEntryHidden {
				entryRunIds[entry.EntryId] = string(entry.Header.Header.GetRunId())
			}
		}
		return entryRunIds
	}()
	devices := []*RecordHiddenDevice{}
	for _, count := range self.HiddenCounts(logId) {
		device := &RecordHiddenDevice{EraserSidecarId: count.EraserSidecarId}
		runIds := map[string]bool{}
		for _, entryId := range count.EntryIds {
			runId, hidden := entryRunIds[entryId]
			if !hidden || len(asked) != 0 && !asked[entryId] {
				continue
			}
			device.EntryIds = append(device.EntryIds, entryId)
			if runId != "" {
				runIds[runId] = true
			}
		}
		if len(device.EntryIds) == 0 {
			continue
		}
		slices.SortFunc(device.EntryIds, Id.Cmp)
		device.EntryIds = slices.Compact(device.EntryIds)
		device.RunCount = len(runIds)
		device.Review = recordHiddenReview(logId, device.EraserSidecarId, device.EntryIds)
		devices = append(devices, device)
	}
	return devices
}

// The log an act on hidden texts is in: logId, or the vault of this device's member.
func (self *SidecarRecord) hiddenLog(logId *Id) (Id, error) {
	return self.sessionPruneLog(&SessionPruneSpec{LogId: logId})
}

// Reads the log to its heads and lists what the erasures of removed devices hide there: of entryIds alone unless empty,
// a message with its parts.
// logId is nil for the vault of this device's member.
func (self *SidecarRecord) HiddenTexts(ctx context.Context, logId *Id, entryIds []Id) (*RecordHiddenList, error) {
	hiddenLogId, err := self.hiddenLog(logId)
	if err != nil {
		return nil, err
	}
	if err := self.reader.Sync(ctx, hiddenLogId); err != nil {
		return nil, err
	}
	askedIds, err := self.withHiddenBlobs(ctx, hiddenLogId, entryIds)
	if err != nil {
		return nil, err
	}
	return &RecordHiddenList{
		LogId: hiddenLogId, Devices: self.reader.hiddenDevices(hiddenLogId, askedIds),
		CanShow: self.canShowAgain(self.writer.auth(), hiddenLogId),
	}, nil
}

// entryIds with the blobs of each hidden message among them, none for none.
func (self *SidecarRecord) withHiddenBlobs(ctx context.Context, logId Id, entryIds []Id) ([]Id, error) {
	blobIds, err := self.reader.hiddenSessionBlobs(ctx, logId, entryIds)
	return append(slices.Clone(entryIds), blobIds...), err
}

// Whether a person's word from this device shows texts of the log again, now or once it is the log's admin by a row.
func (self *SidecarRecord) canShowAgain(auth RecordAuthView, logId Id) bool {
	return recordShowsAgain(auth, logId, self.writer.sidecarId) ||
		recordIsTeamLog(auth, logId) && recordPersonAnswers(auth, logId, self.writer.sidecarId)
}

// Shows again the texts that a removed device's erasures hide (the file header). A person's confirmed act alone.
func (self *SidecarRecord) ShowAgain(ctx context.Context, args *RecordShowAgainArgs) (*RecordShownAgain, error) {
	if args == nil || args.EraserSidecarId == (Id{}) {
		return nil, fmt.Errorf("%w: it names the device whose erasures it answers", ErrRecordShowAgainInvalid)
	}
	if !args.Confirmed || args.HarnessAncestor {
		return nil, ErrRecordShowAgainUnconfirmed
	}
	logId, err := self.hiddenLog(args.LogId)
	if err != nil {
		return nil, err
	}
	self.eraseLock.Lock()
	defer self.eraseLock.Unlock()
	if err := self.joinShowAgain(ctx, args, logId); err != nil {
		return nil, err
	}
	if err := self.reader.Sync(ctx, logId); err != nil {
		return nil, err
	}
	askedIds, err := self.withHiddenBlobs(ctx, logId, args.EntryIds)
	if err != nil {
		return nil, err
	}
	devices := self.reader.hiddenDevices(logId, askedIds)
	index := slices.IndexFunc(devices, func(device *RecordHiddenDevice) bool { return device.EraserSidecarId == args.EraserSidecarId })
	if index < 0 {
		return nil, ErrRecordShowAgainNothing
	}
	device := devices[index]
	if args.Review != "" && args.Review != device.Review {
		return nil, ErrRecordShowAgainChanged
	}
	for entryIds := range slices.Chunk(device.EntryIds, DefaultRecordBodySettings().ErasureEntryCount) {
		body := &protocol.ShownAgainBody{EraserSidecarId: args.EraserSidecarId.Bytes()}
		for _, entryId := range entryIds {
			body.EntryIds = append(body.EntryIds, entryId.Bytes())
		}
		if _, err := self.writer.Append(&RecordDraft{Kind: RecordKindShownAgain, Source: RecordSourceApprover, NoSession: true, Body: body, LogId: &logId}); err != nil {
			return nil, err
		}
	}
	shown := &RecordShownAgain{LogId: logId, EraserSidecarId: args.EraserSidecarId, EntryIds: device.EntryIds}
	// the answer stands from here: one that can't be sent now, or read again, shows the texts once it is
	err = self.writer.Flush(ctx)
	if syncErr := self.reader.Sync(ctx, logId); err == nil {
		err = syncErr
	}
	if err != nil {
		self.reader.log.Warningf("[record]the answer that shows %d texts of log %s again: %s", len(device.EntryIds), logId, err)
	}
	shown.Waiting = slices.ContainsFunc(self.reader.hiddenDevices(logId, device.EntryIds), func(device *RecordHiddenDevice) bool {
		return device.EraserSidecarId == args.EraserSidecarId
	})
	return shown, nil
}

// Has this device's word count in the log, or answers ErrRecordShowAgainDevice: an Owner's or Admin's device that
// administers the Team record by its role alone files its own admin row first, as for an erasure (joinAdmins).
func (self *SidecarRecord) joinShowAgain(ctx context.Context, args *RecordShowAgainArgs, logId Id) error {
	auth := self.writer.auth()
	if _, unread := auth.(RecordAuthUnavailable); unread {
		return ErrRecordLogUnread
	}
	if recordShowsAgain(auth, logId, self.writer.sidecarId) {
		return nil
	}
	if !self.canShowAgain(auth, logId) {
		return fmt.Errorf("%w: log %s", ErrRecordShowAgainDevice, logId)
	}
	err := self.Eraser().joinAdmins(ctx, &RecordEraseArgs{
		LogId: logId, Reason: RecordErasureReasonPerson, Confirmed: args.Confirmed, HarnessAncestor: args.HarnessAncestor, Statements: args.Statements,
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRecordShowAgainDevice, err)
	}
	if !recordShowsAgain(self.writer.auth(), logId, self.writer.sidecarId) {
		return fmt.Errorf("%w: log %s", ErrRecordShowAgainDevice, logId)
	}
	return nil
}
