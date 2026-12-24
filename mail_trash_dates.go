//go:build !ios_extension

// What dates a message's trash (§15.7, D-MAIL-5; DESIGN-UI B12), whose 30 days end in an erasure that cannot be taken
// back. A person can set a device's clock, a drained phone can start with a wrong one, and where the network keeps its
// own storage the same clock dates the push too, so the device's clock alone would erase a message early, or keep it
// for as long as the clock was ahead.
//
//	written  a flag op's wall is flagClock's: the server's time alone where this app has an answer of it, else the
//	         latest of the device's clock, the newest push time this device verified in the mailbox, and the server's
//	         time at the mailbox's last whole shred, kept beside the device's own. So a trash is dated no earlier than
//	         what the device knows to be past. An op still follows every op its writer read (mail_hlc.go)
//	ahead    a trash dated later than the server's time now, by its own op or by the push that carries it, was dated by
//	         a clock that ran ahead. Its 30 days count from the first look that meets it so, and mailTrashDates keeps
//	         that date once, in the mail component's sealed store, so a restart does not start them again. Each admin's
//	         device keeps its own
//	own      where the network's own devices hold its storage, no clock but theirs dated the op or the push, and one that
//	         was slow would have both say 30 days on the first day. So neither is believed there: every trash counts its
//	         days from this device's first look at it, whose clock our server confirms, and the date is kept the same way
//
// Safe for concurrent use but for mailTrashDates, which one ShredTrash holds under the repo's shred.

package sidecar

import (
	"encoding/json"
	"io"
	"maps"
	"slices"
	"sync"
	"time"
)

const (
	// The times of each repo's last whole shred, in the mail component's store.
	mailTrashFileName = "trash.json"
	// The dates this device gave a repo's trash, in the repo's own directory there.
	mailTrashDatesFileName = "dates.json"
)

const (
	// The most bytes of the kept times: a mailbox and some hundred inboxes, each an id and its two times.
	mailTrashFileMaxByteCount = 128 * 1024
	// The most kept dates of one repo, about 150 bytes each, and the bytes of their file. A trash past them is dated at
	// a later look, once others have gone.
	mailTrashDateMaxCount          = 65536
	mailTrashDatesFileMaxByteCount = 16 * 1024 * 1024
)

// A repo's last whole shred.
type mailTrashShredTime struct {
	// by the device's clock, which says when the next is due
	deviceTime time.Time
	// by our server's, zero where none is kept, which says what is past (mailFlagClock): the device's own may always be
	// slow, and it shreds all the same
	serverTime time.Time
}

// Each repo's last whole shred, as its file holds it.
type mailTrashFile struct {
	ShredTimeMillis       map[string]int64 `json:"shred_time_ms"`
	ShredServerTimeMillis map[string]int64 `json:"shred_server_time_ms"`
}

// The kept times by repo, none where the file is absent or does not read, which makes every repo due.
func (self *MailClient) trashShredTimes() map[Id]mailTrashShredTime {
	shredTimes := map[Id]mailTrashShredTime{}
	file := &mailTrashFile{}
	if !mailTrashReadFile(self.store, mailTrashFileName, mailTrashFileMaxByteCount, file) {
		return shredTimes
	}
	for text, millis := range file.ShredTimeMillis {
		if repoId, err := ParseId(text); err == nil {
			shredTime := mailTrashShredTime{deviceTime: time.UnixMilli(millis)}
			if serverMillis, ok := file.ShredServerTimeMillis[text]; ok {
				shredTime.serverTime = time.UnixMilli(serverMillis)
			}
			shredTimes[repoId] = shredTime
		}
	}
	return shredTimes
}

// Keeps shredTimes, durably.
func (self *MailClient) keepTrashShredTimes(shredTimes map[Id]mailTrashShredTime) error {
	file := &mailTrashFile{ShredTimeMillis: map[string]int64{}, ShredServerTimeMillis: map[string]int64{}}
	for repoId, shredTime := range shredTimes {
		file.ShredTimeMillis[repoId.String()] = shredTime.deviceTime.UnixMilli()
		if !shredTime.serverTime.IsZero() {
			file.ShredServerTimeMillis[repoId.String()] = shredTime.serverTime.UnixMilli()
		}
	}
	return mailTrashWriteFile(self.store, mailTrashFileName, file)
}

// Reads store's JSON file name into value, false where it is absent, past maxByteCount or does not parse.
func mailTrashReadFile(store SidecarStore, name string, maxByteCount int, value any) bool {
	reader, err := store.Open(name)
	if err != nil {
		return false
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, int64(maxByteCount)+1))
	return err == nil && len(data) <= maxByteCount && json.Unmarshal(data, value) == nil
}

// Replaces store's file name with value as JSON, durably.
func mailTrashWriteFile(store SidecarStore, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// The clock a mailbox's flag ops are dated by: the file header's written row. Its timers are the device clock's.
type mailFlagClock struct {
	Clock
	client *MailClient
	repoId Id
	// the repo's last whole shred by our server's time, read once: it only ever moves on
	shredTime func() time.Time
}

// The clock of the flags this device writes in repoId.
func (self *MailClient) flagClock(repoId Id) Clock {
	return &mailFlagClock{
		Clock: self.clock, client: self, repoId: repoId,
		shredTime: sync.OnceValue(func() time.Time { return self.trashShredTimes()[repoId].serverTime }),
	}
}

// See Clock.
func (self *mailFlagClock) Now() time.Time {
	latest := self.Clock.Now()
	binding, parts, err := self.client.bound()
	if err != nil {
		return latest
	}
	if binding.ServerTime != nil {
		if serverTime, ok := binding.ServerTime(); ok {
			return serverTime
		}
	}
	for _, known := range []time.Time{parts.pushTime(self.repoId), self.shredTime()} {
		if latest.Before(known) {
			latest = known
		}
	}
	return latest
}

// The dates this device gave a repo's trash: the file header's ahead and own rows. Of one ShredTrash, not safe for
// concurrent use.
type mailTrashDates struct {
	// nil keeps none past the call, so nothing is ever due by one
	store   SidecarStore
	dates   map[mailTrashOp]time.Time
	met     map[mailTrashOp]bool
	changed bool
}

// The kept dates as their file holds them.
type mailTrashDatesFile struct {
	Dates []*mailTrashDateRow `json:"dates"`
}

// One trash's date: the op that put the message there, and when its days began.
type mailTrashDateRow struct {
	MessageId  Id     `json:"message_id"`
	SidecarId  Id     `json:"sidecar_id"`
	Hlc        uint64 `json:"hlc"`
	TimeMillis int64  `json:"time_ms"`
}

// The dates store keeps, none where they do not read: their trash is dated again, so it goes later and never earlier.
func openMailTrashDates(store SidecarStore) *mailTrashDates {
	dates := &mailTrashDates{store: store, dates: map[mailTrashOp]time.Time{}, met: map[mailTrashOp]bool{}}
	file := &mailTrashDatesFile{}
	if store == nil || !mailTrashReadFile(store, mailTrashDatesFileName, mailTrashDatesFileMaxByteCount, file) {
		return dates
	}
	for _, row := range file.Dates {
		if row != nil {
			dates.dates[mailTrashOp{messageId: row.MessageId, writerId: row.SidecarId, hlc: row.Hlc}] = time.UnixMilli(row.TimeMillis)
		}
	}
	return dates
}

// When op's days began by the date kept for it, false for none.
func (self *mailTrashDates) kept(op mailTrashOp) (time.Time, bool) {
	date, ok := self.dates[op]
	if ok {
		self.met[op] = true
	}
	return date, ok
}

// Keeps now as when op's days began, op having no date.
func (self *mailTrashDates) start(op mailTrashOp, now time.Time) {
	if len(self.dates) < mailTrashDateMaxCount {
		self.dates[op] = now
		self.met[op] = true
		self.changed = true
	}
}

// Forgets every date of a trash this look did not meet: put back, or erased.
func (self *mailTrashDates) forgetUnmet() {
	count := len(self.dates)
	maps.DeleteFunc(self.dates, func(op mailTrashOp, _ time.Time) bool { return !self.met[op] })
	self.changed = self.changed || len(self.dates) != count
}

// Writes the dates where they changed.
func (self *mailTrashDates) keep() error {
	if !self.changed || self.store == nil {
		return nil
	}
	file := &mailTrashDatesFile{Dates: make([]*mailTrashDateRow, 0, len(self.dates))}
	for op, date := range self.dates {
		file.Dates = append(file.Dates, &mailTrashDateRow{MessageId: op.messageId, SidecarId: op.writerId, Hlc: op.hlc, TimeMillis: date.UnixMilli()})
	}
	slices.SortFunc(file.Dates, func(a, b *mailTrashDateRow) int { return mailIdCompare(a.MessageId, b.MessageId) })
	if err := mailTrashWriteFile(self.store, mailTrashDatesFileName, file); err != nil {
		return err
	}
	self.changed = false
	return nil
}
