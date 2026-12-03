//go:build !ios_extension

// IMAP's UIDs for a mailbox's folders (RFC 9051 §2.3.1.1, D-MAIL-11; MAIL-M8-06): local and monotonic per
// folder, since evs ids are not 32-bit numbers. Each folder's state is one file in the mail component's
// sealed directory (§5.9), under imap/: its UIDVALIDITY, the next UID, and the UID each message holds there.
// A message keeps its UID while it stays in the folder; one that leaves gives its UID up for good, and comes
// back under a new one, so a UID is never reused within a UIDVALIDITY.
//
// UIDVALIDITY rises only when a folder's state is lost: a folder with no file, or one that does not decode,
// starts over above every validity this device has issued (imap/validity, which outlives a folder's file),
// and at least at the clock's second, so a store lost whole still rises past what a client cached. Every
// assignment reaches the disk before a session reports it, so a kill never hands one UID to two messages.
//
// Erasure leaves tombstones (imap/tombstones): a message purged here never takes a UID again, whatever a
// stale list still shows, since its keys are gone and a client's copy is beyond recall (§2.18).
//
// The files stream (R-EVS-14, owner decision 815; item D): a folder's is a sorted run on disk of fixed records,
// a message's repo and id and its UID, ascending by key, and the tombstones' a sorted run of key and sequence, so
// a 100,000-message folder's 3.6 MB is read and written forward a buffer at a time and never held. Assign merges
// the run with the folder's keys, walked in key order through an index of 4 bytes a key, and writes the next run
// once the merge has given every key its UID; Purge merges the tombstones' run with the purged keys the same way.
// The tombstones are held in memory only as 8-byte fingerprints, at most TombstoneMaxCount of them, a hit
// confirmed from the run. The runs replaced the JSON maps of before, which now read as lost, so each folder's
// UIDVALIDITY rose once at the change and its clients resynced it (the owner's decision on item D).
//
// Safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
)

// The files under the component's imap/ directory, and the suffix a run is written under beside the one it was
// merged from before it takes that one's place.
const (
	mailImapUidFileSuffix     = ".uids"
	mailImapValidityFileName  = "validity"
	mailImapTombstoneFileName = "tombstones"
	mailImapNextRunSuffix     = ".next"
)

// The marks that lead a folder's run and the tombstones' (format values).
var (
	mailImapUidFileMagic       = []byte("URUIDS01")
	mailImapTombstoneFileMagic = []byte("URTOMB01")
)

// A key's bytes in a run, repo then id; a folder record's, its key and its UID; a tombstone's, its key and its
// sequence (format values).
const (
	mailImapKeyByteCount       = 32
	mailImapUidRecordByteCount = mailImapKeyByteCount + 4
	mailImapTombstoneByteCount = mailImapKeyByteCount + 8
)

// A run that does not decode: cut short, out of order, past its bound, failing its seal or not of its format. The
// state it held is lost.
var errMailImapRunLost = errors.New("mail imap: a uid run that does not decode")

// One message as a folder's UIDs name it: its repo and its id, and the month its m/ file is under, which a read
// needs and the UIDs do not, since an id names one message in a repo.
type MailImapKey struct {
	RepoId Id
	Month  MailYearMonth
	Id     Id
}

// The key as a run holds it.
func (self MailImapKey) bytes() [mailImapKeyByteCount]byte {
	var key [mailImapKeyByteCount]byte
	copy(key[:16], self.RepoId[:])
	copy(key[16:], self.Id[:])
	return key
}

// A key's fingerprint, which the tombstones are held in memory by: 8 bytes of its SHA-256.
func mailImapKeyPrint(key []byte) uint64 {
	sum := sha256.Sum256(key)
	return binary.BigEndian.Uint64(sum[:8])
}

// The UIDs of every folder, read from their runs as each is asked for.
type mailImapUids struct {
	store    SidecarStore
	clock    Clock
	settings *MailImapSettings

	stateLock sync.Mutex
	// the folders this process assigned UIDs in, whose runs a purge takes its keys out of
	folders map[string]bool
	// the tombstoned keys' fingerprints, sorted, read once
	tombstonePrints []uint64
	tombstoneLoaded bool
}

// UIDs over store, the component's imap/ directory, none read yet.
func newMailImapUids(store SidecarStore, clock Clock, settings *MailImapSettings) *mailImapUids {
	return &mailImapUids{store: store, clock: clock, settings: settings, folders: map[string]bool{}}
}

// A folder's file name: a hash of its name, since a label may hold any character.
func mailImapUidFileName(folder string) string {
	sum := sha256.Sum256([]byte(folder))
	return hex.EncodeToString(sum[:16]) + mailImapUidFileSuffix
}

// A run read forward: its records of a fixed length, each key past the one before, the file held to
// UidFileMaxByteCount.
type mailImapRunReader struct {
	closer io.Closer
	reader *bufio.Reader
	record []byte
	// what is left of the bound
	left     int64
	previous [mailImapKeyByteCount]byte
	started  bool
}

// The run name holds, the header after its magic read into header: nil, with no error, where no file stands, and
// errMailImapRunLost where it is not of its format.
func (self *mailImapUids) openRun(name string, magic []byte, header []byte, recordByteCount int) (*mailImapRunReader, error) {
	file, err := self.store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	run := &mailImapRunReader{
		closer: file, reader: bufio.NewReaderSize(file, 32*1024), record: make([]byte, recordByteCount),
		left: int64(self.settings.UidFileMaxByteCount),
	}
	lead := make([]byte, len(magic)+len(header))
	if err := run.read(lead); err != nil {
		file.Close()
		return nil, err
	}
	if !bytes.Equal(lead[:len(magic)], magic) {
		file.Close()
		return nil, errMailImapRunLost
	}
	copy(header, lead[len(magic):])
	return run, nil
}

// Reads p whole, held to the bound.
func (self *mailImapRunReader) read(p []byte) error {
	self.left -= int64(len(p))
	if self.left < 0 {
		return errMailImapRunLost
	}
	_, err := io.ReadFull(self.reader, p)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, ErrSidecarStoreFailed):
		return errMailImapRunLost
	}
	return err
}

// The next record, its key its first bytes, in a buffer the next call reuses; false at the run's end.
func (self *mailImapRunReader) next() ([]byte, bool, error) {
	if _, err := self.reader.Peek(1); errors.Is(err, io.EOF) {
		return nil, false, nil
	}
	if err := self.read(self.record); err != nil {
		return nil, false, err
	}
	key := [mailImapKeyByteCount]byte(self.record[:mailImapKeyByteCount])
	if self.started && bytes.Compare(key[:], self.previous[:]) <= 0 {
		return nil, false, errMailImapRunLost
	}
	self.previous, self.started = key, true
	return self.record, true, nil
}

// Closes the file; safe on nil and to call again.
func (self *mailImapRunReader) close() {
	if self != nil && self.closer != nil {
		self.closer.Close()
		self.closer = nil
	}
}

// A new validity: above every one this device issued, and at least the clock's second.
func (self *mailImapUids) issueValidityWithLock() (uint32, error) {
	var last uint32
	if reader, err := self.store.Open(mailImapValidityFileName); err == nil {
		data, err := io.ReadAll(io.LimitReader(reader, 64))
		reader.Close()
		if err != nil && !errors.Is(err, ErrSidecarStoreFailed) {
			return 0, err
		}
		if json.Unmarshal(data, &last) != nil {
			last = 0
		}
	} else if !errors.Is(err, ErrSidecarStoreAbsent) {
		return 0, err
	}
	validity := max(last+1, uint32(min(max(self.clock.Now().Unix(), 1), int64(^uint32(0)))))
	if validity == 0 {
		validity = 1
	}
	data, err := json.Marshal(validity)
	if err != nil {
		return 0, err
	}
	if err := self.commitWithLock(mailImapValidityFileName, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}); err != nil {
		return 0, err
	}
	testHookBarrier("mail.imap.validity", "")
	return validity, nil
}

// Writes name's whole content through write, a buffer at a time, on the disk when it returns.
func (self *mailImapUids) commitWithLock(name string, write func(writer io.Writer) error) error {
	file, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer file.Close()
	buffered := bufio.NewWriterSize(file, 32*1024)
	if err := write(buffered); err != nil {
		return err
	}
	if err := buffered.Flush(); err != nil {
		return err
	}
	return file.Commit()
}

// Moves from's content to to, a buffer at a time, and removes from: a run written beside the one it was merged from
// takes its place once the old one is closed.
func (self *mailImapUids) replaceWithLock(from string, to string) error {
	reader, err := self.store.Open(from)
	if err != nil {
		return err
	}
	err = self.commitWithLock(to, func(writer io.Writer) error {
		_, err := io.Copy(writer, reader)
		return err
	})
	reader.Close()
	if err != nil {
		return err
	}
	return self.store.Remove(from)
}

// Reads the tombstones' fingerprints once: none where the run is lost, which the next purge starts over.
func (self *mailImapUids) loadTombstonesWithLock() error {
	if self.tombstoneLoaded {
		return nil
	}
	prints := []uint64{}
	_, err := self.scanTombstonesWithLock(func(record []byte) error {
		prints = append(prints, mailImapKeyPrint(record[:mailImapKeyByteCount]))
		return nil
	})
	if errors.Is(err, errMailImapRunLost) {
		prints = []uint64{}
	} else if err != nil {
		return err
	}
	slices.Sort(prints)
	self.tombstonePrints, self.tombstoneLoaded = prints, true
	return nil
}

// Visits each tombstone record in key order, answering the last sequence the run assigned: 0 and no visit where none
// stands, errMailImapRunLost where it does not decode.
func (self *mailImapUids) scanTombstonesWithLock(visit func(record []byte) error) (uint64, error) {
	header := make([]byte, 8)
	run, err := self.openRun(mailImapTombstoneFileName, mailImapTombstoneFileMagic, header, mailImapTombstoneByteCount)
	if err != nil || run == nil {
		return 0, err
	}
	defer run.close()
	for {
		record, ok, err := run.next()
		if err != nil {
			return 0, err
		}
		if !ok {
			return binary.BigEndian.Uint64(header), nil
		}
		if err := visit(record); err != nil {
			return 0, err
		}
	}
}

// Whether key is tombstoned: its fingerprint held, and the hit confirmed from the run, since a fingerprint may stand
// for another key too.
func (self *mailImapUids) tombstonedWithLock(key [mailImapKeyByteCount]byte) (bool, error) {
	if _, found := slices.BinarySearch(self.tombstonePrints, mailImapKeyPrint(key[:])); !found {
		return false, nil
	}
	errFound := errors.New("mail imap: the tombstone found")
	_, err := self.scanTombstonesWithLock(func(record []byte) error {
		if bytes.Equal(record[:mailImapKeyByteCount], key[:]) {
			return errFound
		}
		return nil
	})
	switch {
	case err == errFound:
		return true, nil
	case errors.Is(err, errMailImapRunLost):
		return false, nil
	}
	return false, err
}

// What one folder's assignment answered.
type mailImapAssignment struct {
	Validity uint32
	Next     uint32
	// each key's UID, in keys' order; 0 for a tombstoned key, which takes none
	Uids []uint32
}

// keys' indexes in key order, 4 bytes a key: how a merge walks them beside a run, a key named twice in the order it
// was named.
func mailImapKeyOrder(keys []MailImapKey) []int32 {
	order := make([]int32, len(keys))
	for index := range order {
		order[index] = int32(index)
	}
	slices.SortStableFunc(order, func(a int32, b int32) int {
		left, right := keys[a].bytes(), keys[b].bytes()
		return bytes.Compare(left[:], right[:])
	})
	return order
}

// Gives every key of the folder's present messages its UID: the one it holds, or the next for one new to
// the folder, in keys' order, which the caller makes oldest first. A key the folder held and keys leaves
// loses its UID. Tombstoned keys take none, and a key named twice takes its first naming's. The state is on
// the disk before this returns.
func (self *mailImapUids) Assign(folder string, keys []MailImapKey) (*mailImapAssignment, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadTombstonesWithLock(); err != nil {
		return nil, err
	}
	self.folders[folder] = true
	name := mailImapUidFileName(folder)
	order := mailImapKeyOrder(keys)
	for attempt := 0; ; attempt += 1 {
		assignment, lost, err := self.assignWithLock(name, keys, order)
		if err != nil || !lost {
			return assignment, err
		}
		if 0 < attempt {
			// the run just written does not read back
			return nil, errMailImapRunLost
		}
		// no run, or one that does not decode: a new validity and an empty run, and the keys again
		validity, err := self.issueValidityWithLock()
		if err != nil {
			return nil, err
		}
		if err := self.writeFolderWithLock(name, validity, 1, keys, nil, nil); err != nil {
			return nil, err
		}
	}
}

// One assignment against the folder's run as it stands, the run read once in key order beside keys: true where no
// run stands or it is lost, which the caller starts over.
func (self *mailImapUids) assignWithLock(name string, keys []MailImapKey, order []int32) (*mailImapAssignment, bool, error) {
	header := make([]byte, 8)
	run, err := self.openRun(name, mailImapUidFileMagic, header, mailImapUidRecordByteCount)
	if errors.Is(err, errMailImapRunLost) || (err == nil && run == nil) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer run.close()
	validity, next := binary.BigEndian.Uint32(header[:4]), binary.BigEndian.Uint32(header[4:])
	if validity == 0 || next == 0 {
		return nil, true, nil
	}
	uids := make([]uint32, len(keys))
	fresh := make([]bool, len(keys))
	// a key named again, by its index, and its first naming's
	again := map[int32]int32{}
	changed := false
	record, recordOk, err := run.next()
	var previous [mailImapKeyByteCount]byte
	previousIndex := int32(-1)
	for _, index := range order {
		key := keys[index].bytes()
		if 0 <= previousIndex && key == previous {
			again[index] = previousIndex
			continue
		}
		previous, previousIndex = key, index
		// the run's keys before this one have left the folder
		for err == nil && recordOk && bytes.Compare(record[:mailImapKeyByteCount], key[:]) < 0 {
			changed = true
			record, recordOk, err = run.next()
		}
		if err != nil {
			break
		}
		uid := uint32(0)
		if recordOk && bytes.Equal(record[:mailImapKeyByteCount], key[:]) {
			if uid = binary.BigEndian.Uint32(record[mailImapKeyByteCount:]); uid == 0 || next <= uid {
				err = errMailImapRunLost
				break
			}
			record, recordOk, err = run.next()
		}
		tombstoned, tombstoneErr := self.tombstonedWithLock(key)
		if tombstoneErr != nil {
			return nil, false, tombstoneErr
		}
		switch {
		case tombstoned:
			changed = changed || uid != 0
		case uid != 0:
			uids[index] = uid
		default:
			fresh[index], changed = true, true
		}
	}
	if errors.Is(err, errMailImapRunLost) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	// keys past the last one named have left the folder too
	changed = changed || recordOk
	run.close()
	for index := range keys {
		if !fresh[index] {
			continue
		}
		if next == ^uint32(0) {
			return nil, false, ErrMailImapUidsExhausted
		}
		uids[index] = next
		next += 1
	}
	for index, first := range again {
		uids[index] = uids[first]
	}
	if changed {
		testHookBarrier("mail.imap.uids.before", "")
		if err := self.writeFolderWithLock(name, validity, next, keys, order, func(index int32) uint32 {
			if _, ok := again[index]; ok {
				return 0
			}
			return uids[index]
		}); err != nil {
			return nil, false, err
		}
		testHookBarrier("mail.imap.uids.after", "")
	}
	return &mailImapAssignment{Validity: validity, Next: next, Uids: uids}, false, nil
}

// Writes the folder's run: its validity and next UID, then each key of order with the UID uid gives it, those it
// gives 0 passed over; none with nil order.
func (self *mailImapUids) writeFolderWithLock(name string, validity uint32, next uint32, keys []MailImapKey, order []int32, uid func(index int32) uint32) error {
	return self.commitWithLock(name, func(writer io.Writer) error {
		header := append(bytes.Clone(mailImapUidFileMagic), make([]byte, 8)...)
		binary.BigEndian.PutUint32(header[len(mailImapUidFileMagic):], validity)
		binary.BigEndian.PutUint32(header[len(mailImapUidFileMagic)+4:], next)
		if _, err := writer.Write(header); err != nil {
			return err
		}
		record := make([]byte, mailImapUidRecordByteCount)
		for _, index := range order {
			value := uid(index)
			if value == 0 {
				continue
			}
			key := keys[index].bytes()
			copy(record, key[:])
			binary.BigEndian.PutUint32(record[mailImapKeyByteCount:], value)
			if _, err := writer.Write(record); err != nil {
				return err
			}
		}
		return nil
	})
}

// Tombstones keys and takes them out of every folder this process assigned in: they never take a UID again. A new
// key takes the next sequence in keys' order, and the oldest go once past TombstoneMaxCount. On the disk when it
// returns.
func (self *mailImapUids) Purge(keys []MailImapKey) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadTombstonesWithLock(); err != nil {
		return err
	}
	order := mailImapKeyOrder(keys)
	// which keys the run holds already, by a first merge; a run that does not decode is a lost one, as before,
	// and the purge starts it over
	held := make([]bool, len(keys))
	lastSeq, err := self.markHeldTombstonesWithLock(keys, order, held)
	if errors.Is(err, errMailImapRunLost) {
		if err := self.store.Remove(mailImapTombstoneFileName); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return err
		}
		clear(held)
		lastSeq, err = 0, nil
	}
	if err != nil {
		return err
	}
	// each new key's sequence, in keys' order, a key named twice taking its first naming's
	seqs := make([]uint64, len(keys))
	named := map[[mailImapKeyByteCount]byte]bool{}
	for index, key := range keys {
		keyBytes := key.bytes()
		if held[index] || named[keyBytes] {
			continue
		}
		named[keyBytes] = true
		lastSeq += 1
		seqs[index] = lastSeq
	}
	// the newest TombstoneMaxCount stay
	floor := uint64(1)
	if uint64(self.settings.TombstoneMaxCount) < lastSeq {
		floor = lastSeq - uint64(self.settings.TombstoneMaxCount) + 1
	}
	prints, err := self.writeTombstonesWithLock(keys, order, seqs, lastSeq, floor)
	if err != nil {
		return err
	}
	slices.Sort(prints)
	self.tombstonePrints = prints
	for folder := range self.folders {
		if err := self.removeFromFolderWithLock(mailImapUidFileName(folder), keys, order); err != nil {
			return err
		}
	}
	return nil
}

// Marks in held each key the tombstones' run holds, merging the run with keys in key order; the run's last sequence.
func (self *mailImapUids) markHeldTombstonesWithLock(keys []MailImapKey, order []int32, held []bool) (uint64, error) {
	position := 0
	return self.scanTombstonesWithLock(func(record []byte) error {
		for position < len(order) {
			key := keys[order[position]].bytes()
			compared := bytes.Compare(key[:], record[:mailImapKeyByteCount])
			if 0 < compared {
				return nil
			}
			if compared == 0 {
				held[order[position]] = true
			}
			position += 1
		}
		return nil
	})
}

// Writes the tombstones' run beside the one it merges, then in its place: the run as it stands and the keys seqs
// gives a sequence, in key order, each key once, those under floor dropped. The fingerprints of what it wrote.
func (self *mailImapUids) writeTombstonesWithLock(keys []MailImapKey, order []int32, seqs []uint64, lastSeq uint64, floor uint64) ([]uint64, error) {
	prints := []uint64{}
	next := mailImapTombstoneFileName + mailImapNextRunSuffix
	err := self.commitWithLock(next, func(writer io.Writer) error {
		header := append(bytes.Clone(mailImapTombstoneFileMagic), make([]byte, 8)...)
		binary.BigEndian.PutUint64(header[len(mailImapTombstoneFileMagic):], lastSeq)
		if _, err := writer.Write(header); err != nil {
			return err
		}
		out := make([]byte, mailImapTombstoneByteCount)
		emit := func(key []byte, seq uint64) error {
			if seq < floor {
				return nil
			}
			copy(out, key)
			binary.BigEndian.PutUint64(out[mailImapKeyByteCount:], seq)
			prints = append(prints, mailImapKeyPrint(out[:mailImapKeyByteCount]))
			_, err := writer.Write(out)
			return err
		}
		position := 0
		// the new keys that sort before before, nil for all that are left
		newBefore := func(before []byte) error {
			for position < len(order) {
				index := order[position]
				candidate := keys[index].bytes()
				if before != nil && 0 <= bytes.Compare(candidate[:], before) {
					return nil
				}
				position += 1
				if seqs[index] != 0 {
					if err := emit(candidate[:], seqs[index]); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if _, err := self.scanTombstonesWithLock(func(record []byte) error {
			if err := newBefore(record[:mailImapKeyByteCount]); err != nil {
				return err
			}
			return emit(record[:mailImapKeyByteCount], binary.BigEndian.Uint64(record[mailImapKeyByteCount:]))
		}); err != nil {
			return err
		}
		return newBefore(nil)
	})
	if err != nil {
		self.store.Remove(next)
		return nil, err
	}
	if err := self.replaceWithLock(next, mailImapTombstoneFileName); err != nil {
		return nil, err
	}
	return prints, nil
}

// Rewrites the folder run name without keys, where it holds any of them: the next run written beside it as the old
// is read, then in its place. A lost or absent run is left to its next assignment.
func (self *mailImapUids) removeFromFolderWithLock(name string, keys []MailImapKey, order []int32) error {
	header := make([]byte, 8)
	run, err := self.openRun(name, mailImapUidFileMagic, header, mailImapUidRecordByteCount)
	if errors.Is(err, errMailImapRunLost) || (err == nil && run == nil) {
		return nil
	}
	if err != nil {
		return err
	}
	next := name + mailImapNextRunSuffix
	removed := false
	position := 0
	err = self.commitWithLock(next, func(writer io.Writer) error {
		if _, err := writer.Write(append(bytes.Clone(mailImapUidFileMagic), header...)); err != nil {
			return err
		}
		for {
			record, ok, err := run.next()
			if err != nil || !ok {
				return err
			}
			purged := false
			for position < len(order) {
				key := keys[order[position]].bytes()
				compared := bytes.Compare(key[:], record[:mailImapKeyByteCount])
				if 0 < compared {
					break
				}
				position += 1
				purged = purged || compared == 0
			}
			if purged {
				removed = true
				continue
			}
			if _, err := writer.Write(record); err != nil {
				return err
			}
		}
	})
	run.close()
	switch {
	case errors.Is(err, errMailImapRunLost):
		self.store.Remove(next)
		return nil
	case err != nil:
		self.store.Remove(next)
		return err
	case !removed:
		return self.store.Remove(next)
	}
	return self.replaceWithLock(next, name)
}

// Whether key was purged here.
func (self *mailImapUids) Tombstoned(key MailImapKey) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadTombstonesWithLock(); err != nil {
		return false, err
	}
	return self.tombstonedWithLock(key.bytes())
}
