//go:build !ios_extension

// A private Sync of a writer's stream uses two scratch files. The first keeps checked path and
// entry bytes plus new slot IDs until the last BASE is known. The second stores surviving entry
// files, body listings and push metadata. It never holds a plaintext slot row. Readers borrow
// sections of this file after the producer has checked the entire stream and its endpoint.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One owner. Sizes used to allocate during replay cannot exceed a size observed on input.
type recordInitialReplay struct {
	scratch *evsLogScratchStore
	checked *BlobWriter
	saved   *Blob
	reader  *BlobReader
	written uint64
	left    uint64
	largest uint64
	slots   uint64
	output  *BlobWriter
	sealed  *Blob
	pending bool
	count   uint64
}

// The store is narrowed to its scratch twin before wrapping Remove. No chunk stays in the budget.
func newRecordInitialReplay(store SidecarStore) *recordInitialReplay {
	scratch := &evsLogScratchStore{SidecarStore: blobStoreOf(store)}
	budget := NewBlobBudget(0)
	return &recordInitialReplay{
		scratch: scratch,
		checked: NewBlobWriter(scratch, budget),
		output:  NewBlobWriter(scratch, budget),
	}
}

// Keep the primary error unchanged when cleanup succeeds.
func recordInitialCloseError(err error, closeErr error) error {
	if closeErr == nil {
		return err
	}
	if err == nil {
		return closeErr
	}
	return errors.Join(err, closeErr)
}

// Release the first transcript before the first loan. A failed close still attempted every chunk.
func (self *recordInitialReplay) dropChecked() error {
	if self.reader != nil {
		self.reader.Close()
		self.reader = nil
	}
	self.checked.Abort()
	if self.saved != nil {
		saved := self.saved
		self.saved = nil
		return saved.Close()
	}
	return nil
}

// Abort also attempts removal on a failed final commit. Its API reports no removal errors.
func (self *recordInitialReplay) close() error {
	err := self.dropChecked()
	self.output.Abort()
	if self.sealed != nil {
		err = recordInitialCloseError(err, self.sealed.Close())
	}
	if self.scratch.removeFailed && err == nil {
		return ErrSidecarStoreFailed
	}
	return err
}

// After directory replay only writes and candidate slot IDs are needed. Keep candidates in their
// original order. Even removed and erased files contribute to the set of named slots on pass two.
func (self *recordInitialReplay) keep(ctx context.Context, version uint64, payload *EvsCheckedPayload) error {
	header := [3]uint64{version}
	for _, object := range payload.NewObjects {
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT {
			header[1]++
		}
	}
	for _, change := range payload.Changes {
		if change.WritesEntry() {
			header[2]++
		}
	}
	self.slots = max(self.slots, header[1])
	if err := binary.Write(self.checked, binary.BigEndian, header); err != nil {
		return err
	}
	for _, object := range payload.NewObjects {
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT {
			id := recordIdOf(object.Id)
			if _, err := self.checked.Write(id[:]); err != nil {
				return err
			}
		}
	}
	for _, change := range payload.Changes {
		if !change.WritesEntry() {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		size := uint64(len(change.EntryVersion))
		self.largest = max(self.largest, size)
		fields := [2]uint64{uint64(len(change.TokenPath)), size}
		if err := binary.Write(self.checked, binary.BigEndian, fields); err != nil {
			return err
		}
		if _, err := self.checked.Write(change.TokenPath.Bytes()); err != nil {
			return err
		}
		if _, err := self.checked.Write(change.EntryVersion); err != nil {
			return err
		}
	}
	self.written++
	return nil
}

// No second network read of the payload or its slot candidates.
func (self *recordInitialReplay) rewind() error {
	var err error
	self.saved, err = self.checked.Blob()
	if err != nil {
		return err
	}
	self.reader = self.saved.Reader()
	return nil
}

// Scratch corruption is a local failure. Never reinterpret it as a remote refusal.
func recordInitialRead(reader *BlobReader, field any) error {
	if err := binary.Read(reader, binary.BigEndian, field); err != nil {
		return fmt.Errorf("%w: reading record replay: %w", ErrSidecarStoreFailed, err)
	}
	return nil
}

// Rebuild just the slot candidates on this push. The file loop consumes the following rows.
func (self *recordInitialReplay) next(ctx context.Context, version uint64) (*EvsCheckedPayload, error) {
	var header [3]uint64
	if self.left != 0 || self.written == 0 {
		return nil, ErrSidecarStoreFailed
	}
	if err := recordInitialRead(self.reader, &header); err != nil {
		return nil, err
	}
	if header[0] != version || self.slots < header[1] {
		return nil, ErrSidecarStoreFailed
	}
	payload := &EvsCheckedPayload{}
	for range header[1] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var id Id
		if err := recordInitialRead(self.reader, &id); err != nil {
			return nil, err
		}
		payload.NewObjects = append(payload.NewObjects, &EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT, Id: id[:]})
	}
	self.written--
	self.left = header[2]
	return payload, nil
}

// Once a push is checked its file loop uses only TokenPath and EntryVersion. The existing
// reader, writer and public collector keep their in-memory change representation.
func (self *recordInitialReplay) writes(ctx context.Context, payload *EvsCheckedPayload) func(func(*EvsCheckedChange, error) bool) {
	return func(yield func(*EvsCheckedChange, error) bool) {
		if self == nil {
			for _, change := range payload.Changes {
				if change.WritesEntry() && !yield(change, nil) {
					return
				}
			}
			return
		}
		for self.left != 0 {
			if err := ctx.Err(); err != nil {
				yield(nil, err)
				return
			}
			var fields [2]uint64
			if err := recordInitialRead(self.reader, &fields); err != nil {
				yield(nil, err)
				return
			}
			if EvsTokenPathMaxLength < fields[0] || self.largest < fields[1] {
				yield(nil, ErrSidecarStoreFailed)
				return
			}
			path := make(EvsTokenPath, fields[0])
			for i := range path {
				if err := recordInitialRead(self.reader, &path[i]); err != nil {
					yield(nil, err)
					return
				}
			}
			data := make([]byte, fields[1])
			if _, err := io.ReadFull(self.reader, data); err != nil {
				yield(nil, fmt.Errorf("%w: record replay entry: %w", ErrSidecarStoreFailed, err))
				return
			}
			self.left--
			if !yield(&EvsCheckedChange{TokenPath: path, EntryVersion: data}, nil) {
				return
			}
		}
	}
}

// Each item has a tag, its counter and its length or padded size. The push ends only after all
// its surviving files and listings. The chain widths follow EvsStatement.checkShape.
const (
	recordInitialEntry byte = iota + 1
	recordInitialBody
	recordInitialEnd
)

// One item's frame in an initial push: its tag (recordInitialEntry, recordInitialBody or recordInitialEnd), its
// counter, and its length or padded size.
type recordInitialItem struct {
	Kind    byte
	Counter uint64
	Size    uint64
}

// The row that ends an initial push: the version, push id, time and chain it commits, the auth pin's version and chain,
// and the key slot.
type recordInitialEndRow struct {
	Version     uint64
	PushId      Id
	TimeMillis  int64
	Chain       [sha256.Size]byte
	AuthVersion uint64
	AuthChain   [sha256.Size]byte
	SlotId      Id
}

// Observe cancellation inside a long entry as well as between items.
type recordInitialInput struct {
	ctx    context.Context
	reader *BlobReader
}

// Reads from the blob, failing with the context's error once it ends.
func (self *recordInitialInput) Read(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(p)
}

// Take ownership even when the header or first byte cannot be written.
func (self *recordInitialReplay) entry(ctx context.Context, counter uint64, blob *Blob) (err error) {
	defer func() { err = recordInitialCloseError(err, blob.Close()) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	item := recordInitialItem{Kind: recordInitialEntry, Counter: counter, Size: uint64(blob.Size())}
	if err := binary.Write(self.output, binary.BigEndian, item); err != nil {
		return err
	}
	reader := blob.Reader()
	defer reader.Close()
	n, err := self.output.ReadFrom(&recordInitialInput{ctx: ctx, reader: reader})
	if err != nil {
		return err
	}
	if n != blob.Size() {
		return ErrSidecarStoreFailed
	}
	self.pending = true
	return nil
}

// List a body without reading it.
func (self *recordInitialReplay) body(counter uint64, padded uint64) error {
	self.pending = true
	return binary.Write(self.output, binary.BigEndian, recordInitialItem{Kind: recordInitialBody, Counter: counter, Size: padded})
}

// Omit a push that has no surviving entry or body file.
func (self *recordInitialReplay) end(version *RecordStreamVersion) error {
	if !self.pending {
		return nil
	}
	if len(version.Chain) != sha256.Size || version.AuthPin == nil || len(version.AuthPin.GetChain()) != sha256.Size {
		return ErrSidecarStoreFailed
	}
	row := recordInitialEndRow{
		Version: version.Version, PushId: version.PushId, TimeMillis: version.TimeMillis, SlotId: version.SlotId,
		Chain: [sha256.Size]byte(version.Chain), AuthVersion: version.AuthPin.GetVersion(), AuthChain: [sha256.Size]byte(version.AuthPin.GetChain()),
	}
	if _, err := self.output.Write([]byte{recordInitialEnd}); err != nil {
		return err
	}
	if err := binary.Write(self.output, binary.BigEndian, row); err != nil {
		return err
	}
	self.pending = false
	self.count++
	return nil
}

// Read back the entire output, including the files, without lending any version. The producer's
// final endpoint check follows this pass. The borrower can still encounter a later local I/O fault.
func (self *recordInitialReplay) seal(ctx context.Context) error {
	at, err := self.reader.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if self.pending || self.written != 0 || self.left != 0 || at != self.saved.Size() {
		return ErrSidecarStoreFailed
	}
	if err := self.dropChecked(); err != nil {
		return err
	}
	self.sealed, err = self.output.Blob()
	if err != nil {
		return err
	}
	_, err = self.walk(ctx, nil)
	return err
}

// Only a locator into sealed survives the read of a file's frame.
type recordInitialLocation struct {
	counter uint64
	content BlobSource
}

// A nil visit checks the complete file. During delivery one push's locators suffice to restore
// counter order, even when the token order was different. Body listings retain their own order.
func (self *recordInitialReplay) walk(ctx context.Context, visit func(*RecordStreamVersion, []BlobSource) (bool, error)) (bool, error) {
	if self.sealed == nil {
		return false, ErrSidecarStoreFailed
	}
	reader := self.sealed.Reader()
	defer reader.Close()
	var previous uint64
	for range self.count {
		version := &RecordStreamVersion{}
		var files []recordInitialLocation
		pending := false
		for {
			// Once lent, local reads and the consumer retain their original error precedence.
			if visit == nil {
				if err := ctx.Err(); err != nil {
					return false, err
				}
			}
			var kind byte
			if err := recordInitialRead(reader, &kind); err != nil {
				return false, err
			}
			if kind == recordInitialEnd {
				break
			}
			var item [2]uint64
			if err := recordInitialRead(reader, &item); err != nil {
				return false, err
			}
			counter, size := item[0], item[1]
			if counter == 0 {
				return false, ErrSidecarStoreFailed
			}
			pending = true
			switch kind {
			case recordInitialBody:
				if visit != nil {
					path, _ := RecordBodyPath(counter)
					version.Bodies = append(version.Bodies, &RecordStreamBodyFile{Path: path, PaddedByteCount: size})
				}
			case recordInitialEntry:
				start, err := reader.Seek(0, io.SeekCurrent)
				if err != nil {
					return false, err
				}
				if size > math.MaxInt64 || self.sealed.Size()-start < int64(size) {
					return false, ErrSidecarStoreFailed
				}
				if visit == nil {
					if _, err := io.CopyN(io.Discard, &recordInitialInput{ctx: ctx, reader: reader}, int64(size)); err != nil {
						return false, err
					}
				} else {
					source := BlobSection(self.sealed, start, int64(size))
					files = append(files, recordInitialLocation{counter: counter, content: source})
					if _, err := reader.Seek(int64(size), io.SeekCurrent); err != nil {
						return false, err
					}
				}
			default:
				return false, ErrSidecarStoreFailed
			}
		}
		var row recordInitialEndRow
		if err := recordInitialRead(reader, &row); err != nil {
			return false, err
		}
		if !pending || row.Version <= previous {
			return false, ErrSidecarStoreFailed
		}
		previous = row.Version
		if visit == nil {
			continue
		}
		version.Version, version.PushId, version.TimeMillis = row.Version, row.PushId, row.TimeMillis
		version.SlotId, version.Chain = row.SlotId, row.Chain[:]
		version.AuthPin = &bridge.AuthPin{Version: row.AuthVersion, Chain: row.AuthChain[:]}
		slices.SortFunc(files, func(a, b recordInitialLocation) int { return cmp.Compare(a.counter, b.counter) })
		entries := make([]BlobSource, len(files))
		for i, file := range files {
			path, _ := RecordStreamPath(file.counter)
			version.Entries = append(version.Entries, &RecordStreamEntry{Path: path})
			entries[i] = file.content
		}
		ahead, err := visit(version, entries)
		if ahead || err != nil {
			return ahead, err
		}
	}
	at, err := reader.Seek(0, io.SeekCurrent)
	if err != nil {
		return false, err
	}
	if at != self.sealed.Size() {
		return false, ErrSidecarStoreFailed
	}
	if visit == nil {
		return false, ctx.Err()
	}
	return false, nil
}
