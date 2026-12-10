package evsservice

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The copy's temporary index. The order file has an offset and length per move. The point index is a
// sparse, open-addressed file of fixed rows. It maps each source epoch and path (epoch zero for the new
// path) to an order row. Every occupied row is authenticated under this run's memory-only key.
type copyMoveIndex struct {
	data   *evacuateSpool
	order  *evacuateSpool
	points *evacuateSpool
	names  *pathMapReadScratch
	seal   cipher.AEAD
	// Independent from the sealing key. The store never sees the token paths as index keys.
	hashKey [sha256.Size]byte
	nonce   uint64
	count   int64
	slots   int64
	used    int64
}

const (
	copyMoveDataDomain = iota + 1
	copyMoveOrderDomain
	copyMovePointDomain
	copyMoveSealOverhead = 8 + chacha20poly1305.Overhead
	copyMoveOrderSize    = 8 + 4 + copyMoveSealOverhead
	copyMovePointSize    = sha256.Size + 8 + copyMoveSealOverhead
	copyMoveInitialSlots = 64
	copyMoveNameSpanSize = 8 + 4
)

func newCopyMoveIndex(directory string) (*copyMoveIndex, error) {
	index := &copyMoveIndex{slots: copyMoveInitialSlots}
	var sealKey [chacha20poly1305.KeySize]byte
	if _, err := rand.Read(sealKey[:]); err != nil {
		return nil, err
	}
	var err error
	index.seal, err = chacha20poly1305.NewX(sealKey[:])
	clear(sealKey[:])
	if err != nil {
		return nil, err
	}
	if _, err := rand.Read(index.hashKey[:]); err != nil {
		return nil, err
	}
	for _, target := range []**evacuateSpool{&index.data, &index.order, &index.points} {
		*target, err = newEvacuateSpool(directory)
		if err != nil {
			index.close()
			return nil, err
		}
	}
	if err := index.points.file.Truncate(index.slots * copyMovePointSize); err != nil {
		index.close()
		return nil, err
	}
	index.names, err = newPathMapReadScratch(directory)
	if err != nil {
		index.close()
		return nil, err
	}
	return index, nil
}

func (self *copyMoveIndex) close() {
	for _, file := range []*evacuateSpool{self.data, self.order, self.points} {
		if file != nil {
			file.close()
		}
	}
	clear(self.hashKey[:])
	self.seal = nil
	if self.names != nil {
		self.names.close()
	}
}

func copyMoveAssociatedData(domain byte, position int64) [9]byte {
	data := [9]byte{domain}
	binary.BigEndian.PutUint64(data[1:], uint64(position))
	return data
}

func (self *copyMoveIndex) encrypt(domain byte, position int64, raw []byte) []byte {
	// The key belongs to a single index, and writes including rewrites and rehashing take a fresh nonce.
	self.nonce++
	var nonce [chacha20poly1305.NonceSizeX]byte
	binary.BigEndian.PutUint64(nonce[:8], self.nonce)
	data := copyMoveAssociatedData(domain, position)
	return self.seal.Seal(append(make([]byte, 0, len(raw)+copyMoveSealOverhead), nonce[:8]...), nonce[:], raw, data[:])
}

func (self *copyMoveIndex) decrypt(domain byte, position int64, raw []byte) ([]byte, error) {
	if len(raw) < copyMoveSealOverhead {
		return nil, io.ErrUnexpectedEOF
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	copy(nonce[:8], raw[:8])
	data := copyMoveAssociatedData(domain, position)
	// Open in place. The ciphertext no longer has a reader.
	return self.seal.Open(raw[8:8], nonce[:], raw[8:], data[:])
}

func (self *copyMoveIndex) add(ctx context.Context, item *protocol.EvsPathMove, sourceEpochs []uint64, tail bool) (int64, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	path, err := sidecar.ParseEvsChangedTokenPath(item.GetNewTokenPath())
	if err != nil {
		return 0, false, err
	}
	if tail {
		// The map's move wins over the tail. Within the tail, the first move of a new path wins.
		_, found, err := self.position(0, path)
		if err != nil || found {
			return 0, false, err
		}
	}
	position := self.count
	name := bytes.NewReader(item.GetSealedName())
	row := &protocol.EvsPathMove{NewTokenPath: item.GetNewTokenPath(), Sources: item.GetSources()}
	if err := self.appendMove(ctx, path, row, name); err != nil {
		return 0, false, err
	}
	for _, source := range item.GetSources() {
		if !slices.Contains(sourceEpochs, source.GetEpoch()) {
			continue
		}
		path, err := sidecar.ParseEvsChangedTokenPath(source.GetTokenPath())
		if err != nil {
			return 0, false, err
		}
		if err := self.put(ctx, source.GetEpoch(), path, position); err != nil {
			return 0, false, err
		}
	}
	self.count++
	return position, true, nil
}

// All applicable source keys point to this record. The record itself needs only the final path in each
// active epoch, as copyOne uses that path when it reads and settles the move's source entries.
func (self *copyMoveIndex) addScanned(ctx context.Context, move *sidecar.EvsScannedPathMove, sourceEpochs []uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	paths := map[uint64]sidecar.EvsTokenPath{}
	if err := move.Sources(func(epoch uint64, path sidecar.EvsTokenPath) error {
		if !slices.Contains(sourceEpochs, epoch) {
			return nil
		}
		paths[epoch] = path
		return self.put(ctx, epoch, path, self.count)
	}); err != nil {
		return err
	}
	row := &protocol.EvsPathMove{NewTokenPath: move.Path.Components()}
	for _, epoch := range sourceEpochs {
		if path, ok := paths[epoch]; ok {
			row.Sources = append(row.Sources, &protocol.EvsSourcePath{Epoch: epoch, TokenPath: path.Components()})
		}
	}
	if err := self.appendMove(ctx, move.Path, row, move.SealedName()); err != nil {
		return err
	}
	self.count++
	return nil
}

func (self *copyMoveIndex) appendMove(ctx context.Context, path sidecar.EvsTokenPath, item *protocol.EvsPathMove, name sidecar.BlobSource) error {
	nameAt := self.names.Size()
	if _, err := io.CopyN(self.names, io.NewSectionReader(name, 0, name.Size()), name.Size()); err != nil {
		return err
	}
	var nameSpan [copyMoveNameSpanSize]byte
	binary.BigEndian.PutUint64(nameSpan[:8], uint64(nameAt))
	binary.BigEndian.PutUint32(nameSpan[8:], uint32(name.Size()))
	raw, err := proto.MarshalOptions{}.MarshalAppend(nameSpan[:], item)
	if err != nil {
		return err
	}
	position := self.count
	sealed := self.encrypt(copyMoveDataDomain, position, raw)
	offset, err := self.data.append(sealed)
	if err != nil {
		return err
	}
	var location [12]byte
	binary.BigEndian.PutUint64(location[:8], uint64(offset))
	binary.BigEndian.PutUint32(location[8:], uint32(len(sealed)))
	if _, err := self.order.append(self.encrypt(copyMoveOrderDomain, position, location[:])); err != nil {
		return err
	}
	return self.put(ctx, 0, path, position)
}

func (self *copyMoveIndex) move(position int64, sourceEpochs []uint64) (*copyMove, error) {
	if position < 0 || self.count <= position {
		return nil, fmt.Errorf("evs copy: move index position %d outside %d moves", position, self.count)
	}
	stored, err := self.order.read(position*copyMoveOrderSize, copyMoveOrderSize)
	if err != nil {
		return nil, err
	}
	location, err := self.decrypt(copyMoveOrderDomain, position, stored)
	if err != nil {
		return nil, err
	}
	offset := int64(binary.BigEndian.Uint64(location[:8]))
	size := int(binary.BigEndian.Uint32(location[8:]))
	if offset < 0 || size < copyMoveSealOverhead+copyMoveNameSpanSize ||
		sidecar.DefaultEvsFormatSettings().PathMapMaxByteCount+copyMoveSealOverhead+copyMoveNameSpanSize < size {
		return nil, errors.New("evs copy: unusable move index location")
	}
	stored, err = self.data.read(offset, size)
	if err != nil {
		return nil, err
	}
	raw, err := self.decrypt(copyMoveDataDomain, position, stored)
	if err != nil {
		return nil, err
	}
	item := &protocol.EvsPathMove{}
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw[copyMoveNameSpanSize:], item); err != nil {
		return nil, err
	}
	path, err := sidecar.ParseEvsChangedTokenPath(item.GetNewTokenPath())
	if err != nil {
		return nil, err
	}
	move := &copyMove{
		newPath: path, sourcePaths: map[uint64]sidecar.EvsTokenPath{},
		nameAt: int64(binary.BigEndian.Uint64(raw[:8])), nameSize: int64(binary.BigEndian.Uint32(raw[8:copyMoveNameSpanSize])),
	}
	for _, source := range item.GetSources() {
		if !slices.Contains(sourceEpochs, source.GetEpoch()) {
			continue
		}
		path, err := sidecar.ParseEvsChangedTokenPath(source.GetTokenPath())
		if err != nil {
			return nil, err
		}
		move.sourcePaths[source.GetEpoch()] = path
	}
	return move, nil
}

func (self *copyMoveIndex) sealedName(move *copyMove) ([]byte, error) {
	if move.nameSize == 0 {
		return nil, nil
	}
	if move.nameAt < 0 || self.names.Size()-move.nameAt < move.nameSize {
		return nil, errors.New("evs copy: unusable move name location")
	}
	name := make([]byte, move.nameSize)
	_, err := self.names.ReadAt(name, move.nameAt)
	return name, err
}

func (self *copyMoveIndex) pathKey(epoch uint64, path sidecar.EvsTokenPath) [sha256.Size]byte {
	h := hmac.New(sha256.New, self.hashKey[:])
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], epoch)
	_, _ = h.Write(number[:])
	for _, token := range path {
		_, _ = h.Write(token[:])
	}
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}

func (self *copyMoveIndex) position(epoch uint64, path sidecar.EvsTokenPath) (int64, bool, error) {
	row, _, exists, err := self.find(self.points.file, self.slots, self.pathKey(epoch, path))
	return int64(binary.BigEndian.Uint64(row[sha256.Size:])), exists, err
}

func (self *copyMoveIndex) point(file *os.File, slots int64, slot int64) (row [sha256.Size + 8]byte, exists bool, err error) {
	var sealed [copyMovePointSize]byte
	if _, err = file.ReadAt(sealed[:], slot*copyMovePointSize); err != nil {
		return row, false, err
	}
	if binary.BigEndian.Uint64(sealed[:8]) == 0 {
		if sealed != ([copyMovePointSize]byte{}) {
			return row, false, errors.New("evs copy: damaged empty move index row")
		}
		return row, false, nil
	}
	raw, err := self.decrypt(copyMovePointDomain, slots+slot, sealed[:])
	if err == nil {
		copy(row[:], raw)
	}
	return row, err == nil, err
}

func (self *copyMoveIndex) find(file *os.File, slots int64, key [sha256.Size]byte) (row [sha256.Size + 8]byte, slot int64, exists bool, err error) {
	slot = int64(binary.BigEndian.Uint64(key[:8]) % uint64(slots))
	for range slots {
		row, exists, err = self.point(file, slots, slot)
		if err != nil || !exists || [sha256.Size]byte(row[:sha256.Size]) == key {
			return row, slot, exists, err
		}
		slot = (slot + 1) % slots
	}
	return row, 0, false, errors.New("evs copy: no space in move index")
}

func (self *copyMoveIndex) put(ctx context.Context, epoch uint64, path sidecar.EvsTokenPath, position int64) error {
	if self.slots/2 <= self.used {
		if err := self.grow(ctx); err != nil {
			return err
		}
	}
	key := self.pathKey(epoch, path)
	row, slot, exists, err := self.find(self.points.file, self.slots, key)
	if err != nil {
		return err
	}
	copy(row[:sha256.Size], key[:])
	binary.BigEndian.PutUint64(row[sha256.Size:], uint64(position))
	if _, err := self.points.file.WriteAt(self.encrypt(copyMovePointDomain, self.slots+slot, row[:]), slot*copyMovePointSize); err != nil {
		return err
	}
	if !exists {
		self.used++
	}
	return nil
}

func (self *copyMoveIndex) grow(ctx context.Context) error {
	next, err := newEvacuateSpool(filepath.Dir(self.points.file.Name()))
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			next.close()
		}
	}()
	slots := self.slots * 2
	if err := next.file.Truncate(slots * copyMovePointSize); err != nil {
		return err
	}
	for old := range self.slots {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, exists, err := self.point(self.points.file, self.slots, old)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		_, slot, _, err := self.find(next.file, slots, [sha256.Size]byte(row[:sha256.Size]))
		if err != nil {
			return err
		}
		if _, err := next.file.WriteAt(self.encrypt(copyMovePointDomain, slots+slot, row[:]), slot*copyMovePointSize); err != nil {
			return err
		}
	}
	self.points.close()
	self.points, self.slots = next, slots
	done = true
	return nil
}

// The canonical rows arrived in ascending order. The tail is stored separately by row number and merged
// with them in descending order. Only the bounded committing payload contributes tail rows.
type copyMoveOrder struct {
	index     *copyMoveIndex
	canonical int64
	tail      []int64
}

func (self *copyMoveOrder) sortTail() error {
	var sortErr error
	slices.SortFunc(self.tail, func(a, b int64) int {
		if sortErr != nil {
			return 0
		}
		first, err := self.index.move(a, nil)
		if err != nil {
			sortErr = err
			return 0
		}
		second, err := self.index.move(b, nil)
		if err != nil {
			sortErr = err
			return 0
		}
		return second.newPath.Compare(first.newPath)
	})
	return sortErr
}

func (self *copyMoveOrder) next(sourceEpochs []uint64) (*copyMove, error) {
	var canonical *copyMove
	if self.canonical != 0 {
		var err error
		canonical, err = self.index.move(self.canonical-1, sourceEpochs)
		if err != nil {
			return nil, err
		}
	}
	if len(self.tail) != 0 {
		tail, err := self.index.move(self.tail[0], sourceEpochs)
		if err != nil {
			return nil, err
		}
		if canonical == nil || canonical.newPath.Compare(tail.newPath) < 0 {
			self.tail = self.tail[1:]
			return tail, nil
		}
	}
	if canonical != nil {
		self.canonical--
	}
	return canonical, nil
}
