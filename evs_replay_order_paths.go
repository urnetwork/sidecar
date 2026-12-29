//go:build !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
)

// The entry versions that a re-seed keeps at the paths of cited refs (evs_replay_order.go). As many as
// ReplayOrderMaxEntryCount are in memory. Before one more they all go to sealed scratch files, one for each page of the
// paths by their SHA-256, 14 KiB each for a million paths. A page is rewritten whole for what is new in it, and read
// whole for a path that isn't in memory. The files go with the walk, and those that a crash left with the next start.
//
// Not safe for concurrent use.
type evsReplayOrderPaths struct {
	store    SidecarStore
	maxCount int
	// how many are in memory
	count int
	pages []evsReplayOrderPage
}

// The paths of one page: those in memory, which are newer than their rows, and whether it has a file.
type evsReplayOrderPage struct {
	entryVersions map[evsReseedOrderPath]uint64
	isStored      bool
}

const (
	// a path's row in its page's file: its ref, its SHA-256 and its entry version
	evsReplayOrderPathRowSize = len(Id{}) + sha256.Size + 8
	// there are as many pages as make this the average that is written to each at a time
	evsReplayOrderPageRowCount = 64
)

// None, their files to come in a directory of their own under store's scratch twin.
func newEvsReplayOrderPaths(store SidecarStore, maxCount int) (*evsReplayOrderPaths, error) {
	directory, err := scratchStoreOf(store).Directory("order-"+hex.EncodeToString(NewEvsSlotId().Bytes()), "")
	if err != nil {
		return nil, err
	}
	pages := make([]evsReplayOrderPage, max(1, maxCount/evsReplayOrderPageRowCount))
	return &evsReplayOrderPaths{store: directory, maxCount: maxCount, pages: pages}, nil
}

// The page that a path is in.
func (self *evsReplayOrderPaths) pageOf(path evsReseedOrderPath) int {
	return int(binary.BigEndian.Uint32(path.pathSha256[:4]) % uint32(len(self.pages)))
}

// The name of a page's file.
func evsReplayOrderPageName(page int) string {
	return fmt.Sprintf("paths-%04d", page)
}

// The entry version at path, 0 for none.
func (self *evsReplayOrderPaths) entryVersion(path evsReseedOrderPath) (uint64, error) {
	page := self.pageOf(path)
	found, ok := self.pages[page].entryVersions[path]
	if ok {
		return found, nil
	}
	err := self.eachStored(page, func(stored evsReseedOrderPath, entryVersion uint64) error {
		if stored == path {
			found = entryVersion
		}
		return nil
	})
	return found, err
}

// Keeps entryVersion at path.
func (self *evsReplayOrderPaths) keep(path evsReseedOrderPath, entryVersion uint64) error {
	page := &self.pages[self.pageOf(path)]
	if _, ok := page.entryVersions[path]; !ok {
		if self.maxCount <= self.count {
			if err := self.spill(); err != nil {
				return err
			}
		}
		if page.entryVersions == nil {
			page.entryVersions = map[evsReseedOrderPath]uint64{}
		}
		self.count += 1
	}
	page.entryVersions[path] = entryVersion
	return nil
}

// Writes all that is in memory to the pages' files.
func (self *evsReplayOrderPaths) spill() error {
	for i := range self.pages {
		page := &self.pages[i]
		if len(page.entryVersions) == 0 {
			continue
		}
		if err := self.writePage(i); err != nil {
			return err
		}
		self.count -= len(page.entryVersions)
		page.entryVersions, page.isStored = nil, true
	}
	return nil
}

// Rewrites a page's file, its paths that are in memory in place of their rows.
func (self *evsReplayOrderPaths) writePage(page int) error {
	writer, err := self.store.Create(evsReplayOrderPageName(page))
	if err != nil {
		return err
	}
	defer writer.Close()
	write := func(path evsReseedOrderPath, entryVersion uint64) error {
		var row [evsReplayOrderPathRowSize]byte
		copy(row[:], path.refId[:])
		copy(row[len(Id{}):], path.pathSha256[:])
		binary.BigEndian.PutUint64(row[len(Id{})+sha256.Size:], entryVersion)
		_, err := writer.Write(row[:])
		return err
	}
	newer := self.pages[page].entryVersions
	if err := self.eachStored(page, func(path evsReseedOrderPath, entryVersion uint64) error {
		if _, ok := newer[path]; ok {
			return nil
		}
		return write(path, entryVersion)
	}); err != nil {
		return err
	}
	for path, entryVersion := range newer {
		if err := write(path, entryVersion); err != nil {
			return err
		}
	}
	return writer.Commit()
}

// Visits the rows of a page's file, none where it has no file.
func (self *evsReplayOrderPaths) eachStored(page int, visit func(path evsReseedOrderPath, entryVersion uint64) error) error {
	if !self.pages[page].isStored {
		return nil
	}
	reader, err := self.store.Open(evsReplayOrderPageName(page))
	if err != nil {
		return err
	}
	defer reader.Close()
	for {
		var row [evsReplayOrderPathRowSize]byte
		if _, err := io.ReadFull(reader, row[:]); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("%w: a page of the order's paths: %w", ErrSidecarStoreFailed, err)
		}
		path := evsReseedOrderPath{refId: Id(row[:len(Id{})]), pathSha256: [sha256.Size]byte(row[len(Id{}) : len(Id{})+sha256.Size])}
		if err := visit(path, binary.BigEndian.Uint64(row[len(Id{})+sha256.Size:])); err != nil {
			return err
		}
	}
}

// Takes the files away.
func (self *evsReplayOrderPaths) close() {
	for i := range self.pages {
		if self.pages[i].isStored {
			// one that stays goes with the next start
			_ = self.store.Remove(evsReplayOrderPageName(i))
		}
	}
	self.pages, self.count = nil, 0
}
