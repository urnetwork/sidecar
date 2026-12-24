//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"github.com/tetratelabs/wazero/experimental"
)

// A program's memory in pages of its own, outside of the heap of this process. In the heap each growth copies all of it to
// a larger place, and what it leaves stays until the next collection. Here its addresses are reserved once, it takes what it
// uses, and gives it back as the program ends.
func reserveMemory(capacity uint64, maximum uint64) experimental.LinearMemory {
	reserved, err := reservePages(maximum)
	if err != nil {
		// a computer with few addresses
		return &heapMemory{}
	}
	return &pageMemory{reserved: reserved}
}

type pageMemory struct {
	reserved []byte
	// how much of it can be used, in whole pages of the program's
	usedByteCount uint64
}

var _ experimental.LinearMemory = (*pageMemory)(nil)

func (self *pageMemory) Reallocate(size uint64) []byte {
	if uint64(len(self.reserved)) < size {
		return nil
	}
	if self.usedByteCount < size {
		if err := usePages(self.reserved[self.usedByteCount:size]); err != nil {
			return nil
		}
		self.usedByteCount = size
	}
	return self.reserved[:size:size]
}

func (self *pageMemory) Free() {
	if self.reserved != nil {
		// a page that isn't given back is lost until this process ends, and there is nobody to tell
		_ = releasePages(self.reserved)
		self.reserved = nil
	}
}

type heapMemory struct {
	content []byte
}

var _ experimental.LinearMemory = (*heapMemory)(nil)

func (self *heapMemory) Reallocate(size uint64) []byte {
	if added := int64(size) - int64(len(self.content)); 0 < added {
		self.content = append(self.content, make([]byte, added)...)
	}
	return self.content[:size]
}

func (self *heapMemory) Free() {
	self.content = nil
}

// Whether byteCount of this computer's memory is free, what the system would give up for it included. True where the system
// doesn't say.
func memoryIsFree(byteCount int64) bool {
	free, err := freeMemory()
	return err != nil || byteCount <= free
}
