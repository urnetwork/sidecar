// What a capture holds of the bodies a server answers more than once. A device that reads a path again after a hundred
// pushes is answered every one of their statements again, so a case with hundreds of agents in one repo is answered
// gigabytes of the same few megabytes. PrivacyCapture.HoldChunks cuts each response body and request head where its own
// content says, so that the same bytes are cut the same way wherever they stand in a body, and holds each chunk once,
// and a body that is given again whole once too. A scan puts each body together again and reads all of it, as it reads
// a body held whole; one given many times it reads once, and finds in every item what it found (matchItems).
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"math"
	"sync"
)

// The rolling hash's value of each byte, from splitmix64: any fixed values that look random do.
var privacyChunkGears = func() [256]uint64 {
	gears := [256]uint64{}
	state := uint64(0)
	for i := range gears {
		state += 0x9e3779b97f4a7c15
		mixed := state
		mixed = (mixed ^ (mixed >> 30)) * 0xbf58476d1ce4e5b9
		mixed = (mixed ^ (mixed >> 27)) * 0x94d049bb133111eb
		gears[i] = mixed ^ (mixed >> 31)
	}
	return gears
}()

// The chunks a capture holds, each once.
type privacyChunks struct {
	// PrivacyCaptureSettings.ChunkByteCount
	byteCount int

	stateLock sync.Mutex
	held      map[[sha256.Size]byte][]byte
	// each body held, by its own hash
	bodies map[[sha256.Size]byte]*privacyChunkedBody
}

// A body as the chunks it is made of, in order.
type privacyChunkedBody struct {
	chunks    [][]byte
	byteCount int
}

// The body, put together anew.
func (self *privacyChunkedBody) bytes() []byte {
	body := make([]byte, 0, self.byteCount)
	for _, chunk := range self.chunks {
		body = append(body, chunk...)
	}
	return body
}

// How long body's first chunk is: it ends where the hash of the 64 bytes before is among the lowest one in byteCount.
func (self *privacyChunks) firstByteCount(body []byte) int {
	end := min(len(body), 8*self.byteCount)
	cut := math.MaxUint64 / uint64(self.byteCount)
	hash := uint64(0)
	for i := range end {
		hash = hash<<1 + privacyChunkGears[body[i]]
		if self.byteCount/4 <= i && hash <= cut {
			return i + 1
		}
	}
	return end
}

// body as chunks, those not held yet copied, so that body itself is let go. The same body is answered the same value.
func (self *privacyChunks) hold(body []byte) *privacyChunkedBody {
	key := sha256.Sum256(body)
	held := func() *privacyChunkedBody {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.bodies[key]
	}()
	if held != nil {
		return held
	}
	chunked := &privacyChunkedBody{byteCount: len(body)}
	for 0 < len(body) {
		byteCount := self.firstByteCount(body)
		chunked.chunks = append(chunked.chunks, self.chunk(body[:byteCount]))
		body = body[byteCount:]
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.bodies[key]; held != nil {
		return held
	}
	self.bodies[key] = chunked
	return chunked
}

func (self *privacyChunks) chunk(body []byte) []byte {
	key := sha256.Sum256(body)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held, ok := self.held[key]
	if !ok {
		held = bytes.Clone(body)
		self.held[key] = held
	}
	return held
}

// Holds each response body and request head from here on by its chunks, a chunk that stands in several once. Off unless
// a case asks: what it saves is memory and the scan's time, where a server gives the same bytes over and over.
func (self *PrivacyCapture) HoldChunks() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.chunks == nil {
		self.chunks = &privacyChunks{byteCount: self.settings.ChunkByteCount, held: map[[sha256.Size]byte][]byte{}, bodies: map[[sha256.Size]byte]*privacyChunkedBody{}}
	}
}

// The item of a handler's body or head, which the item may hold as it is given.
func (self *PrivacyCapture) handlerItem(name string, body []byte) *PrivacyItem {
	chunks := func() *privacyChunks {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.chunks
	}()
	if chunks == nil {
		return &PrivacyItem{Class: PrivacyClassHandler, Name: name, Body: body}
	}
	return &PrivacyItem{Class: PrivacyClassHandler, Name: name, chunked: chunks.hold(body)}
}

// items without those whose held body an item before them has, and where in the answer each of items is, or the item that
// has its body: what is found in one is in the other.
func privacyDistinctItems(items []*PrivacyItem) (distinct []*PrivacyItem, ats []int) {
	bodyAts := map[*privacyChunkedBody]int{}
	ats = make([]int, len(items))
	for i, item := range items {
		if item.chunked != nil {
			if at, ok := bodyAts[item.chunked]; ok {
				ats[i] = at
				continue
			}
			bodyAts[item.chunked] = len(distinct)
		}
		ats[i] = len(distinct)
		distinct = append(distinct, item)
	}
	return distinct, ats
}
