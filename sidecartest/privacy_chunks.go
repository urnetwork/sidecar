// What a capture holds of the bodies a server answers more than once. A device that reads a path again after a hundred
// pushes is answered every one of their statements again, so a case with hundreds of agents in one repo is answered
// gigabytes of the same few megabytes. PrivacyCapture.HoldChunks cuts each response body and request head where its own
// content says, so that the same bytes are cut the same way wherever they stand in a body, and holds each chunk once,
// and a body that is given again whole once too. A scan reads a body given many times once, and finds in every item what
// it found (matchItems). It puts each body together again and opens its views as it does a body's that is held whole. The
// body itself it looks through but for the chunks that followed each other in a body before, where they held nothing
// (privacyCleanChunks).
//
// Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"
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
	places    map[[sha256.Size]byte]uint32
	// each chunk at its place; one is only ever added
	held [][]byte
	// each body held, by its own hash
	bodies map[[sha256.Size]byte]*privacyChunkedBody
}

// The chunks held so far, by their places.
func (self *privacyChunks) all() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held
}

// A body as the places of the chunks it is made of, in order.
type privacyChunkedBody struct {
	chunks    *privacyChunks
	places    []uint32
	byteCount int
}

// The body, put together in buffer's room or anew.
func (self *privacyChunkedBody) bytes(buffer []byte) []byte {
	body, held := slices.Grow(buffer[:0], self.byteCount), self.chunks.all()
	for _, place := range self.places {
		body = append(body, held[place]...)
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
	chunked := &privacyChunkedBody{chunks: self, places: make([]uint32, 0, len(body)/self.byteCount+1), byteCount: len(body)}
	for 0 < len(body) {
		byteCount := self.firstByteCount(body)
		chunked.places = append(chunked.places, self.chunk(body[:byteCount]))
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

func (self *privacyChunks) chunk(body []byte) uint32 {
	key := sha256.Sum256(body)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	place, ok := self.places[key]
	if !ok {
		place = uint32(len(self.held))
		self.places[key], self.held = place, append(self.held, bytes.Clone(body))
	}
	return place
}

// What a matcher read of the bodies held by chunks and found nothing in, for the keys it looks for: hundreds of answers
// of the same few megabytes are read once. Safe for concurrent use.
type privacyCleanChunks struct {
	stateLock sync.RWMutex
	// whose places these are, nil before the first body
	chunks *privacyChunks
	// a chunk and those after it that hold the rest of what may start in it, by their places, and whether the chunk is bare
	// (privacyMatcher.scanRange)
	windows map[string]bool
}

func newPrivacyCleanChunks() *privacyCleanChunks {
	return &privacyCleanChunks{windows: map[string]bool{}}
}

func privacyPlacesKey(key []byte, places []uint32) []byte {
	for _, place := range places {
		key = binary.LittleEndian.AppendUint32(key, place)
	}
	return key
}

// Whether chunked is of the chunks whose places these are, as every body of one capture is.
func (self *privacyCleanChunks) of(chunked *privacyChunkedBody) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.chunks == nil {
		self.chunks = chunked.chunks
	}
	return self.chunks == chunked.chunks
}

// One chunk of a body: where it stands, how long it is, and the chunks from it on that hold all that may start in it.
type privacyChunkWindow struct {
	at, byteCount int
	places        []uint32
	// once read, whether it is bare (privacyMatcher.scanRange)
	bare bool
}

// The chunks of a body that were not yet read before those that follow them here. afterByteCount is how much after a
// chunk may belong to what starts in it. bare says that all the others are bare.
func (self *privacyCleanChunks) unread(chunked *privacyChunkedBody, afterByteCount int) (unread []privacyChunkWindow, bare bool) {
	bare = true
	var key []byte
	held := chunked.chunks.all()
	self.stateLock.RLock()
	defer self.stateLock.RUnlock()
	at, last, after := 0, 0, 0
	for first, place := range chunked.places {
		if last <= first {
			last, after = first+1, 0
		} else {
			after -= len(held[place])
		}
		for last < len(chunked.places) && after < afterByteCount {
			after += len(held[chunked.places[last]])
			last++
		}
		key = privacyPlacesKey(key[:0], chunked.places[first:last])
		if windowBare, ok := self.windows[string(key)]; !ok {
			unread = append(unread, privacyChunkWindow{at: at, byteCount: len(held[place]), places: chunked.places[first:last]})
		} else if !windowBare {
			bare = false
		}
		at += len(held[place])
	}
	return unread, bare
}

func (self *privacyCleanChunks) addWindows(windows []privacyChunkWindow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, window := range windows {
		self.windows[string(privacyPlacesKey(nil, window.places))] = window.bare
	}
}

// Holds each response body and request head from here on by its chunks, a chunk that stands in several once. Off unless
// a case asks: what it saves is memory and the scan's time, where a server gives the same bytes over and over.
func (self *PrivacyCapture) HoldChunks() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.chunks == nil {
		self.chunks = &privacyChunks{byteCount: self.settings.ChunkByteCount, places: map[[sha256.Size]byte]uint32{}, bodies: map[[sha256.Size]byte]*privacyChunkedBody{}}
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
