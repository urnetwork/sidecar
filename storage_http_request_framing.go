//go:build !sidecar_http && !sidecar_page && !ios_extension

// Bounded raw HTTP/1.1 request framing. Recognize CRLF lines and one
// Content-Length, skipping the payload by length. Each candidate remains
// provisional until net/http confirms the corresponding request.
package sidecar

import "math"

// Consume successful raw bytes, including read-ahead. No lock is held while
// reading the socket. A framing or capacity failure preserves older pending
// requests and stops observing at the unsupported prefix.
func (self *storageHttpRequestQueue) receive(conn *SocketConn, data []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopped || math.MaxUint64-self.offset < uint64(len(data)) {
		self.stopped = true
		return
	}
	for len(data) > 0 {
		if self.left == 0 {
			if self.count == len(self.pending) {
				self.stopped = true
				return
			}
			done, ok := self.header.accept(data[0])
			data = data[1:]
			self.offset++
			if !ok {
				self.stopped = true
				return
			}
			if !done {
				continue
			}
			slot := (self.head + self.count) % len(self.pending)
			self.pending[slot] = storageHttpPendingRequest{start: self.start, length: self.header.length}
			self.count++
			self.left = uint64(self.header.length)
			self.header = storageHttpRequestHeader{}
		}
		n := min(self.left, uint64(len(data)))
		self.offset += n
		self.left -= n
		data = data[n:]
		if self.left == 0 {
			end, ok := conn.storageHttpCut(self.offset)
			if !ok {
				end = streamDeliveryCut{offset: self.offset}
			}
			last := (self.head + self.count - 1) % len(self.pending)
			self.pending[last].end = end
			self.start = end
		}
	}
}

// Keep only a comparison position and the decimal length, never a header
// field, path or body byte.
type storageHttpRequestHeader struct {
	requestLineDone bool
	lineBytes       uint64
	cr              bool
	mismatch        bool
	hasLength       bool
	digits          bool
	length          int64
}

// One octet, returning whether the header ended and whether framing is still
// supported. Reject leading empty lines, folding and repeated lengths.
func (self *storageHttpRequestHeader) accept(b byte) (bool, bool) {
	const field = "content-length:"
	if self.cr {
		if b != '\n' || (self.hasLength && !self.digits) {
			return false, false
		}
		if self.lineBytes == 0 {
			return true, self.requestLineDone
		}
		self.requestLineDone = true
		self.lineBytes, self.mismatch, self.cr = 0, false, false
		return false, true
	}
	switch {
	case b == '\r':
		self.cr = true
		return false, true
	case b == '\n' || self.lineBytes == 0 && (b == ' ' || b == '\t'):
		return false, false
	}
	i := self.lineBytes
	self.lineBytes++
	if !self.requestLineDone || self.mismatch {
		return false, true
	}
	if i < uint64(len(field)) {
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != field[i] {
			self.mismatch = true
		} else if i+1 == uint64(len(field)) {
			if self.hasLength {
				return false, false
			}
			self.hasLength = true
		}
		return false, true
	}
	if !self.digits && (b == ' ' || b == '\t') {
		return false, true
	}
	if b < '0' || '9' < b {
		return false, false
	}
	digit := int64(b - '0')
	if self.length > (math.MaxInt64-digit)/10 {
		return false, false
	}
	self.length = self.length*10 + digit
	self.digits = true
	return false, true
}
