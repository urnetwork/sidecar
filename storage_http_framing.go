//go:build !sidecar_http

// A passive HTTP/1.1 framing cursor for an assigned storage response. It sees
// bytes inside the stream's ordered Read, keeps no slices or header values and
// cannot affect the parser's input or return value. net/http supplies the
// successful status and framing semantics separately, before a cut is accepted.
package sidecar

// The zero value starts at the H of HTTP/1.1. Only one ordinary status line,
// CRLF fields and optional canonical chunking without trailers are supported.
type storageHttpFraming struct {
	headerBytes uint64
	lineBytes   uint64
	status      int
	cr          bool
	mismatch    bool
	chunked     bool
	headerDone  bool
	invalid     bool

	phase  storageChunkPhase
	digits int
	left   uint64
}

// Where the chunked-body parser stands within the current chunk.
type storageChunkPhase uint8

const (
	storageChunkSize storageChunkPhase = iota
	storageChunkSizeLF
	storageChunkData
	storageChunkCR
	storageChunkLF
	storageChunkFinalCR
	storageChunkFinalLF
	storageChunkEnd
)

// Count the status line and all fields through the first empty line. Compare
// only enough to reject informational responses and recognize chunked framing.
// Counts fit in the checked, cumulative stream receive offset.
func (self *storageHttpFraming) observe(data []byte) {
	const version = "HTTP/1.1 "
	const chunked = "transfer-encoding: chunked"
	if self.invalid {
		return
	}
	for !self.headerDone && len(data) > 0 {
		b := data[0]
		data = data[1:]
		i := self.headerBytes
		self.headerBytes++
		switch {
		case i < uint64(len(version)):
			if b != version[i] {
				self.invalid = true
				return
			}
		case i < uint64(len(version)+3):
			if b < '0' || '9' < b {
				self.invalid = true
				return
			}
			self.status = self.status*10 + int(b-'0')
		case i == uint64(len(version)+3):
			if b != ' ' || self.status < 200 {
				self.invalid = true
				return
			}
		}
		if self.cr {
			if b != '\n' {
				self.invalid = true
				return
			}
			self.headerDone = self.lineBytes == 0
			if !self.mismatch && self.lineBytes == uint64(len(chunked)) {
				self.chunked = true
			}
			self.lineBytes, self.cr, self.mismatch = 0, false, false
			continue
		}
		switch b {
		case '\r':
			self.cr = true
		case '\n':
			self.invalid = true
			return
		default:
			if 'A' <= b && b <= 'Z' {
				b += 'a' - 'A'
			}
			if self.lineBytes >= uint64(len(chunked)) || b != chunked[self.lineBytes] {
				self.mismatch = true
			}
			self.lineBytes++
		}
	}
	if self.headerDone && self.chunked && !self.observeChunks(data) {
		self.invalid = true
	}
}

// Skip payload by checked chunk sizes. Anything following the final empty
// line, including a second response in the same Read, loses the observation.
func (self *storageHttpFraming) observeChunks(data []byte) bool {
	for len(data) > 0 {
		if self.phase == storageChunkData {
			n := min(self.left, uint64(len(data)))
			data = data[n:]
			self.left -= n
			if self.left == 0 {
				self.phase = storageChunkCR
			}
			continue
		}
		b := data[0]
		data = data[1:]
		switch self.phase {
		case storageChunkSize:
			if b == '\r' && self.digits > 0 {
				self.phase = storageChunkSizeLF
				continue
			}
			if self.digits == 16 {
				return false
			}
			var digit byte
			switch {
			case '0' <= b && b <= '9':
				digit = b - '0'
			case 'a' <= b && b <= 'f':
				digit = b - 'a' + 10
			case 'A' <= b && b <= 'F':
				digit = b - 'A' + 10
			default:
				return false
			}
			self.left = self.left*16 + uint64(digit)
			self.digits++
		case storageChunkSizeLF:
			if b != '\n' {
				return false
			}
			if self.left == 0 {
				self.phase = storageChunkFinalCR
			} else {
				self.phase = storageChunkData
			}
		case storageChunkCR, storageChunkFinalCR:
			if b != '\r' {
				return false
			}
			self.phase++
		case storageChunkLF:
			if b != '\n' {
				return false
			}
			self.phase, self.digits = storageChunkSize, 0
		case storageChunkFinalLF:
			if b != '\n' {
				return false
			}
			self.phase = storageChunkEnd
		default:
			return false
		}
	}
	return true
}
