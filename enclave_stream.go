//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Fixed application records inside the already authenticated SSH channel.
// The existing signed origin, commands, RPC lines and limits stay intact.
package sidecar

import (
	"encoding/binary"
	"errors"
	"io"
)

// Version one has a one-byte stream id, length in network order, then
// payload and zero fill. One application group occupies eight records.
const (
	enclaveRecordSize   = 1024
	enclaveRecordHeader = 3
	enclaveRecordGroup  = 8

	enclaveRecordPad     byte = 0
	enclaveRecordPrimary byte = 1
	enclaveRecordStderr  byte = 2
)

// Do not expose any bytes from a short or ambiguous frame.
var errEnclaveStream = errors.New("invalid enclave application record")

// The frame is private to this reader. The remaining data may span reads
// or end within one UTF-8 code point. Only the original codec interprets it.
type enclaveStreamReader struct {
	source    io.Reader
	record    [enclaveRecordSize]byte
	remaining []byte
	count     int
	started   bool
	ended     error
}

// Obtain a whole nonempty record. An orderly close must end at a padded
// boundary. Any unexpected stream type or nonzero fill ends the link.
func (self *enclaveStreamReader) next(command bool) ([]byte, bool, error) {
	if self.ended != nil {
		return nil, false, self.ended
	}
	for {
		n, err := io.ReadFull(self.source, self.record[:])
		if err != nil {
			self.ended = errEnclaveStream
			if n == 0 && err == io.EOF && self.count == 0 {
				self.ended = io.EOF
			}
			return nil, false, self.ended
		}
		self.count = (self.count + 1) % enclaveRecordGroup
		kind := self.record[0]
		data := self.record[enclaveRecordHeader:]
		size := int(binary.BigEndian.Uint16(self.record[1:enclaveRecordHeader]))
		if size > len(data) || kind > enclaveRecordStderr || kind == enclaveRecordStderr && !command ||
			(kind == enclaveRecordPad) != (size == 0) || !self.started && size == 0 {
			self.ended = errEnclaveStream
			return nil, false, self.ended
		}
		for _, b := range data[size:] {
			if b != 0 {
				self.ended = errEnclaveStream
				return nil, false, self.ended
			}
		}
		if size != 0 {
			self.started = true
			return data[:size], kind == enclaveRecordStderr, nil
		}
	}
}

// A Harness stream has no stderr. Padding cannot renew its application
// deadline or count toward a receipt.
func (self *enclaveStreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(self.remaining) == 0 {
		data, _, err := self.next(false)
		if err != nil {
			return 0, err
		}
		self.remaining = data
	}
	n := copy(p, self.remaining)
	self.remaining = self.remaining[n:]
	return n, nil
}

// Only a measured guest negotiates this output format. Never retry an
// origin under the other role if the peer refuses it.
func enclaveStreamOrigin(enclave bool) string {
	if enclave {
		return "origin-shaped-v1@ur.io"
	}
	return "origin@ur.io"
}

// Only the checked output path supplies payloads. A message key covers
// its complete span including waits between two model events.
type enclaveStreamWrite struct {
	data    []byte
	stderr  bool
	open    string
	end     string
	finish  bool
	current func() bool

	sent int
	err  error
	done chan struct{}
}

// The receiver code is shared with the enrolled page. Only a measured
// native guest supplies an output implementation.
type enclaveStreamOutput interface {
	write(*enclaveStreamWrite) (int, error)
	finish() error
}

// Keep an open message active across every delta and any intervening
// idle slot. A subscription may have joined an already running agent.
func enclaveStreamEvent(data []byte, event *HarnessEvent) *enclaveStreamWrite {
	request := &enclaveStreamWrite{data: data}
	if event == nil {
		return request
	}
	switch event.Type {
	case HarnessEventMessageStart, HarnessEventMessageUpdate:
		request.open = "message/" + event.Agent
	case HarnessEventMessageEnd, HarnessEventAgentEnd:
		request.end = "message/" + event.Agent
	}
	return request
}
