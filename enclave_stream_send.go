//go:build !ios_extension && !sidecar_http && !js

// The measured host owns one pacing loop for stdout, stderr and RPC.
// No unbounded writer queue or plaintext content is retained at the relay.
package sidecar

import (
	"context"
	"encoding/binary"
	"io"
	"time"
)

// Application cadence in the version-one record protocol.
const enclaveRecordInterval = 20 * time.Millisecond

// One writer owns the cadence and the record buffer. Closing the
// underlying transport interrupts a writer blocked in the SSH layer.
type enclaveStreamWriter struct {
	clock     Clock
	dest      io.Writer
	live      func() bool
	interrupt func()
	next      chan *enclaveStreamWrite
	stopped   chan struct{}
	cancel    context.CancelFunc
}

// Start without producing any application traffic on a dormant link.
func newEnclaveStreamWriter(ctx context.Context, clock Clock, dest io.Writer, live func() bool, interrupt func()) *enclaveStreamWriter {
	ctx, cancel := context.WithCancel(ctx)
	writer := &enclaveStreamWriter{clock: clockOrReal(clock), dest: dest, live: live, interrupt: interrupt,
		next: make(chan *enclaveStreamWrite), stopped: make(chan struct{}), cancel: cancel}
	go writer.serve(ctx)
	return writer
}

// Wait until the underlying writer has finished using the caller's bytes.
// Once a write is accepted, even a cancellation must settle it exactly once.
func (self *enclaveStreamWriter) write(request *enclaveStreamWrite) (int, error) {
	if !request.finish && len(request.data) == 0 {
		return 0, nil
	}
	request.done = make(chan struct{})
	select {
	case <-self.stopped:
		return 0, errEnclaveStream
	case self.next <- request:
	}
	<-request.done
	return request.sent, request.err
}

// Flush the final padded group before the channel's exit status.
func (self *enclaveStreamWriter) finish() error {
	_, err := self.write(&enclaveStreamWrite{finish: true})
	return err
}

// Emit one record. If this is data, recheck both the live channel and
// the operation immediately before emission. Never retry a short write.
func (self *enclaveStreamWriter) emit(ctx context.Context, request *enclaveStreamWrite) bool {
	var record [enclaveRecordSize]byte
	n := 0
	if request != nil && !request.finish {
		if request.current != nil && !request.current() {
			return false
		}
		record[0] = enclaveRecordPrimary
		if request.stderr {
			record[0] = enclaveRecordStderr
		}
		n = copy(record[enclaveRecordHeader:], request.data[request.sent:])
		binary.BigEndian.PutUint16(record[1:enclaveRecordHeader], uint16(n))
	}
	if self.live == nil || !self.live() || ctx.Err() != nil {
		return false
	}
	count, err := self.dest.Write(record[:])
	if err != nil || count != len(record) {
		return false
	}
	if n > 0 {
		request.sent += n
	}
	return true
}

// Start promptly. During an active message or a command there is one
// record each interval, even across silent gaps. Never catch up a late
// write with a burst. After completion pad the total and return to idle.
func (self *enclaveStreamWriter) serve(ctx context.Context) {
	var request *enclaveStreamWrite
	completed := false
	defer func() {
		self.cancel()
		if request != nil {
			if !completed {
				request.err = errEnclaveStream
			}
			close(request.done)
		}
		close(self.stopped)
		if !completed && self.interrupt != nil {
			self.interrupt()
		}
	}()
	active := map[string]bool{}
	count := 0
	var tick <-chan time.Time
	for {
		var accept <-chan *enclaveStreamWrite
		if request == nil {
			accept = self.next
		}
		select {
		case <-ctx.Done():
			return
		case request = <-accept:
			if request.finish {
				clear(active)
				if count == 0 {
					completed = true
					return
				}
			} else if request.open != "" {
				active[request.open] = true
			}
			if tick != nil {
				continue
			}
		case <-tick:
		}
		start := self.clock.Now()
		if !self.emit(ctx, request) {
			return
		}
		count = (count + 1) % enclaveRecordGroup
		if request != nil {
			if request.finish {
				if count == 0 {
					completed = true
					return
				}
			} else if request.sent == len(request.data) {
				delete(active, request.end)
				close(request.done)
				request = nil
			}
		}
		if count == 0 && len(active) == 0 && request == nil {
			tick = nil
		} else {
			next := start.Add(enclaveRecordInterval)
			if now := self.clock.Now(); !now.Before(next) {
				next = now.Add(enclaveRecordInterval)
			}
			tick = ClockAfterAt(self.clock, next)
		}
	}
}
