//go:build linux && !android && !sdk_mobile_bind && !sidecar_http

// Counts every open of a file in a FakeAntigravity's settings folder, by any process, against the opens Antigravity
// itself says it made. A login only Antigravity reads leaves the two equal.

package computetest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"sync"
	"syscall"
)

const (
	// Each open is followed by its close, so two opens in a row are two events and never one merged.
	fakeAntigravityWatched = syscall.IN_OPEN | syscall.IN_CLOSE
	// The name of the folder's own opens: somebody listed it.
	fakeAntigravityListed = "(the folder itself)"
)

// One watch of one computer's settings folder.
type FakeAntigravityWatch struct {
	antigravity *FakeAntigravity
	descriptor  int
	before      map[string]int

	stateLock sync.Mutex
	opened    map[string]int
	closed    map[string]int
}

// Watches from now on, before any `agy` that shall be counted starts.
func (self *FakeAntigravity) Watch() (*FakeAntigravityWatch, error) {
	before, err := self.opens()
	if err != nil {
		return nil, err
	}
	descriptor, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	if _, err := syscall.InotifyAddWatch(descriptor, self.SettingsFolder(), fakeAntigravityWatched); err != nil {
		syscall.Close(descriptor)
		return nil, err
	}
	return &FakeAntigravityWatch{antigravity: self, descriptor: descriptor, before: before, opened: map[string]int{}, closed: map[string]int{}}, nil
}

// Reads the events that are there.
func (self *FakeAntigravityWatch) drain() error {
	buffer := make([]byte, 64*1024)
	for {
		n, err := syscall.Read(self.descriptor, buffer)
		if errors.Is(err, syscall.EAGAIN) {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		for rest := buffer[:n]; len(rest) >= syscall.SizeofInotifyEvent; {
			mask, length := binary.NativeEndian.Uint32(rest[4:]), int(binary.NativeEndian.Uint32(rest[12:]))
			name := string(bytes.TrimRight(rest[syscall.SizeofInotifyEvent:syscall.SizeofInotifyEvent+length], "\x00"))
			rest = rest[syscall.SizeofInotifyEvent+length:]
			if mask&syscall.IN_Q_OVERFLOW != 0 {
				return errors.New("computetest: the watch lost events")
			}
			if name == "" || mask&syscall.IN_ISDIR != 0 {
				name = fakeAntigravityListed
			}
			if mask&syscall.IN_OPEN != 0 {
				self.opened[name]++
			} else {
				self.closed[name]++
			}
		}
	}
}

// Nil where every open since Watch was Antigravity's own. Call it while no `agy` is at work.
func (self *FakeAntigravityWatch) Check() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.drain(); err != nil {
		return err
	}
	after, err := self.antigravity.opens()
	if err != nil {
		return err
	}
	own := map[string]int{}
	for name, count := range after {
		if count -= self.before[name]; count != 0 {
			own[name] = count
		}
	}
	if !maps.Equal(own, self.opened) || !maps.Equal(own, self.closed) {
		return fmt.Errorf("computetest: Antigravity opened %v of its settings, and the folder saw %v opened and %v closed", own, self.opened, self.closed)
	}
	return nil
}

// Ends the watch.
func (self *FakeAntigravityWatch) Close() error { return syscall.Close(self.descriptor) }
