//go:build !ios_extension && !sidecar_http

// The person's support switches as this device reads them (§28.6). They stand in the person's vault, one key for all of
// their devices (support_sources_person.go), and as this device last read them in its own state: a switch turned off
// elsewhere holds here while the vault is away.
//
// A read waits for the vault for PersonKeyWait and then answers what is kept, so neither the apps' settings and state
// watch nor an agent's message stands still for a service that does not answer. The read goes on beside them for
// PersonKeyTimeout, no second one is begun before it ended, and until then each call answers at once. What it brings is
// kept, and the state watch then reads again; a change the person made meanwhile on this device stands.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// One read of the person's switches in their vault.
type supportPersonReading struct {
	source SupportPersonSource
	began  time.Time
	// closes once the fields below stand
	done chan struct{}
	// the switches as they now hold on this device, nil where the vault gave none
	key *SupportPersonKey
	// this device's state did not take them
	err error
}

// The reads under way, and the changes made here.
type supportPersonReadings struct {
	stateLock sync.Mutex
	// by whether the read is a person's look (evs_look.go), on which nothing an agent does may rest
	lookReading map[bool]*supportPersonReading
	// the changes the person made on this device
	changeCount int
}

// The person's support key, its defaults where they never set it.
func (self *SupportClient) PersonKey() (*SupportPersonKey, error) {
	return self.personKey(self.ctx, false)
}

// See the file header. look says that ctx is a person's look.
func (self *SupportClient) personKey(ctx context.Context, look bool) (*SupportPersonKey, error) {
	state, err := self.loadState()
	if err != nil {
		return nil, err
	}
	kept := *state.PersonKey
	source := self.currentSources().Person
	if source == nil {
		return &kept, nil
	}
	reading := self.readPersonKey(ctx, source, look)
	select {
	case <-reading.done:
	case <-self.clock.After(self.settings.PersonKeyWait - self.clock.Now().Sub(reading.began)):
		return &kept, nil
	}
	if reading.err != nil {
		return nil, reading.err
	}
	if reading.key == nil {
		return &kept, nil
	}
	key := *reading.key
	return &key, nil
}

// The read of source under way, or a new one on ctx.
func (self *SupportClient) readPersonKey(ctx context.Context, source SupportPersonSource, look bool) *supportPersonReading {
	readings := &self.personReadings
	readings.stateLock.Lock()
	defer readings.stateLock.Unlock()
	if reading := readings.lookReading[look]; reading != nil && reading.source == source {
		return reading
	}
	reading := &supportPersonReading{source: source, began: self.clock.Now(), done: make(chan struct{})}
	if readings.lookReading == nil {
		readings.lookReading = map[bool]*supportPersonReading{}
	}
	readings.lookReading[look] = reading
	changeCount := readings.changeCount
	go connect.HandleError(func() {
		moved := false
		defer func() {
			func() {
				readings.stateLock.Lock()
				defer readings.stateLock.Unlock()
				if readings.lookReading[look] == reading {
					delete(readings.lookReading, look)
				}
			}()
			close(reading.done)
			if moved && self.settings.PersonKeyWait <= self.clock.Now().Sub(reading.began) {
				// nobody waited for it, and what the watch published is not what holds
				self.markState()
			}
		}()
		readCtx, cancel := context.WithTimeout(ctx, self.settings.PersonKeyTimeout)
		defer cancel()
		key, err := source.SupportPerson(readCtx)
		if err != nil || key == nil || self.ctx.Err() != nil {
			return
		}
		reading.key, moved, reading.err = self.keepReadPersonKey(key, changeCount)
	})
	return reading
}

// Keeps what a read brought, unless the person changed the switches on this device since it began at changeCount: the
// switches that now hold, and whether they are others than were kept.
func (self *SupportClient) keepReadPersonKey(key *SupportPersonKey, changeCount int) (*SupportPersonKey, bool, error) {
	state, err := self.loadState()
	if err != nil {
		return nil, false, err
	}
	if *state.PersonKey == *key {
		return key, false, nil
	}
	held, moved := *key, true
	err = self.changeState(func(state *supportState) error {
		if self.personChangeCount() != changeCount {
			held, moved = *state.PersonKey, false
			return nil
		}
		state.PersonKey = &SupportPersonKey{Agents: key.Agents, AgentLogs: key.AgentLogs}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return &held, moved, nil
}

// How often the person changed the switches on this device.
func (self *SupportClient) personChangeCount() int {
	self.personReadings.stateLock.Lock()
	defer self.personReadings.stateLock.Unlock()
	return self.personReadings.changeCount
}

// Writes the person's support key for all of their devices: only from their own act, in an app's UI or confirmed on
// /dev/tty with no harness process among its caller's ancestors, which the surface checks before it calls. An error
// changed nothing. The state watch reads it again.
func (self *SupportClient) SetPersonKey(key *SupportPersonKey) error {
	_, err := self.ChangePersonKey(supportPersonChangeOf(key))
	return err
}

// SetPersonKey for the switches change names alone, made to the key as the person's vault holds it at the write: what
// this device last read may be old, and must not bring back a switch they turned off on another device. Answers the key
// as it now stands; a change that names no switch writes nothing.
func (self *SupportClient) ChangePersonKey(change *SupportPersonChange) (*SupportPersonKey, error) {
	if change == nil || change.empty() {
		return self.PersonKey()
	}
	defer self.markState()
	var written *SupportPersonKey
	if source := self.currentSources().Person; source != nil {
		timeout := self.settings.PersonKeyTimeout
		if asking, ok := source.(interface{ asksPerson() bool }); ok && asking.asksPerson() {
			// a browser has the person confirm the write first
			timeout += harnessSaveWait
		}
		ctx, cancel := context.WithTimeout(self.ctx, timeout)
		defer cancel()
		var err error
		if written, err = source.SetSupportPerson(ctx, change); err != nil {
			return nil, err
		}
	}
	key := SupportPersonKey{}
	err := self.changeState(func(state *supportState) error {
		// a read begun before this may bring what stood before it
		self.personReadings.stateLock.Lock()
		defer self.personReadings.stateLock.Unlock()
		self.personReadings.changeCount += 1
		for _, look := range []bool{false, true} {
			delete(self.personReadings.lookReading, look)
		}
		if written != nil {
			key = *written
		} else {
			key = *change.applyTo(*state.PersonKey)
		}
		state.PersonKey = &SupportPersonKey{Agents: key.Agents, AgentLogs: key.AgentLogs}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &key, nil
}
