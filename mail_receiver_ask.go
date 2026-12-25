//go:build !ios_extension

// What a receiver asked a person, kept across restarts (§15.5's listen, §8.6's requests; I-8). An app's receiver starts
// each time the app opens, and an ask built afresh each time would be another request to approve, beside the one that
// still waits, and would forget a no.
//
//	end       the listen asks for no end (AclGrantNoEnd), or, under a rule that gives less than that, for the longest
//	          the rule gives (MailReceiver.askListen). It asks the end it first asked again until that passes: the same
//	          request, whose decision is found whenever it comes
//	unheard   a request nobody answered within UnansweredAskTimeout, when the request itself lapses, is asked with a new
//	          end, so a late yes still gives the whole length. ur.io's page asks once: there an unheard request is
//	          lapsed, and nothing is asked until a person presses again (askAgain)
//	granted   a grant that has an end is asked for again once that passed, with a new end
//	refused   a no, a cancelled request and a grant revoked before its end are a person's word: nothing is asked again,
//	          at the end neither, until a person turns mail on or chooses this receiver here again (askAgain), or
//	          policy itself grants the listen, which passes whatever was asked
//	off       mail turned off, on this device or for the network, gives its grants back, so what they answered is
//	          forgotten and mail turned on again asks afresh (forgetGranted)
//
// The store holds times and the receiver's host alone, mx or mx.<scope>. Safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Nobody answered the one request this receiver makes by itself.
var errMailReceiverAskLapsed = errors.New("mail receiver: nobody answered the request to receive mail here")

// The host of the network's receiver, whose listen a person allows.
const mailReceiverHost = "mx"

const mailReceiverAskFileName = "receiver-ask.json"

const mailReceiverAskFormat = 1

// The kept asks did not decode. Nothing is asked on a file that cannot say what was refused.
var errMailReceiverAskFormat = errors.New("mail receiver: the kept asks do not decode")

// One host's newest ask.
type mailReceiverAsk struct {
	Host          string `json:"host"`
	AskTimeMillis int64  `json:"ask_time_ms"`
	// The end the grant asked has.
	EndTimeMillis int64 `json:"end_time_ms"`
	Granted       bool  `json:"granted,omitempty"`
	Refused       bool  `json:"refused,omitempty"`
}

// Whether nobody answered by now, unanswered after it was asked.
func (self *mailReceiverAsk) unheard(now time.Time, unanswered time.Duration) bool {
	return !self.Granted && !self.Refused && !now.Before(time.UnixMilli(self.AskTimeMillis).Add(unanswered))
}

// The stored form of the asks.
type mailReceiverAskFile struct {
	Format int                `json:"format"`
	Asks   []*mailReceiverAsk `json:"asks"`
}

// The asks of a mail component's receivers, in store, or in memory alone with none.
type mailReceiverAsks struct {
	store SidecarStore

	stateLock sync.Mutex
	loaded    bool
	hostAsks  map[string]*mailReceiverAsk
	// Whether a request is made once, and one nobody answered waits for a person's press: ur.io's page. Nil for no.
	once func() bool
}

// Keeps the asks in store, or in memory alone when it is nil.
func newMailReceiverAsks(store SidecarStore) *mailReceiverAsks {
	return &mailReceiverAsks{store: store, hostAsks: map[string]*mailReceiverAsk{}}
}

// The end host's listen asks at now, a new one where none is kept or the kept one is over or later than length allows,
// and whether the kept one was refused, whose end stays though it passes. A length of AclMaxExpiryNone asks for no end.
func (self *mailReceiverAsks) end(host string, now time.Time, length time.Duration, unanswered time.Duration) (end time.Time, refused bool, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return time.Time{}, false, err
	}
	if ask := self.hostAsks[host]; ask != nil {
		unheard := ask.unheard(now, unanswered)
		if unheard && self.once != nil && self.once() {
			return time.Time{}, false, errMailReceiverAskLapsed
		}
		over := unheard || ask.EndTimeMillis <= now.UnixMilli() || now.Add(length).UnixMilli() < ask.EndTimeMillis
		if ask.Refused || !over {
			return time.UnixMilli(ask.EndTimeMillis), ask.Refused, nil
		}
	}
	end = now.Add(length)
	if length == AclMaxExpiryNone {
		end = AclGrantNoEnd(now)
	}
	ask := &mailReceiverAsk{Host: host, AskTimeMillis: now.UnixMilli(), EndTimeMillis: end.UnixMilli()}
	if err := self.putWithLock(ask); err != nil {
		return time.Time{}, false, err
	}
	return time.UnixMilli(ask.EndTimeMillis), false, nil
}

// Keeps what became of the ask with that end; an ask replaced meanwhile keeps its own word.
func (self *mailReceiverAsks) decided(host string, end time.Time, granted bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	ask := self.hostAsks[host]
	if ask == nil || ask.EndTimeMillis != end.UnixMilli() || (ask.Granted == granted && ask.Refused == !granted) {
		return nil
	}
	next := *ask
	next.Granted, next.Refused = granted, !granted
	return self.putWithLock(&next)
}

// Whether the one request for host lapsed, so end asks nothing until askAgain.
func (self *mailReceiverAsks) lapsed(host string, now time.Time, unanswered time.Duration) bool {
	if self.once == nil || !self.once() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false
	}
	ask := self.hostAsks[host]
	return ask != nil && ask.unheard(now, unanswered)
}

// When the request for host lapses unanswered, zero where none waits.
func (self *mailReceiverAsks) lapseTime(host string, unanswered time.Duration) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ask := self.hostAsks[host]
	if ask == nil || ask.Granted || ask.Refused {
		return time.Time{}
	}
	return time.UnixMilli(ask.AskTimeMillis).Add(unanswered)
}

// A person chose this device again at now: what was refused is asked anew, and what nobody answered within unanswered. A
// request that waits stays the one that waits. Asks that do not decode go too, since the choice is newer than any of
// them.
func (self *mailReceiverAsks) askAgain(now time.Time, unanswered time.Duration) error {
	return self.forget(func(ask *mailReceiverAsk) bool { return ask.Refused || ask.unheard(now, unanswered) })
}

// Whether a person granted what a kept ask asked.
func (self *mailReceiverAsks) anyGranted() (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false, err
	}
	for _, ask := range self.hostAsks {
		if ask.Granted {
			return true, nil
		}
	}
	return false, nil
}

// Mail is off and this device's grants are given back. A request that still waits stays the one that waits.
func (self *mailReceiverAsks) forgetGranted() error {
	return self.forget(func(ask *mailReceiverAsk) bool { return ask.Granted })
}

// Drops the asks that are over, and writes only when that changes something or nothing was loaded.
func (self *mailReceiverAsks) forget(over func(ask *mailReceiverAsk) bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil && !errors.Is(err, errMailReceiverAskFormat) {
		return err
	}
	kept := map[string]*mailReceiverAsk{}
	for host, ask := range self.hostAsks {
		if !over(ask) {
			kept[host] = ask
		}
	}
	if self.loaded && len(kept) == len(self.hostAsks) {
		return nil
	}
	return self.writeWithLock(kept)
}

// Writes the asks with this one in its host's place.
func (self *mailReceiverAsks) putWithLock(ask *mailReceiverAsk) error {
	hostAsks := map[string]*mailReceiverAsk{}
	for host, kept := range self.hostAsks {
		hostAsks[host] = kept
	}
	hostAsks[ask.Host] = ask
	return self.writeWithLock(hostAsks)
}

// Reads the stored asks, once.
func (self *mailReceiverAsks) loadWithLock() error {
	if self.loaded {
		return nil
	}
	if self.store != nil {
		reader, err := self.store.Open(mailReceiverAskFileName)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent):
		case err != nil:
			return err
		default:
			data, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				return err
			}
			file := &mailReceiverAskFile{}
			if err := json.Unmarshal(data, file); err != nil || file.Format != mailReceiverAskFormat {
				return errMailReceiverAskFormat
			}
			for _, ask := range file.Asks {
				if ask != nil {
					self.hostAsks[ask.Host] = ask
				}
			}
		}
	}
	self.loaded = true
	return nil
}

// Durable before it counts.
func (self *mailReceiverAsks) writeWithLock(hostAsks map[string]*mailReceiverAsk) error {
	if self.store != nil {
		file := &mailReceiverAskFile{Format: mailReceiverAskFormat, Asks: []*mailReceiverAsk{}}
		for _, ask := range hostAsks {
			file.Asks = append(file.Asks, ask)
		}
		data, err := json.Marshal(file)
		if err != nil {
			return err
		}
		writer, err := self.store.Create(mailReceiverAskFileName)
		if err != nil {
			return fmt.Errorf("mail receiver: its ask was not kept: %w", err)
		}
		defer writer.Close()
		if _, err := writer.Write(data); err != nil {
			return fmt.Errorf("mail receiver: its ask was not kept: %w", err)
		}
		if err := writer.Commit(); err != nil {
			return fmt.Errorf("mail receiver: its ask was not kept: %w", err)
		}
	}
	self.hostAsks = hostAsks
	self.loaded = true
	return nil
}
