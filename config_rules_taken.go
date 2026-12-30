//go:build !ios_extension

// The access rules that a start at a saved state took in place of the ones this device had (DESIGN-UI D-UI-101, TM7). A
// device away past the holder's retention point starts again at the newest base. It judges every later change of the
// rules by who may make it, and the changes between by nothing: it takes the rules as it finds them. So it keeps what
// they were before, and what the new ones allow more, until a person who may change the rules has seen it.
//
//	taken      a start at a base whose head's policy files are others than those of the last head this device verified
//	compared   the rules before and the ones in force, over the people and devices of now (acl_rules_gained.go), where the
//	           head before can still be read. Otherwise nobody can say what changed, and the record says that
//	kept       in authlog/ with the log, the newest configRulesTakenMaxCount. Nothing here lets a device in, or keeps a
//	           rule from counting: every gate goes by the rules in force
//
// Every leg but the ios_extension ones, whose forwarding role follows no log with a client.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
)

// The rules one start took as it found them. Its JSON is what the Team access read answers.
type ConfigRulesTaken struct {
	// The config version of the rules this device had, and its log's time then in ms, 0 where that isn't known.
	BeforeVersion uint64 `json:"before_version"`
	BeforeMs      int64  `json:"before_ms,omitempty"`
	// The config version of the rules it took, their base's position and time, and the device that signed the base, with
	// whose device that is where it still stands.
	Version        uint64 `json:"version"`
	N              uint64 `json:"n"`
	TimeMs         int64  `json:"time_ms"`
	SignerId       *Id    `json:"signer_id,omitempty"`
	SignerMemberId *Id    `json:"signer_member_id,omitempty"`
	// The rules before were read and compared with the ones taken: how many groups of people and devices the new ones
	// allow more, and the first of them.
	Compared  bool               `json:"compared,omitempty"`
	GainCount int                `json:"gain_count,omitempty"`
	Gains     []*AclPolicyEffect `json:"gains,omitempty"`
}

// A client's notes (configRulesNotes), oldest first, under the client's stateLock.
type configRulesTakenNotes struct {
	client *ConfigClient
	taken  []*ConfigRulesTaken

	// Under the client's followLock: whether a start with no log began, and the rules this device had then, nil for none.
	// Each later try goes by them, since one that failed may have verified newer heads.
	noLogStarted bool
	noLogBefore  *configRulesBefore
}

// One start of a client (configRulesStart).
type configRulesTakenStart struct {
	client *ConfigClient
	// nil for a device that never verified any rules
	before *configRulesBefore
	// nil where the start took none but before's
	taken *ConfigRulesTaken
}

// Installs the notes on every leg this file is on.
func init() {
	newConfigRulesNotes = func(client *ConfigClient) configRulesNotes { return &configRulesTakenNotes{client: client} }
}

// See configRulesNotes.
func (self *configRulesTakenNotes) beforeStart(log *ConfigLog) configRulesStart {
	if log != nil {
		return &configRulesTakenStart{client: self.client, before: self.client.rulesBefore(log)}
	}
	if !self.noLogStarted {
		self.noLogStarted, self.noLogBefore = true, self.client.rulesBefore(nil)
	}
	start := &configRulesTakenStart{client: self.client}
	if self.noLogBefore != nil {
		// a copy, so that a head the comparison reads goes with the start
		before := *self.noLogBefore
		start.before = &before
	}
	return start
}

// See configRulesNotes.
func (self *configRulesTakenNotes) documentWithLock() []byte {
	return configRulesTakenBytes(self.taken)
}

// See configRulesNotes.
func (self *configRulesTakenNotes) restore(document []byte) error {
	taken, err := parseConfigRulesTaken(document)
	if err != nil {
		return err
	}
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	self.taken = taken
	return nil
}

// See configRulesStart.
func (self *configRulesTakenStart) note(started *ConfigLog) {
	self.taken = self.client.noteRulesTaken(self.before, started)
}

// See configRulesStart.
func (self *configRulesTakenStart) compareHeld(state *ConfigState) {
	if self.taken != nil && self.before.head != nil {
		self.client.compareRulesTaken(self.before, self.taken, state)
		self.taken = nil
	}
}

// See configRulesStart.
func (self *configRulesTakenStart) compareRead(state *ConfigState) {
	if self.taken != nil {
		self.client.compareRulesTaken(self.before, self.taken, state)
		self.taken = nil
	}
}

// The client's notes, nil for one that was not made by NewConfigClient.
func (self *ConfigClient) rulesTakenNotes() *configRulesTakenNotes {
	notes, _ := self.rulesNotes.(*configRulesTakenNotes)
	return notes
}

// The rules a device stood on before a start.
type configRulesBefore struct {
	version      uint64
	headSha256   []byte
	policySha256 []byte
	timeMs       int64
	// nil where this device doesn't hold it now
	head *ConfigHead
}

// What the rules in force at state allow more than before's do: how many groups in all, and the first of them. Nil on a
// leg that compares none (acl_rules_gained.go).
var configRulesGained func(state *ConfigState, before *ConfigHead, after *ConfigHead) (gains []*AclPolicyEffect, count int, err error)

// The rules this device stands on as a start begins: log's, or with no log those of the newest head it verified, as after
// a restart whose kept entries didn't reach back to a base. Nil for a device that never verified any.
func (self *ConfigClient) rulesBefore(log *ConfigLog) *configRulesBefore {
	before := func() *configRulesBefore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if log != nil {
			base := log.State().Base()
			if base == nil || len(base.GetConfigHeadSha256()) != sha256.Size {
				return nil
			}
			before := &configRulesBefore{version: base.GetConfigVersion(), headSha256: bytes.Clone(base.GetConfigHeadSha256()), timeMs: log.State().TimeMs()}
			if verified := self.verifiedHeads[[sha256.Size]byte(before.headSha256)]; verified != nil {
				before.policySha256 = verified.policySha256
			}
			return before
		}
		var newest *configRulesBefore
		for headSha256, verified := range self.verifiedHeads {
			if newest == nil || newest.version < verified.configVersion {
				newest = &configRulesBefore{version: verified.configVersion, headSha256: bytes.Clone(headSha256[:]), policySha256: verified.policySha256}
			}
		}
		return newest
	}()
	if before != nil {
		before.head = self.heldHeadAt(before.version, before.headSha256)
	}
	return before
}

// Notes that a start at a base took rules other than before's, nil where it took none. The caller holds followLock, and
// publishes started next, which keeps the note.
func (self *ConfigClient) noteRulesTaken(before *configRulesBefore, started *ConfigLog) *ConfigRulesTaken {
	state := started.State()
	base := state.Base()
	if before == nil || base == nil || started.stopped() != nil || base.GetConfigVersion() <= before.version || len(base.GetConfigHeadSha256()) != sha256.Size {
		return nil
	}
	taken := &ConfigRulesTaken{BeforeVersion: before.version, BeforeMs: before.timeMs, Version: base.GetConfigVersion(), N: base.GetVersion(), TimeMs: state.TimeMs()}
	if _, signerId, held := state.baseSigned(); held {
		taken.SignerId = &signerId
		if memberId, untagged := configRowMember(state.SidecarRow(signerId)); untagged {
			taken.SignerMemberId = &memberId
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	verified := self.verifiedHeads[[sha256.Size]byte(base.GetConfigHeadSha256())]
	if verified != nil && len(before.policySha256) != 0 && bytes.Equal(before.policySha256, verified.policySha256) {
		return nil
	}
	notes := self.rulesTakenNotes()
	kept := append(slices.Clone(notes.taken), taken)
	notes.taken = kept[max(len(kept)-configRulesTakenMaxCount, 0):]
	return taken
}

// Compares taken's rules with before's, whose head is read again where this device doesn't hold it, and keeps the outcome.
// One that can't be read leaves the note as it is. The caller holds followLock.
func (self *ConfigClient) compareRulesTaken(before *configRulesBefore, taken *ConfigRulesTaken, state *ConfigState) {
	if configRulesGained == nil {
		return
	}
	compared, err := func() (*ConfigRulesTaken, error) {
		after, err := self.judgedHead(taken.Version, state.Base().GetConfigHeadSha256())
		if err != nil {
			return nil, err
		}
		if before.head == nil {
			head, err := self.judgedHead(before.version, before.headSha256)
			if err != nil {
				return nil, err
			}
			before.head = head
		}
		gains, count, err := configRulesGained(state, before.head, after)
		if err != nil {
			return nil, err
		}
		compared := *taken
		compared.Compared, compared.GainCount = true, count
		byteCount := 0
		for _, gain := range gains {
			row, err := json.Marshal(gain)
			if err != nil {
				return nil, err
			}
			if byteCount += len(row); configRulesTakenMaxByteCount < byteCount {
				break
			}
			compared.Gains = append(compared.Gains, gain)
		}
		return &compared, nil
	}()
	if err != nil {
		self.log.Warningf("[config]%s the access rules of version %d can't be compared with those before: %v", self.args.NetworkId, taken.Version, err)
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		notes := self.rulesTakenNotes()
		notes.taken = slices.Clone(notes.taken)
		if i := slices.Index(notes.taken, taken); 0 <= i {
			notes.taken[i] = compared
		}
	}()
	self.saveDue = self.save(nil, 0) != nil
}

// The notes as authlog/ keeps them, nil for none.
func configRulesTakenBytes(rulesTaken []*ConfigRulesTaken) []byte {
	if len(rulesTaken) == 0 {
		return nil
	}
	document, err := json.Marshal(rulesTaken)
	if err != nil {
		return nil
	}
	return document
}

// The notes that authlog/ kept.
func parseConfigRulesTaken(document []byte) ([]*ConfigRulesTaken, error) {
	if len(document) == 0 {
		return nil, nil
	}
	rulesTaken := []*ConfigRulesTaken{}
	if err := json.Unmarshal(document, &rulesTaken); err != nil {
		return nil, err
	}
	rulesTaken = slices.DeleteFunc(rulesTaken, func(taken *ConfigRulesTaken) bool { return taken == nil })
	return rulesTaken[max(len(rulesTaken)-configRulesTakenMaxCount, 0):], nil
}

// The rules that starts took and nobody has looked at yet, oldest first. The caller must not change them.
func (self *ConfigClient) RulesTaken() []*ConfigRulesTaken {
	notes := self.rulesTakenNotes()
	if notes == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return notes.taken
}

// Forgets the notes of the rules up to that config version, which a person has looked at.
func (self *ConfigClient) SeeRulesTaken(ctx context.Context, version uint64) error {
	if err := recordLockContext(ctx, &self.followLock); err != nil {
		return err
	}
	defer self.followLock.Unlock()
	notes := self.rulesTakenNotes()
	if notes == nil {
		return nil
	}
	seen := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		left := slices.DeleteFunc(slices.Clone(notes.taken), func(taken *ConfigRulesTaken) bool { return taken.Version <= version })
		seen := len(left) != len(notes.taken)
		notes.taken = left
		return seen
	}()
	if !seen {
		return nil
	}
	err := self.save(nil, 0)
	// the next follow writes what this one could not
	self.saveDue = err != nil
	return err
}
