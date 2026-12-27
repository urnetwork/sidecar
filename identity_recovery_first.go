//go:build !ios_extension

// The first recovery code of a network, on a computer that can't ask its person for anything (owner decision 1475): a
// Windows account without a password, a Linux without ur's package. Everywhere else a new code needs the computer's unlock
// (daemon_recovery.go), and the person who has one such computer alone has no other device to make a code on. So the first
// one passes without it, and what holds that to the first is judged here, from this process's own knowledge and the log's:
//
//	start   this process anchored the network on the genesis that this device itself drew, no longer ago than
//	        firstRecoveryCodeWait. It is kept in memory, so a restart ends it, and a device that finds a network started
//	        has none. Where a process stops after it posted the genesis and before it anchored it, the next one finishes the
//	        kept draft: that is the start then, with a wait of its own
//	device  the log's genesis names this device
//	none    the log holds no code of the person's, and none that waits for others to sign
//	once    one binding takes it. One that came to nothing gives it back
//
// Whose call it is and whether the computer can ask are the caller's to judge (Daemon.takeFirstRecoveryCode). Nothing is
// lost by it that a program couldn't do before: nothing is stored yet, and one that could bind a code of its own here could
// have started the network itself.
//
// Safe for concurrent use.

package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

// How long after the network's start the first code passes without the computer's unlock.
const firstRecoveryCodeWait = 5 * time.Minute

// The start of a network by this process. The zero value is none.
type sidecarFirstCode struct {
	stateLock sync.Mutex
	networkId Id
	startedAt time.Time
	taken     bool
}

// An authority that says which device started the network. Optional beside SidecarAuthority: without it none did.
type SidecarAuthorityStarter interface {
	// The device that the genesis names.
	Starter() (Id, bool)
}

// An authority that says when an entry was made. Optional beside SidecarAuthority: without it nothing is known of it.
type SidecarAuthorityTimes interface {
	// The time of entry n, false for one that this device no longer holds, and while the log is being read: whoever asks for
	// this doesn't wait, and asks again.
	EntryTimeAtOnce(n uint64) (time.Time, bool)
}

// See SidecarAuthorityStarter.
func (self *ConfigAuthority) Starter() (Id, bool) {
	state := self.client.State()
	if state == nil {
		return Id{}, false
	}
	id, err := IdFromBytes(state.Genesis().GetOwnerSidecarId())
	return id, err == nil && id != (Id{})
}

// See SidecarAuthorityTimes.
func (self *ConfigAuthority) EntryTimeAtOnce(n uint64) (time.Time, bool) {
	if !self.client.followLock.TryLock() {
		return time.Time{}, false
	}
	defer self.client.followLock.Unlock()
	return self.entryTimeWithLock(n)
}

var _ SidecarAuthorityStarter = (*ConfigAuthority)(nil)
var _ SidecarAuthorityTimes = (*ConfigAuthority)(nil)

// Notes that this process started networkId just now: it anchored on the genesis of this device's own draft.
func (self *Sidecar) noteStartedHere(networkId Id) {
	self.firstCode.stateLock.Lock()
	defer self.firstCode.stateLock.Unlock()
	self.firstCode.networkId, self.firstCode.startedAt, self.firstCode.taken = networkId, self.clock.Now(), false
}

// Takes the one code that needs no unlock, false where there is none (see the file header). done says whether a binding
// was signed; one that wasn't leaves it to the next try.
func (self *Sidecar) takeFirstRecoveryCode() (done func(signed bool), ok bool) {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil {
		return nil, false
	}
	starter, ok := authority.(SidecarAuthorityStarter)
	if !ok {
		return nil, false
	}
	if starterId, known := starter.Starter(); !known || starterId != identity.SidecarId {
		return nil, false
	}
	if keySha256, known := self.CurrentRecoveryKey(); !known || len(keySha256) != 0 || len(self.WaitingRecoveryKey()) != 0 {
		return nil, false
	}
	self.firstCode.stateLock.Lock()
	defer self.firstCode.stateLock.Unlock()
	first := &self.firstCode
	since := self.clock.Now().Sub(first.startedAt)
	if first.startedAt.IsZero() || first.networkId != identity.NetworkId || first.taken || since < 0 || firstRecoveryCodeWait <= since {
		return nil, false
	}
	first.taken = true
	return func(signed bool) {
		if signed {
			return
		}
		self.firstCode.stateLock.Lock()
		defer self.firstCode.stateLock.Unlock()
		self.firstCode.taken = false
	}, true
}

// When a code was made, kept since the log's own entry may be dropped here one day: by the hash that names the code.
const sidecarRecoveryCodeMadeName = "recovery_code_made"

type sidecarRecoveryCodeMade struct {
	KeySha256 string `json:"key_sha256"`
	TimeMs    int64  `json:"time_ms"`
}

// When the recovery code that counts now for this device's member was made, by the log's time; false for none, and where
// this device can't tell any more.
func (self *Sidecar) RecoveryCodeMade() (time.Time, bool) {
	authority, identity := self.authority(), self.currentIdentity()
	if keySha256, known := self.CurrentRecoveryKey(); !known || len(keySha256) == 0 || authority == nil || identity == nil || self.instance == nil {
		return time.Time{}, false
	}
	own := authority.Admission(identity.SidecarId)
	if own == nil {
		return time.Time{}, false
	}
	binding := authority.CurrentBinding(own.MemberId)
	if binding == nil {
		return time.Time{}, false
	}
	name := hex.EncodeToString(binding.GetKeySha256())
	secrets := self.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace)
	kept := &sidecarRecoveryCodeMade{}
	if encoded, err := secrets.Get(sidecarRecoveryCodeMadeName); err == nil && json.Unmarshal(encoded, kept) == nil && kept.KeySha256 == name && 0 < kept.TimeMs {
		return time.UnixMilli(kept.TimeMs), true
	}
	madeAt := time.UnixMilli(binding.GetTimeMs())
	if binding.GetTimeMs() <= 0 {
		times, ok := authority.(SidecarAuthorityTimes)
		if !ok {
			return time.Time{}, false
		}
		if madeAt, ok = times.EntryTimeAtOnce(binding.GetAt()); !ok {
			return time.Time{}, false
		}
	}
	if encoded, err := json.Marshal(&sidecarRecoveryCodeMade{KeySha256: name, TimeMs: madeAt.UnixMilli()}); err == nil {
		if err := secrets.Put(sidecarRecoveryCodeMadeName, encoded); err != nil {
			self.log.Warningf("[identity]the time of the recovery code was not kept: %s", err)
		}
	}
	return madeAt, true
}
