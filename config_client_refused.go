package sidecar

import (
	"bytes"
	"crypto/sha256"
)

// The base a client refused and stopped at, kept beside its log in authlog/ (DESIGN §7.9's base and check rows).
//
// A client that follows judges a base on the state it holds. One that starts at a base judges nothing of it, so a
// restart must not be the way past a refusal: while a refusal stands the client keeps a full tail, whatever its
// settings say, and a restart stands on the same earlier base, reads the refused one again and judges it again. Fork
// answers the refusal meanwhile, so nothing acts on the log before that. Where api no longer serves the refused base,
// a start could only begin past it, with nothing to judge it by, and stops at the refusal kept here instead.
//
// The refusal ends once the log holds another entry at that position, or takes the same one, as a release that judges
// it otherwise does.
type configRefusedBase struct {
	N     uint64 `json:"n"`
	Chain []byte `json:"chain"`
	// who signed it, nil where its signature was not reached
	SignerId *Id `json:"signer_id,omitempty"`
	// ConfigForkError's, as bytes, since the file's reader takes ASCII strings alone
	Reason []byte `json:"reason"`
}

// The longest reason kept: a longer one is cut, never a file that does not read.
const configRefusedReasonMaxByteCount = 1024

// The stop the refusal stands for.
func (self *configRefusedBase) fork() *ConfigForkError {
	return &ConfigForkError{N: self.N, RemoteChain: [sha256.Size]byte(self.Chain), Reason: string(self.Reason),
		RefusedBase: true, BaseSignerId: self.SignerId}
}

// The base log stopped at, nil for none and for any other stop.
func configRefusedBaseOf(log *ConfigLog) *configRefusedBase {
	fork := log.stopped()
	if fork == nil || !fork.RefusedBase {
		return nil
	}
	reason := []byte(fork.Reason)
	return &configRefusedBase{N: fork.N, Chain: bytes.Clone(fork.RemoteChain[:]), SignerId: fork.BaseSignerId,
		Reason: reason[:min(len(reason), configRefusedReasonMaxByteCount)]}
}

// Keeps the base log refused, or lets an earlier refusal go once log stands past it: a log that follows meets that
// position, and a start is held to it (startsPastRefusal). Under followLock.
func (self *ConfigClient) noteRefusedBase(log *ConfigLog) {
	if refused := configRefusedBaseOf(log); refused != nil {
		self.refusedBase.Store(refused)
	} else if refused := self.refusedBase.Load(); refused != nil && refused.N <= log.State().n {
		self.refusedBase.Store(nil)
	}
}

// The kept refusal's stop where started, a log begun at a base, does not show another entry at that position: it holds
// the refused one, or begins past it. Nil lets the start stand.
func (self *ConfigClient) startsPastRefusal(started *ConfigLog) *ConfigForkError {
	refused := self.refusedBase.Load()
	state := started.State()
	if refused == nil || state.n < refused.N {
		return nil
	}
	if chain, held := state.chainAt(refused.N); held && !bytes.Equal(chain[:], refused.Chain) {
		return nil
	}
	return refused.fork()
}

// Whether a start of this client met a fork, or an earlier run refused a base, or held at one, that this one hasn't met
// again. For what reads the log's own fork beside it under the log's lock, rather than Fork.
func (self *ConfigClient) stoppedAtStart() bool {
	log := self.configLog.Load()
	return self.startFork.Load() != nil || self.refusedBase.Load() != nil || log != nil && log.keptHold() != nil
}
