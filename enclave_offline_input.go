//go:build !ios_extension && !sidecar_http

// What an agents' incarnation knows of the untrusted input it took while its egress was none (DESIGN-COMPUTE §§7.10,
// 11.8, §16.3's field 49; QD-1991), since it booted: what its sponsor's device needs before it moves the enclave off
// none.
//
//	marks     a run's taint, a file its Harness opens in the agents' container and a command begun there, by the Harness
//	          or over SSH, each count as input where the firewall holds none, or cannot say what it holds. A command is
//	          marked before it starts and again once it did, so one that starts as the mode moves is seen
//	survivors a command begun before the move to none that still runs then can read a tool's answer or its own input at
//	          any time after, so it counts too. Its cgroup says whether one runs; a container that cannot say counts as
//	          one where one does
//	for good  nothing clears it before the incarnation ends, which begins with a container of its own
//
// Safe for concurrent use.

package sidecar

import (
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// See the file header.
type EnclaveInputWatch struct {
	mode func() (EnclaveEgressMode, error)

	stateLock sync.Mutex
	// whether no command runs in the container, nil while there is none
	idle func() bool
	// how many marks came so far, at any mode
	markCount uint64
	taken     bool
}

// A watch that has seen nothing, mode the egress mode the firewall holds now.
func NewEnclaveInputWatch(mode func() (EnclaveEgressMode, error)) *EnclaveInputWatch {
	return &EnclaveInputWatch{mode: mode}
}

// Watches container's commands from here on, before the first can start.
func (self *EnclaveInputWatch) WatchContainer(container *EnclaveContainer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.idle = container.ExecIdle
}

// See the file header's marks.
func (self *EnclaveInputWatch) Mark() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.markCount += 1
	// read under the lock, so a mark is wholly before or wholly after the move that closing guards
	if mode, err := self.mode(); err != nil || mode == EnclaveEgressNone {
		self.taken = true
	}
}

// Called before a move that may end at none; what it returns is called once the move ended there. See the file header's
// survivors. Nil watches nothing, as the indexer's role, which reports none.
func (self *EnclaveInputWatch) closing() func() {
	if self == nil {
		return func() {}
	}
	quiet, markCount := self.look()
	return func() {
		stillQuiet, count := self.look()
		if !quiet || !stillQuiet || count != markCount {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.taken = true
		}
	}
}

// Whether no command runs in the container now, and the marks so far.
func (self *EnclaveInputWatch) look() (bool, uint64) {
	idle, markCount := func() (func() bool, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.idle, self.markCount
	}()
	return idle == nil || idle(), markCount
}

// The report of an EVIDENCE answer to a device of the sponsor's.
func (self *EnclaveInputWatch) Report() protocol.EnclaveOfflineInput {
	if self == nil {
		return protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_UNSPECIFIED
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.taken {
		return protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_TAKEN
	}
	return protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_NONE
}
