//go:build !ios_extension && !sidecar_http && !js

// The guest's existing sealed store holds a one-use reservation. A
// successful opening, and only that opening, makes a lookup positive.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

// The reservation name is independent of login and caller. An old key
// cannot start again under a different account, role or incarnation.
func sshClaimName(key []byte) string {
	h := sha256.New()
	h.Write([]byte("urnetwork-sidecar-v1/ssh/claim\x00"))
	h.Write(key)
	return "ssh-" + hex.EncodeToString(h.Sum(nil))
}

// A committed receipt can be queried only by the same login and
// authenticated peer on this precise incarnation. Neither the key nor
// executable bytes become part of the receiver’s stored record.
func (self *sshDeviceGrant) commandAction(key []byte, origin *HarnessOrigin) ([sha256.Size]byte, error) {
	if self == nil || self.enclave == nil || self.source.Kind != AclSubjectSidecar || self.source.Id == (Id{}) || self.target == (Id{}) || self.target != self.enclave.device ||
		self.enclave.network == (Id{}) || self.enclave.id == (Id{}) || self.enclave.incarnation == 0 || len(self.requested) != 0 ||
		self.login != "root" && self.login != "agent" || !sshEffectKeyValid(key) {
		return [sha256.Size]byte{}, ErrSshCommandRefused
	}
	header := ssh.Marshal(struct {
		Network, Caller, Target, Enclave []byte
		Incarnation                      uint64
		User                             string
		Key                              []byte
	}{Network: self.enclave.network[:], Caller: self.source.Id[:], Target: self.target[:], Enclave: self.enclave.id[:], Incarnation: uint64(self.enclave.incarnation), User: self.login, Key: key})
	if harnessOriginCheck(origin) != nil {
		return [sha256.Size]byte{}, ErrSshCommandRefused
	}
	if origin.Kind != HarnessOriginPerson {
		if !sshLaunchRun(origin) || self.login != "agent" {
			return [sha256.Size]byte{}, ErrSshCommandRefused
		}
		header = append(header, ssh.Marshal(struct {
			Run, Agent []byte
		}{Run: origin.RunId.Bytes(), Agent: origin.AgentId.Bytes()})...)
		return sha256.Sum256(append([]byte("urnetwork-sidecar-v2/ssh/run-receipt\x00"), header...)), nil
	}
	return sha256.Sum256(append([]byte("urnetwork-sidecar-v1/ssh/receipt\x00"), header...)), nil
}

// One whole replacement in the sealed open-run directory. A failed
// write or uncertain close may never permit the command to start.
func sshClaimWrite(store SidecarStore, name string, body []byte) error {
	writer, err := store.Create(name)
	if err != nil || writer == nil {
		return ErrSshCommandRefused
	}
	n, err := writer.Write(body)
	if err != nil || n != len(body) || writer.Commit() != nil {
		writer.Close()
		return ErrSshCommandRefused
	}
	return writer.Close()
}

// Reserve before any opening or dispatch. An interruption from here
// onward remains a permanent refusal to execute under that key.
func (self *harnessStoreOpenRuns) reserveSsh(key []byte, action [sha256.Size]byte) (func() error, error) {
	if self == nil || self.store == nil || !sshEffectKeyValid(key) || action == ([sha256.Size]byte{}) {
		return nil, ErrSshCommandRefused
	}
	name := sshClaimName(key)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	if err != nil || store == nil {
		return nil, ErrSshCommandRefused
	}
	previous, err := store.Open(name)
	if previous != nil {
		previous.Close()
		return nil, ErrSshCommandRefused
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrSshCommandRefused
	}
	pending := append([]byte{0}, action[:]...)
	if sshClaimWrite(store, name, pending) != nil {
		return nil, ErrSshCommandRefused
	}
	return func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !sshClaimMatches(store, name, pending) {
			return ErrSshCommandRefused
		}
		return sshClaimWrite(store, name, append([]byte{1}, action[:]...))
	}, nil
}

// Require a complete, authenticated body including the end of stream.
func sshClaimMatches(store SidecarStore, name string, want []byte) bool {
	reader, err := store.Open(name)
	if err != nil || reader == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(reader, int64(len(want)+1)))
	return reader.Close() == nil && err == nil && bytes.Equal(body, want)
}

// An absent, uncommitted, malformed or different opening can say only
// uncertain. There is no negative lookup on which a client may retry.
func (self *harnessStoreOpenRuns) sshWasClaimed(key []byte, action [sha256.Size]byte) bool {
	if self == nil || self.store == nil || !sshEffectKeyValid(key) || action == ([sha256.Size]byte{}) {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	return err == nil && store != nil && sshClaimMatches(store, sshClaimName(key), append([]byte{1}, action[:]...))
}
