//go:build !ios_extension && !sidecar_http

package sidecar

// Whether this person is asked for a recovery code before this device makes their first approval key (DESIGN.md §16.6's
// register row): nobody but this device could let a new one of theirs in, and they have no code, nor one that waits for
// others to sign. A code can't replace a lost key. It lets the person come back on a new device, where a lost key would
// otherwise stand between them and what they may approve for as long as the key is valid. It is a question alone: the key
// can be made without a code. False while the log isn't here, and where the person holds a key already.
func (self *Sidecar) AsksRecoveryCodeFirst() bool {
	if !self.settings.RecoveryBindings {
		return false
	}
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil {
		return false
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok {
		return false
	}
	if code, known := self.CurrentRecoveryKey(); !known || len(code) != 0 || len(self.WaitingRecoveryKey()) != 0 {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil || startOverAdmissionAt(state, own.MemberId, identity.SidecarId, self.statementTime()).By != SidecarAdmitterNobody {
		return false
	}
	keys, err := self.PresenceKeys(nil)
	return err == nil && len(keys) == 0
}
