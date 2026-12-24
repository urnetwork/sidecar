// The fixed record authority is shared by fuzz seeds and reader tests
// on all platforms, including hosts without a fuzzing driver.
package sidecar

import (
	"bytes"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A state that admits one writer to one log at one pin, every answer fixed.
type fuzzRecordAuth struct {
	pin       *bridge.AuthPin
	writerId  Id
	logId     Id
	publicKey []byte
}

// Use the single authenticated position supplied by the fixture.
func (self *fuzzRecordAuth) Pin() *bridge.AuthPin {
	return self.pin
}

// Only the original chain at the original version is authoritative.
func (self *fuzzRecordAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	if pin.GetVersion() != self.pin.GetVersion() || !bytes.Equal(pin.GetChain(), self.pin.GetChain()) {
		return nil, ErrRecordAuthOffChain
	}
	return self, nil
}

// Earlier nonzero positions share this fixed view.
func (self *fuzzRecordAuth) AtPosition(version uint64) (RecordAuthView, error) {
	if version == 0 || self.pin.GetVersion() < version {
		return nil, ErrRecordAuthAhead
	}
	return self, nil
}

// The fixture has no revocation events.
func (self *fuzzRecordAuth) RightEnded(repoId Id, sidecarId Id, after uint64) (int64, bool, error) {
	return 0, false, nil
}

// Only the admitted writer has a verification key.
func (self *fuzzRecordAuth) IdentityKey(sidecarId Id) []byte {
	if sidecarId == self.writerId {
		return self.publicKey
	}
	return nil
}

// The writer has no independent membership grant.
func (self *fuzzRecordAuth) Member(sidecarId Id) (Id, bool) {
	return Id{}, false
}

// The fixture grants no authority through another device.
func (self *fuzzRecordAuth) Sponsor(sidecarId Id) (Id, bool) {
	return Id{}, false
}

// The writer agrees to this one log.
func (self *fuzzRecordAuth) Consented(repoId Id, sidecarId Id) bool {
	return repoId == self.logId && sidecarId == self.writerId
}

// Any reader may inspect the fixture log alone.
func (self *fuzzRecordAuth) Reads(repoId Id, sidecarId Id) bool {
	return repoId == self.logId
}

// Both the log and the writer must match.
func (self *fuzzRecordAuth) Writes(repoId Id, sidecarId Id) bool {
	return repoId == self.logId && sidecarId == self.writerId
}

// No actor has an administrative role.
func (self *fuzzRecordAuth) Admins(repoId Id, sidecarId Id) bool {
	return false
}

// No separate deposit path is open.
func (self *fuzzRecordAuth) Deposits(repoId Id, sidecarId Id) bool {
	return false
}

// A valid reader gets the ordinary body.
func (self *fuzzRecordAuth) ReceiptOnly(repoId Id, sidecarId Id) bool {
	return false
}

// There is no compromise cutoff in this view.
func (self *fuzzRecordAuth) CompromisedSince(sidecarId Id) (uint64, bool) {
	return 0, false
}

// No infrastructure logs are registered.
func (self *fuzzRecordAuth) Logs() *RecordLogIds {
	return &RecordLogIds{}
}

// No private log is mapped to a member.
func (self *fuzzRecordAuth) Vault(memberId Id) (Id, bool) {
	return Id{}, false
}
