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

func (self *fuzzRecordAuth) Pin() *bridge.AuthPin {
	return self.pin
}

func (self *fuzzRecordAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	if pin.GetVersion() != self.pin.GetVersion() || !bytes.Equal(pin.GetChain(), self.pin.GetChain()) {
		return nil, ErrRecordAuthOffChain
	}
	return self, nil
}

func (self *fuzzRecordAuth) AtPosition(version uint64) (RecordAuthView, error) {
	if version == 0 || self.pin.GetVersion() < version {
		return nil, ErrRecordAuthAhead
	}
	return self, nil
}

func (self *fuzzRecordAuth) RightEnded(repoId Id, sidecarId Id, after uint64) (int64, bool) {
	return 0, false
}

func (self *fuzzRecordAuth) IdentityKey(sidecarId Id) []byte {
	if sidecarId == self.writerId {
		return self.publicKey
	}
	return nil
}

func (self *fuzzRecordAuth) Member(sidecarId Id) (Id, bool) {
	return Id{}, false
}

func (self *fuzzRecordAuth) Sponsor(sidecarId Id) (Id, bool) {
	return Id{}, false
}

func (self *fuzzRecordAuth) Consented(repoId Id, sidecarId Id) bool {
	return repoId == self.logId && sidecarId == self.writerId
}

func (self *fuzzRecordAuth) Reads(repoId Id, sidecarId Id) bool {
	return repoId == self.logId
}

func (self *fuzzRecordAuth) Writes(repoId Id, sidecarId Id) bool {
	return repoId == self.logId && sidecarId == self.writerId
}

func (self *fuzzRecordAuth) Admins(repoId Id, sidecarId Id) bool {
	return false
}

func (self *fuzzRecordAuth) Deposits(repoId Id, sidecarId Id) bool {
	return false
}

func (self *fuzzRecordAuth) ReceiptOnly(repoId Id, sidecarId Id) bool {
	return false
}

func (self *fuzzRecordAuth) CompromisedSince(sidecarId Id) (uint64, bool) {
	return 0, false
}

func (self *fuzzRecordAuth) Logs() *RecordLogIds {
	return &RecordLogIds{}
}

func (self *fuzzRecordAuth) Vault(memberId Id) (Id, bool) {
	return Id{}, false
}
