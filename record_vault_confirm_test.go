//go:build !js

package sidecar

import (
	"testing"
)

// A member's vault as its device's state shows it: none, or one that stands.
type testRecordVaultStands struct {
	*testRecordVaultAuth
	stands bool
}

// The vault once it stands.
func (self *testRecordVaultStands) Vault(memberId Id) (Id, bool) {
	if !self.stands {
		return Id{}, false
	}
	return self.testRecordVaultAuth.Vault(memberId)
}

// Whether each device is one that may file its member's vault.
type testRecordVaultCreators bool

// The same answer for every device.
func (self testRecordVaultCreators) VaultCreator(sidecarId Id, memberId Id) bool {
	return bool(self)
}

// ur harness asks for a vault only where the member has none and this device may file it: never on a tagged device, on
// one that is read_only or parked, or beside a vault that stands.
func TestRecordVaultMayFile(t *testing.T) {
	device, memberId := NewId(), NewId()
	auth := &testRecordVaultAuth{fuzzRecordAuth: &fuzzRecordAuth{writerId: device, logId: NewId()}, memberId: memberId}
	for _, test := range []struct {
		name    string
		auth    RecordAuthView
		creator RecordVaultAuthority
		device  Id
		want    bool
	}{
		{name: "none yet", auth: &testRecordVaultStands{testRecordVaultAuth: auth}, creator: testRecordVaultCreators(true), device: device, want: true},
		{name: "one stands", auth: &testRecordVaultStands{testRecordVaultAuth: auth, stands: true}, creator: testRecordVaultCreators(true), device: device},
		{name: "read only", auth: &testRecordVaultStands{testRecordVaultAuth: auth}, creator: testRecordVaultCreators(false), device: device},
		{name: "no authority", auth: &testRecordVaultStands{testRecordVaultAuth: auth}, device: device},
		{name: "no member's own", auth: &testRecordVaultStands{testRecordVaultAuth: auth}, creator: testRecordVaultCreators(true), device: NewId()},
		{name: "no state yet", auth: RecordAuthUnavailable{}, creator: testRecordVaultCreators(true), device: device},
	} {
		if got := recordVaultMayFile(test.auth, test.creator, test.device); got != test.want {
			t.Errorf("%s: %v", test.name, got)
		}
	}
}
