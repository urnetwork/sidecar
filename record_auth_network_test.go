// The record's authorization over a verified config log, for the record's external tests: a network whose members,
// devices, vault and bases are real entries of its log, and the state a device holds after a start, which begins at
// the newest base as a new device's does (§7.9's retention row; RestoreConfigLog).

package sidecar

import (
	"crypto/ed25519"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network at base 1 and the reader under test that applied every entry since, as a process that never stopped has.
type RecordAuthTestNetwork struct {
	net     *testConfigNet
	devices map[Id]testConfigDevice
}

func NewRecordAuthTestNetwork(t testing.TB) *RecordAuthTestNetwork {
	return &RecordAuthTestNetwork{net: newTestConfigNet(t), devices: map[Id]testConfigDevice{}}
}

// Admits memberId with its first device, from an invite, so it is consented as a real one is.
func (self *RecordAuthTestNetwork) AdmitMember(memberId Id, sidecarId Id, key ed25519.PrivateKey) {
	self.net.t.Helper()
	self.net.admitMember(self.net.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	self.admit(self.net.owner, testConfigDevice{sidecarId: sidecarId, memberId: memberId, key: key},
		uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
}

// Admits memberId's device by signerId, its own consented device, or by the owner for nil, which consents nothing.
func (self *RecordAuthTestNetwork) AdmitDevice(signerId *Id, memberId Id, sidecarId Id, key ed25519.PrivateKey) {
	self.net.t.Helper()
	signer := self.net.owner
	if signerId != nil {
		signer = self.devices[*signerId]
	}
	self.admit(signer, testConfigDevice{sidecarId: sidecarId, memberId: memberId, key: key}, 0)
}

func (self *RecordAuthTestNetwork) admit(signer testConfigDevice, device testConfigDevice, capabilities uint32) {
	self.net.t.Helper()
	self.net.admitDevice(signer, device, capabilities)
	self.devices[device.sidecarId] = device
}

// Makes a tag memberId owns, whose agents its devices admit and it sponsors.
func (self *RecordAuthTestNetwork) AddTag(memberId Id) Id {
	self.net.t.Helper()
	tagId := testConfigId("agents of " + memberId.String())
	self.net.withTagOwner(tagId, memberId)
	return tagId
}

// Admits an agent under tagId by signerId, a device of the tag's owner.
func (self *RecordAuthTestNetwork) AdmitAgent(signerId Id, tagId Id, sidecarId Id, key ed25519.PrivateKey) {
	self.net.t.Helper()
	agent := testConfigDevice{sidecarId: sidecarId, key: key}
	notAfter := self.net.timeMs + 240*testConfigHourMs
	self.net.mustPost(self.devices[signerId], bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.net.admission(agent, []Id{tagId}, false, notAfter, 0))
	self.devices[sidecarId] = agent
}

// Creates signerId's member's vault, answering its position.
func (self *RecordAuthTestNetwork) CreateVault(signerId Id, vaultId Id) uint64 {
	self.net.t.Helper()
	self.net.mustPost(self.devices[signerId], bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	return self.net.n
}

// Makes sidecarId an admin of repoId, by signerId, which is one.
func (self *RecordAuthTestNetwork) AddRepoAdmin(signerId Id, repoId Id, sidecarId Id) uint64 {
	self.net.t.Helper()
	self.net.mustPost(self.devices[signerId], bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: self.net.header(), RepoId: repoId.Bytes(), SidecarId: sidecarId.Bytes(),
		Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	return self.net.n
}

// Revokes sidecarId by signerId as lost, or as compromised from sinceN on where that is not zero.
func (self *RecordAuthTestNetwork) Revoke(signerId Id, sidecarId Id, sinceN uint64) uint64 {
	self.net.t.Helper()
	statement := self.net.revocation(self.devices[sidecarId], bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)
	if sinceN != 0 {
		statement = self.net.compromise(self.devices[sidecarId], sinceN)
	}
	self.net.mustPost(self.devices[signerId], bridge.SignedType_SIGNED_SIDECAR_REVOKE, statement)
	return self.net.n
}

// The row of a device the network admitted as its config log has it now, with when it was removed.
func (self *RecordAuthTestNetwork) DeviceRow(sidecarId Id) *bridge.SidecarRow {
	self.net.t.Helper()
	row := self.net.log.State().SidecarRow(sidecarId)
	if row == nil {
		self.net.t.Fatal("the network never admitted the device")
	}
	return row
}

// Publishes a base that leaves the fold where it is, as every saved config head does (ConfigWriter.SaveHead).
func (self *RecordAuthTestNetwork) SaveConfig() uint64 {
	self.net.t.Helper()
	base := self.net.log.State().Base()
	rowsBytes, err := self.net.source.Rows(self.net.networkId, base.GetRowsSha256())
	if err != nil {
		self.net.t.Fatal(err)
	}
	// the last base's own rows, whose tail every reader applies again
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(rowsBytes, rows); err != nil {
		self.net.t.Fatal(err)
	}
	if verdict := self.net.pushBase(self.net.owner, rows, base.GetFoldedThrough(), base.GetConfigVersion()+1, base.GetThreshold()); !verdict.Accepted() {
		self.net.t.Fatal(verdict.Refusal)
	}
	// a device that starts reads this base, or the test says nothing
	if _, err := RestoreConfigLog(testConfigLogSettings(), self.net.log.Retained(), self.net.source); err != nil {
		self.net.t.Fatal(err)
	}
	return self.net.n
}

// Publishes a base that folds through the tip, as §7.9's fold does.
func (self *RecordAuthTestNetwork) FoldConfig() uint64 {
	self.net.t.Helper()
	if verdict := self.net.fold(self.net.owner, self.net.n, self.net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		self.net.t.Fatal(verdict.Refusal)
	}
	return self.net.n
}

// The time of the log's newest entry.
func (self *RecordAuthTestNetwork) Now() time.Time {
	return time.UnixMilli(self.net.timeMs)
}

// One pass of what the record's loop says of the member's removed devices (record_judged_word.go).
func RecordGiveWords(t testing.TB, record *SidecarRecord) {
	t.Helper()
	if err := record.accounting.giveWords(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The rights a process that never stopped judges by.
func (self *RecordAuthTestNetwork) Running() RecordAuthView {
	return self.auth(self.net.log)
}

// The rights a device judges by after a start: the log it kept, or a new device fetched, read again from its newest
// base.
func (self *RecordAuthTestNetwork) Started() RecordAuthView {
	self.net.t.Helper()
	log, err := RestoreConfigLog(testConfigLogSettings(), self.net.log.Retained(), self.net.source)
	if err != nil {
		self.net.t.Fatal(err)
	}
	return self.auth(log)
}

func (self *RecordAuthTestNetwork) auth(log *ConfigLog) RecordAuthView {
	return newConfigRecordAuth(log.State(), time.UnixMilli(self.net.timeMs))
}
