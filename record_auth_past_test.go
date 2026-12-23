// What the rows say of a past position against what the state of that position said (record_auth_past.go), over
// generated config logs whose bases drop every earlier state.

package sidecar

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many logs TestVaultRightAtAPastPositionMatchesItsState generates, and RECORD_PAST_LOGS for a longer run.
const testRecordPastLogs = 200

// What a generated log's member devices, agents and paired devices are: the counts of each question's answers, by what
// the state of the position said.
type testRecordPastCounts struct {
	compared int
	// by question, then the state's answer, then the rows'
	answers map[string]map[bool]map[recordPastAnswer]int
	// yes where the state said no, by the reason the rows leave out
	loose map[string]int
	// positions a compromise reaches, which are refused before the right is asked
	voided int
	kinds  map[string]int
}

// One generated log: three vaults, whose owners' devices, agents and paired devices come, stand and end by random
// statements between random bases.
type testRecordPastLog struct {
	net         *testConfigNet
	random      *rand.Rand
	views       map[uint64]*configRecordAuth
	devices     []testConfigDevice
	kinds       map[Id]string
	firsts      []testConfigDevice
	tagIds      []Id
	vaultIds    []Id
	createdAt   map[Id]uint64
	delegations []*testConfigDelegation
	deletions   map[Id]Id
	count       int
}

func (self *testRecordPastLog) pick(count int) int {
	return self.random.IntN(count)
}

func (self *testRecordPastLog) label(kind string) string {
	self.count += 1
	return fmt.Sprintf("past %s %d", kind, self.count)
}

// Keeps what the state at the tip says.
func (self *testRecordPastLog) keep() {
	state := self.net.log.State()
	self.views[self.net.n] = newConfigRecordAuth(state, time.UnixMilli(state.TimeMs())).(*configRecordAuth)
}

func (self *testRecordPastLog) post(signer testConfigDevice, signedType bridge.SignedType, body proto.Message) bool {
	accepted := self.net.post(signer, signedType, body).Accepted()
	self.keep()
	return accepted
}

func (self *testRecordPastLog) add(device testConfigDevice, kind string) {
	self.devices = append(self.devices, device)
	self.kinds[device.sidecarId] = kind
}

func newTestRecordPastLog(t *testing.T, seed uint64) *testRecordPastLog {
	self := &testRecordPastLog{
		net: newTestConfigNet(t), random: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
		views: map[uint64]*configRecordAuth{}, kinds: map[Id]string{}, createdAt: map[Id]uint64{}, deletions: map[Id]Id{},
	}
	for i := range 3 {
		first := self.net.owner
		if i != 0 {
			_, first = self.net.consentedMember(self.label("member"))
		}
		self.add(first, "first device")
		self.firsts = append(self.firsts, first)
		tagId := testConfigId(self.label("tag"))
		self.net.withTagOwner(tagId, first.memberId)
		self.tagIds = append(self.tagIds, tagId)
		vaultId := testConfigId(self.label("vault"))
		if !self.post(first, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: self.net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		}) {
			t.Fatalf("seed %d: the vault is not created", seed)
		}
		self.vaultIds = append(self.vaultIds, vaultId)
		self.createdAt[vaultId] = self.net.n
	}
	return self
}

// One random statement, base or wait.
func (self *testRecordPastLog) step() {
	net := self.net
	self.net.wait(int64(self.pick(3)) * testConfigHourMs)
	member := self.pick(len(self.firsts))
	first, tagId, vaultId := self.firsts[member], self.tagIds[member], self.vaultIds[member]
	target := self.devices[self.pick(len(self.devices))]
	switch self.pick(20) {
	case 0, 1:
		signer, capabilities := self.devices[self.pick(len(self.devices))], uint32(0)
		if self.pick(4) == 0 {
			capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		}
		device := net.device(self.label("device"), signer.memberId)
		if self.pick(2) == 0 {
			signer = net.owner
		}
		if self.post(signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, capabilities)) {
			self.add(device, "device")
		}
	case 2:
		device := net.device(self.label("ephemeral"), first.memberId)
		if self.post(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, true, net.timeMs+int64(1+self.pick(200))*testConfigHourMs, 0)) {
			self.add(device, "ephemeral")
		}
	case 3, 4:
		device := net.device(self.label("agent"), Id{})
		if self.post(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, []Id{tagId}, self.pick(2) == 0, net.timeMs+int64(1+self.pick(200))*testConfigHourMs, 0)) {
			self.add(device, "agent")
		}
	case 5:
		statement, delegation := net.delegationStatement(self.label("delegation"), []Id{self.tagIds[0]}, 4, net.timeMs+240*testConfigHourMs)
		verdict := net.post(net.owner, bridge.SignedType_SIGNED_DELEGATION, statement)
		self.keep()
		if verdict.Accepted() {
			delegation.id = append([]byte(nil), verdict.StatementId[:]...)
			self.delegations = append(self.delegations, delegation)
		}
	case 6:
		if len(self.delegations) == 0 {
			return
		}
		delegation := self.delegations[self.pick(len(self.delegations))]
		device := net.device(self.label("delegated agent"), Id{})
		accepted := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, device, false, delegation.notAfter)).Accepted()
		self.keep()
		if accepted {
			self.add(device, "delegated agent")
		}
	case 7:
		if len(self.delegations) == 0 {
			return
		}
		// a leaked bundle parks what it admitted since
		delegation := self.delegations[self.pick(len(self.delegations))]
		self.post(net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, net.delegationRevoke(delegation.id, 1+uint64(self.pick(int(net.n)))))
	case 8:
		sponsor := self.firsts[self.pick(len(self.firsts))]
		self.post(net.owner, bridge.SignedType_SIGNED_SPONSOR_SET,
			&protocol.SponsorSet{Header: net.header(), SidecarId: target.sidecarId.Bytes(), SponsorMemberId: sponsor.memberId.Bytes()})
	case 9:
		device := net.device(self.label("paired"), net.ownerMemberId)
		if self.post(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, configCapabilityPaired)) {
			self.add(device, "paired")
		}
	case 10, 11:
		self.post(first, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.ownerConfirm(target))
	case 12:
		reason := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
		if self.kinds[target.sidecarId] == "paired" && self.pick(2) == 0 {
			reason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED
		}
		self.post(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(target, reason))
	case 13:
		self.post(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(target, 1+uint64(self.pick(int(net.n)))))
	case 14, 15:
		self.post(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: target.sidecarId.Bytes()})
	case 16:
		if net.log.State().Suspended(target.sidecarId) {
			self.post(net.owner, bridge.SignedType_SIGNED_UNSUSPEND,
				&bridge.Unsuspend{Header: net.header(), Subject: target.sidecarId.Bytes(), SuspendId: aclTestSuspendId("past")})
			return
		}
		self.post(net.owner, bridge.SignedType_SIGNED_SUSPEND,
			&bridge.Suspend{Header: net.header(), Subject: target.sidecarId.Bytes(), SuspendId: aclTestSuspendId("past")})
	case 17:
		if self.pick(4) != 0 {
			return
		}
		if deletionId, deleted := self.deletions[vaultId]; deleted {
			if self.post(first, bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{Header: net.header(), RepoId: vaultId.Bytes(), DeletionId: deletionId.Bytes()}) {
				delete(self.deletions, vaultId)
			}
			return
		}
		deletionId := testConfigId(self.label("deletion"))
		if self.post(first, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: net.header(), RepoId: vaultId.Bytes(), DeletionId: deletionId.Bytes()}) {
			self.deletions[vaultId] = deletionId
		}
	case 18:
		if self.pick(4) == 0 {
			self.post(first, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{Header: net.header(), RepoId: vaultId.Bytes(), Subject: target.sidecarId.Bytes()})
		} else if self.pick(3) == 0 {
			net.withAclRows(func(rows *protocol.AclRows) {
				rows.Rules = append(rows.Rules, &protocol.AclRule{
					RuleId:   testConfigId(self.label("rule")).Bytes(),
					SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()},
					Targets:  []*protocol.AclTarget{aclRepoTarget(vaultId)},
					Actions:  []uint32{uint32(protocol.AclAction_ACL_ACTION_DEPOSIT)},
				})
			})
			self.keep()
		}
	default:
		self.fold()
	}
}

// A base at the tip over everything before it.
func (self *testRecordPastLog) fold() {
	self.net.fold(self.net.owner, self.net.n, self.net.log.State().Base().GetConfigVersion()+1)
	self.keep()
}

// Compares every position of every vault with the rows a device that starts now holds.
func (self *testRecordPastLog) compare(t *testing.T, seed uint64, counts *testRecordPastCounts) {
	log, err := RestoreConfigLog(testConfigLogSettings(), self.net.log.Retained(), self.net.source)
	if err != nil {
		t.Fatal(err)
	}
	started := newConfigRecordAuth(log.State(), time.UnixMilli(self.net.timeMs)).(*configRecordAuth)
	for _, device := range self.devices {
		counts.kinds[self.kinds[device.sidecarId]] += 1
	}
	for _, vaultId := range self.vaultIds {
		if got := started.vaultRightAt(vaultId, self.firsts[0].sidecarId, self.createdAt[vaultId]-1); got != (recordPastRight{}) {
			t.Errorf("seed %d: before the vault, the rows say %v", seed, got)
		}
		for position := self.createdAt[vaultId]; position <= self.net.n; position += 1 {
			state := self.views[position]
			if state == nil {
				continue
			}
			for _, device := range self.devices {
				if since, compromised := started.CompromisedSince(device.sidecarId); compromised && since <= position {
					counts.voided += 1
					continue
				}
				got := started.vaultRightAt(vaultId, device.sidecarId, position)
				receipts := state.ReceiptOnly(vaultId, device.sidecarId)
				counts.compared += 1
				for _, question := range []struct {
					name string
					want bool
					got  recordPastAnswer
				}{
					{name: "writes", want: state.Writes(vaultId, device.sidecarId), got: got.writes},
					{name: "deposits", want: state.Deposits(vaultId, device.sidecarId) && !receipts, got: got.deposits},
					{name: "receipts", want: receipts, got: got.receipts},
				} {
					counts.answers[question.name][question.want][question.got] += 1
					switch {
					case question.want && question.got == recordPastNo:
						t.Errorf("seed %d: at %d of %d the rows deny that the %s %s, which its state gave it: %v",
							seed, position, self.net.n, self.kinds[device.sidecarId], question.name, started.state.SidecarRow(device.sidecarId))
					case !question.want && question.got == recordPastYes:
						reason := testRecordPastLeftOut(state, started, vaultId, device.sidecarId, position)
						if reason == "" {
							t.Errorf("seed %d: at %d of %d the rows say that the %s %s, which its state did not give it: %v",
								seed, position, self.net.n, self.kinds[device.sidecarId], question.name, started.state.SidecarRow(device.sidecarId))
						}
						counts.loose[reason] += 1
					}
				}
			}
		}
	}
}

// Why the rows say yes where the state of the position said no: one of the three things they leave out, and only while
// they really do; "" for none.
func testRecordPastLeftOut(state *configRecordAuth, started *configRecordAuth, vaultId Id, sidecarId Id, position uint64) string {
	then, now := state.acl.sidecarState(sidecarId), started.acl.sidecarState(sidecarId)
	switch {
	case then.suspended && !now.suspended:
		return "a lifted Suspend"
	case state.acl.repos[vaultId].deleted && !recordDeletedAt(started.acl.repos[vaultId].row.GetDeletion(), position):
		return "a replaced deletion"
	case then.tagged && (!then.hasOwner || then.owner != state.acl.repos[vaultId].ownerId) && now.owner != then.owner:
		return "a sponsor changed back"
	}
	return ""
}

// Property: at every position since a vault's creation, a device that started at the newest base reads from the rows
// what the state of that position said of each sidecar. The rows never deny a right the state gave, which would hide
// what an honest device wrote, and they give one it did not only for the three things the file header says they leave
// out. A position a compromise reaches is refused before the right is asked.
func TestVaultRightAtAPastPositionMatchesItsState(t *testing.T) {
	logs := testRecordPastLogs
	if value := os.Getenv("RECORD_PAST_LOGS"); value != "" {
		count, err := strconv.Atoi(value)
		if err != nil {
			t.Fatal(err)
		}
		logs = count
	}
	counts := &testRecordPastCounts{answers: map[string]map[bool]map[recordPastAnswer]int{}, loose: map[string]int{}, kinds: map[string]int{}}
	for _, name := range []string{"writes", "deposits", "receipts"} {
		counts.answers[name] = map[bool]map[recordPastAnswer]int{false: {}, true: {}}
	}
	for seed := uint64(1); seed <= uint64(logs) && !t.Failed(); seed += 1 {
		log := newTestRecordPastLog(t, seed)
		for range 80 {
			log.step()
		}
		// a restored vault can be judged; one still deleted answers nothing
		for i, vaultId := range log.vaultIds {
			if deletionId, deleted := log.deletions[vaultId]; deleted {
				log.post(log.firsts[i], bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{Header: log.net.header(), RepoId: vaultId.Bytes(), DeletionId: deletionId.Bytes()})
			}
		}
		log.fold()
		log.fold()
		log.compare(t, seed, counts)
	}
	t.Logf("%d logs, %d rights compared, %d positions reached by a compromise; sidecars %v", logs, counts.compared, counts.voided, counts.kinds)
	for name, byState := range counts.answers {
		t.Logf("%s: the state said yes, the rows %v; the state said no, the rows %v", name, byState[true], byState[false])
	}
	t.Logf("yes for a no of the state, by what the rows leave out: %v", counts.loose)
	for name, byState := range counts.answers {
		if byState[true][recordPastYes] == 0 || byState[false][recordPastNo] == 0 {
			t.Errorf("the logs do not reach every case of %s: %v", name, byState)
		}
	}
	if counts.voided == 0 || len(counts.loose) != 3 || len(counts.kinds) != 6 {
		t.Errorf("the logs do not reach every case: %d voided, loose %v, sidecars %v", counts.voided, counts.loose, counts.kinds)
	}
}
