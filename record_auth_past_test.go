// What the rows say of a past position against what the state of that position said (record_auth_past.go), over
// generated config logs whose bases drop every earlier state.

package sidecar

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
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
	logs     int
	compared int
	// by question, then the state's answer, then the rows'
	answers map[string]map[bool]map[recordPastAnswer]int
	// yes where the state said no, by the reason the rows leave out
	loose map[string]int
	// positions a compromise reaches, which are refused before the right is asked
	voided int
	// what the logs' own statements did, by testRecordPastEvents
	events map[string]int
	kinds  map[string]int
}

// What every run of the generator has to reach, or its comparison proves nothing about it.
var testRecordPastEvents = []string{
	"admitted", "consented by its owner", "confirmed by an admin", "removed", "unpaired", "paired again", "joined in full",
	"compromised", "parked", "park lifted", "suspended", "suspension lifted", "sponsor changed", "delegation revoked", "vault deleted",
	"vault restored", "vault shared", "deposits by a rule", "role changed", "member removed", "member admitted again", "base",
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
	events      map[string]int
	// the vault owners removed from the network, by their place in firsts
	gone  map[int]bool
	count int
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
	parked := self.parked()
	accepted := self.net.post(signer, signedType, body).Accepted()
	self.keep()
	now := self.parked()
	for sidecarId := range now {
		if !parked[sidecarId] {
			self.events["parked"] += 1
		}
	}
	for sidecarId := range parked {
		if !now[sidecarId] && self.net.log.State().SidecarRow(sidecarId).GetRevokedAt() == 0 {
			self.events["park lifted"] += 1
		}
	}
	return accepted
}

// Posts and counts event where the statement took effect.
func (self *testRecordPastLog) act(event string, signer testConfigDevice, signedType bridge.SignedType, body proto.Message) bool {
	accepted := self.post(signer, signedType, body)
	if accepted {
		self.events[event] += 1
	}
	return accepted
}

// The sidecars that stand parked, neither admitted again nor revoked.
func (self *testRecordPastLog) parked() map[Id]bool {
	parked := map[Id]bool{}
	for _, device := range self.devices {
		if row := self.net.log.State().SidecarRow(device.sidecarId); row.GetParkedAt() != 0 && row.GetRevokedAt() == 0 {
			parked[device.sidecarId] = true
		}
	}
	return parked
}

// A member of the vaults' owners but the network's leaves, or comes back with a new first device, or gets another role.
func (self *testRecordPastLog) stepMember(member int) {
	net, first := self.net, self.firsts[member]
	admit := func(role bridge.MemberRole) *protocol.MemberAdmit {
		return &protocol.MemberAdmit{Header: net.header(), MemberId: first.memberId.Bytes(), Role: role}
	}
	switch {
	case member == 0:
	case self.gone[member]:
		if !self.act("member admitted again", net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, admit(bridge.MemberRole_MEMBER_ROLE_MEMBER)) {
			return
		}
		delete(self.gone, member)
		device := net.device(self.label("first device again"), first.memberId)
		if self.act("admitted", net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))) {
			self.add(device, "first device")
			self.firsts[member] = device
		}
	case self.pick(4) == 0:
		if self.act("member removed", net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: first.memberId.Bytes()}) {
			self.gone[member] = true
		}
	default:
		roles := []bridge.MemberRole{bridge.MemberRole_MEMBER_ROLE_MEMBER, bridge.MemberRole_MEMBER_ROLE_AUDITOR, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN}
		role := roles[self.pick(len(roles))]
		if net.log.State().Member(first.memberId).GetRole() != role {
			self.act("role changed", net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, admit(role))
		}
	}
}

// The same key admitted a second time, which only a paired device can be (config_admit.go's canAdmitSidecar): paired
// again after its unpairing, or in full by its network's join, for which a store indexer stands a moment.
func (self *testRecordPastLog) stepPaired(target testConfigDevice) {
	net := self.net
	row := net.log.State().SidecarRow(target.sidecarId)
	if self.kinds[target.sidecarId] != "paired" {
		return
	}
	if row.GetRevokedAt() != 0 {
		self.act("paired again", net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(target, nil, false, 0, configCapabilityPaired))
		return
	}
	if self.pick(2) == 0 {
		self.act("unpaired", net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(target, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
		return
	}
	store := net.device(self.label("store"), net.ownerMemberId)
	if !self.act("admitted", net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(store, nil, false, 0, 0)) {
		return
	}
	self.add(store, "device")
	if !self.post(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, store, testConfigSealKey(3))) {
		return
	}
	self.act("joined in full", net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(target, nil, false, 0, 0))
	self.post(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(store, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
}

func (self *testRecordPastLog) add(device testConfigDevice, kind string) {
	self.devices = append(self.devices, device)
	self.kinds[device.sidecarId] = kind
}

func newTestRecordPastLog(t *testing.T, seed uint64) *testRecordPastLog {
	self := &testRecordPastLog{
		net: newTestConfigNet(t), random: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
		views: map[uint64]*configRecordAuth{}, kinds: map[Id]string{}, createdAt: map[Id]uint64{}, deletions: map[Id]Id{},
		events: map[string]int{}, gone: map[int]bool{},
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
	act := self.pick(24)
	if target.sidecarId == net.owner.sidecarId && slices.Contains([]int{12, 13, 16}, act) {
		// the network's one config writer stays, or nothing after it is signed
		return
	}
	switch act {
	case 0, 1:
		signer, capabilities := self.devices[self.pick(len(self.devices))], uint32(0)
		if self.pick(4) == 0 {
			capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		}
		device := net.device(self.label("device"), signer.memberId)
		if self.pick(2) == 0 {
			signer = net.owner
		}
		if self.act("admitted", signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, capabilities)) {
			self.add(device, "device")
		}
	case 2:
		device := net.device(self.label("ephemeral"), first.memberId)
		if self.act("admitted", first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, true, net.timeMs+int64(1+self.pick(200))*testConfigHourMs, 0)) {
			self.add(device, "ephemeral")
		}
	case 3, 4:
		device := net.device(self.label("agent"), Id{})
		if self.act("admitted", first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, []Id{tagId}, self.pick(2) == 0, net.timeMs+int64(1+self.pick(200))*testConfigHourMs, 0)) {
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
			self.events["admitted"] += 1
			self.add(device, "delegated agent")
		}
	case 7:
		if len(self.delegations) == 0 {
			return
		}
		// a leaked bundle parks what it admitted since
		delegation := self.delegations[self.pick(len(self.delegations))]
		self.act("delegation revoked", net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, net.delegationRevoke(delegation.id, 1+uint64(self.pick(int(net.n)))))
	case 8:
		sponsor := self.firsts[self.pick(len(self.firsts))]
		self.act("sponsor changed", net.owner, bridge.SignedType_SIGNED_SPONSOR_SET,
			&protocol.SponsorSet{Header: net.header(), SidecarId: target.sidecarId.Bytes(), SponsorMemberId: sponsor.memberId.Bytes()})
	case 9:
		device := net.device(self.label("paired"), net.ownerMemberId)
		if self.act("admitted", net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, configCapabilityPaired)) {
			self.add(device, "paired")
		}
	case 10, 11:
		self.act("consented by its owner", first, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.ownerConfirm(target))
	case 12:
		self.act("removed", net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(target, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	case 13:
		self.act("compromised", net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(target, 1+uint64(self.pick(int(net.n)))))
	case 14, 15:
		self.act("confirmed by an admin", net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: target.sidecarId.Bytes()})
	case 16:
		if net.log.State().Suspended(target.sidecarId) {
			self.act("suspension lifted", net.owner, bridge.SignedType_SIGNED_UNSUSPEND,
				&bridge.Unsuspend{Header: net.header(), Subject: target.sidecarId.Bytes(), SuspendId: aclTestSuspendId("past")})
			return
		}
		self.act("suspended", net.owner, bridge.SignedType_SIGNED_SUSPEND,
			&bridge.Suspend{Header: net.header(), Subject: target.sidecarId.Bytes(), SuspendId: aclTestSuspendId("past")})
	case 17:
		if self.pick(4) != 0 {
			return
		}
		if deletionId, deleted := self.deletions[vaultId]; deleted {
			if self.act("vault restored", first, bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{Header: net.header(), RepoId: vaultId.Bytes(), DeletionId: deletionId.Bytes()}) {
				delete(self.deletions, vaultId)
			}
			return
		}
		deletionId := testConfigId(self.label("deletion"))
		if self.act("vault deleted", first, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: net.header(), RepoId: vaultId.Bytes(), DeletionId: deletionId.Bytes()}) {
			self.deletions[vaultId] = deletionId
		}
	case 18:
		if self.pick(4) == 0 {
			self.act("vault shared", first, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{Header: net.header(), RepoId: vaultId.Bytes(), Subject: target.sidecarId.Bytes()})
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
			self.events["deposits by a rule"] += 1
		}
	case 19, 20:
		self.stepMember(member)
	case 21, 22:
		for _, device := range self.devices {
			if self.kinds[device.sidecarId] == "paired" && self.pick(2) == 0 {
				self.stepPaired(device)
				return
			}
		}
	default:
		self.fold()
	}
}

// A base at the tip over everything before it.
func (self *testRecordPastLog) fold() {
	if self.net.fold(self.net.owner, self.net.n, self.net.log.State().Base().GetConfigVersion()+1).Accepted() {
		self.events["base"] += 1
	}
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
	case then.suspended && !slices.ContainsFunc(started.acl.Rows().GetSuspensions(), func(row *protocol.AclSuspension) bool {
		return bytes.Equal(row.GetSubject(), sidecarId.Bytes()) && row.GetAt() <= position
	}):
		// also where a later Suspend stands now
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
	counts := &testRecordPastCounts{answers: map[string]map[bool]map[recordPastAnswer]int{}, loose: map[string]int{}, events: map[string]int{}, kinds: map[string]int{}}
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
			deletionId, deleted := log.deletions[vaultId]
			if !deleted {
				continue
			}
			restore := func(deletionId Id) {
				log.act("vault restored", log.firsts[i], bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{Header: log.net.header(), RepoId: vaultId.Bytes(), DeletionId: deletionId.Bytes()})
			}
			restore(deletionId)
			if seed%5 == 0 {
				// deleted twice, so the row keeps the second deletion alone
				again := testConfigId(log.label("deletion"))
				if log.act("vault deleted", log.firsts[i], bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: log.net.header(), RepoId: vaultId.Bytes(), DeletionId: again.Bytes()}) {
					restore(again)
				}
			}
		}
		log.fold()
		log.fold()
		compared := counts.compared
		log.compare(t, seed, counts)
		if counts.compared == compared {
			t.Errorf("seed %d: nothing was compared", seed)
		}
		counts.logs += 1
		for event, count := range log.events {
			counts.events[event] += count
		}
	}
	for _, event := range testRecordPastEvents {
		t.Logf("%-24s %d", event, counts.events[event])
		if counts.events[event] == 0 && !t.Failed() {
			t.Errorf("no log reaches %q", event)
		}
	}
	t.Logf("%d logs, %d rights compared, %d positions reached by a compromise; sidecars %v", counts.logs, counts.compared, counts.voided, counts.kinds)
	for name, byState := range counts.answers {
		t.Logf("%s: the state said yes, the rows %v; the state said no, the rows %v", name, byState[true], byState[false])
	}
	t.Logf("yes for a no of the state, by what the rows leave out: %v", counts.loose)
	for name, byState := range counts.answers {
		if byState[true][recordPastYes] == 0 || byState[false][recordPastNo] == 0 {
			t.Errorf("the logs do not reach every case of %s: %v", name, byState)
		}
	}
	if counts.logs != logs {
		t.Errorf("%d of %d logs were compared", counts.logs, logs)
	}
	if counts.voided == 0 || len(counts.loose) != 3 || len(counts.kinds) != 6 {
		t.Errorf("the logs do not reach every case: %d voided, loose %v, sidecars %v", counts.voided, counts.loose, counts.kinds)
	}
}
