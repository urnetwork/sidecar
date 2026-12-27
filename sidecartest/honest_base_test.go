package sidecartest

// No base that a config writer makes of a log is refused, by api or by any reader, whatever the log holds: random logs of
// people, roles, numbers of signatures, removals, devices, delegations, keys, designations, enclave tags and proposals
// left open, folded at random (DESIGN §7.9's base row; sidecar's config_base_log_part.go). On T2's admission suite, every
// reader compared at each base.

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network that changes at random, by statements its own people may sign.
type testHonestLog struct {
	*AdmissionNet
	random *rand.Rand
	// each member's first device, in the order they joined, the owner's first; removed ones leave
	people      []*AdmissionDevice
	delegations []*AdmissionDelegation
	// how often each kind of change landed
	landed map[string]int
	count  int
}

// The devices of the Owners and Admins, the owner's first.
func (self *testHonestLog) signers() []*AdmissionDevice {
	return slices.DeleteFunc(slices.Clone(self.people), func(device *AdmissionDevice) bool {
		role := self.State().Member(device.MemberId).GetRole()
		return role != bridge.MemberRole_MEMBER_ROLE_OWNER && role != bridge.MemberRole_MEMBER_ROLE_ADMIN
	})
}

// Lands a statement that needs the network's number of signatures: signed alone where one does, else proposed and
// cosigned by as many as are at hand beside targets. Left open where that is too few, or where leave asks for it.
// Answers whether it took effect.
func (self *testHonestLog) authority(signedType bridge.SignedType, body func() proto.Message, targets []sidecar.Id, leave bool) bool {
	signers := slices.DeleteFunc(self.signers(), func(device *AdmissionDevice) bool { return slices.Contains(targets, device.MemberId) })
	k, _ := self.State().Threshold()
	if len(signers) == 0 {
		return false
	}
	if k == 1 {
		self.MustLand(self.Sign(signers[0], signedType, body()))
		return true
	}
	proposalId, _ := self.Propose(signers[0], signedType, body())
	if leave {
		self.landed["left open"] += 1
		return false
	}
	for _, signer := range signers[1:min(k, len(signers))] {
		if self.MustLand(self.Sign(signer, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, self.Cosign(proposalId))).Completed() {
			self.landed["completed proposal"] += 1
			return true
		}
	}
	self.landed["left open"] += 1
	return false
}

// Another AdminSet: the owner, up to four Admins, an IT admin or a Network admin at times, and any number of signatures
// that many take. Answers whether it took effect.
func (self *testHonestLog) roles(leave bool) bool {
	admins := []sidecar.Id{}
	others := []sidecar.Id{}
	for _, i := range self.random.Perm(len(self.people) - 1) {
		memberId := self.people[i+1].MemberId
		if len(admins) < 4 && self.random.IntN(2) == 0 {
			admins = append(admins, memberId)
		} else {
			others = append(others, memberId)
		}
	}
	threshold := uint32(self.random.IntN(2))
	if n := len(admins) + 1; 2 < n {
		if threshold = uint32(1 + self.random.IntN(n)); threshold == 1 {
			threshold = 0
		}
	}
	body := func() proto.Message {
		set := self.AdminSet([]sidecar.Id{self.Owner().MemberId}, admins, threshold)
		for i, memberId := range others {
			switch i {
			case 0:
				set.ItAdmins = append(set.ItAdmins, memberId.Bytes())
			case 1:
				set.NetworkAdmins = append(set.NetworkAdmins, memberId.Bytes())
			}
		}
		return set
	}
	before, _ := self.State().Threshold()
	targets := []sidecar.Id{}
	for _, device := range self.people[1:] {
		role := self.State().Member(device.MemberId).GetRole()
		if (role == bridge.MemberRole_MEMBER_ROLE_ADMIN) != slices.Contains(admins, device.MemberId) || slices.Contains(others, device.MemberId) {
			targets = append(targets, device.MemberId)
		}
	}
	if !self.authority(bridge.SignedType_SIGNED_ADMIN_SET, body, targets, leave) {
		return false
	}
	if after, _ := self.State().Threshold(); before < after {
		self.landed["more signatures"] += 1
	} else if after < before {
		self.landed["fewer signatures"] += 1
	}
	return true
}

// Lands one change, or a base.
func (self *testHonestLog) step() {
	self.t.Helper()
	self.count += 1
	label := fmt.Sprintf("change %d", self.count)
	owner := self.Owner()
	kinds := []string{"person", "person", "device", "roles", "roles", "open proposal", "person removed", "device revoked", "delegation",
		"delegation revoked", "recovery key", "key", "indexer", "enclave", "settings", "fold", "fold"}
	kind := kinds[self.random.IntN(len(kinds))]
	landed := false
	// a member outside the AdminSet, who signs for themselves
	member := func() *AdmissionDevice {
		plain := slices.DeleteFunc(slices.Clone(self.people), func(device *AdmissionDevice) bool {
			return self.State().Member(device.MemberId).GetRole() != bridge.MemberRole_MEMBER_ROLE_MEMBER
		})
		if len(plain) == 0 {
			return nil
		}
		return plain[self.random.IntN(len(plain))]
	}
	switch kind {
	case "person":
		_, device := self.ConsentedMember(label)
		self.people, landed = append(self.people, device), true
	case "device":
		if device := member(); device != nil {
			self.AdmitDevice(device, self.Device(label, device.MemberId), 0)
			landed = true
		}
	case "roles":
		landed = self.roles(false)
	case "open proposal":
		landed = self.roles(true)
	case "person removed":
		if 3 < len(self.people) {
			i := 1 + self.random.IntN(len(self.people)-1)
			memberId := self.people[i].MemberId
			if landed = self.authority(bridge.SignedType_SIGNED_MEMBER_REVOKE, func() proto.Message { return self.MemberRevoke(memberId) },
				[]sidecar.Id{memberId}, false); landed {
				self.people = slices.Delete(self.people, i, i+1)
			}
		}
	case "device revoked":
		if device := member(); device != nil {
			extra := self.Device(label, device.MemberId)
			self.AdmitDevice(device, extra, 0)
			self.MustLand(self.Sign(device, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				self.Revocation(extra, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)))
			landed = true
		}
	case "delegation":
		notAfter := self.Clock().Now().Add(24 * time.Hour).UnixMilli()
		self.delegations = append(self.delegations, self.Delegate(owner, label, []sidecar.Id{self.Id("a tag")}, 2, notAfter))
		landed = true
	case "delegation revoked":
		if 0 < len(self.delegations) {
			delegation := self.delegations[0]
			self.delegations = self.delegations[1:]
			self.MustLand(self.Sign(owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, self.DelegationRevoke(delegation.Id, 0)))
			landed = true
		}
	case "recovery key":
		if device := member(); device != nil {
			self.MustLand(self.Sign(device, bridge.SignedType_SIGNED_RECOVERY_BIND, self.RecoveryBind(self.RecoveryKey(device.MemberId, label))))
			landed = true
		}
	case "key":
		// a member whose key is all it ever files, since a presence key covers what its devices sign after
		_, device := self.ConsentedMember(label)
		self.RegisterPresenceKey(device, NewFixturePresenceKey(label, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256), nil)
		landed = true
	case "indexer":
		if device := member(); device != nil {
			self.MustLand(self.Sign(device, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
				Header: self.Header(), SidecarId: device.SidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_MEMBER,
				SealedServices: []byte("sealed services: opened only by a config reader"),
			}))
			landed = true
		}
	case "enclave":
		if device := member(); device != nil {
			if !self.State().AuthFeatureOn(sidecar.AuthFeatureEnclaves) {
				self.SetServiceSettings(&protocol.ServiceSettings{AuthFeatures: uint32(sidecar.AuthFeatureEnclaves)})
			}
			tags := []sidecar.Id{sidecar.EnclaveTagAtom(), sidecar.EnclaveIdTagAtom(self.Id(label))}
			admit := self.Admission(self.Device(label, sidecar.Id{}), tags, false, self.Clock().Now().Add(time.Hour).UnixMilli(),
				uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE))
			admit.MemberId = device.MemberId.Bytes()
			self.MustLand(self.Sign(device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit))
			landed = true
		}
	case "settings":
		// a base that keeps the fold, its tail the changes since; a value no earlier one set, so there is something to save
		landed = self.SetServiceSettings(&protocol.ServiceSettings{WitnessBoundHours: uint32(24 + self.count)}) != nil
	case "fold":
		openIds := self.State().OpenProposalIds()
		landed = self.FoldIfAny(true) != nil
		if landed && 0 < len(openIds) {
			self.landed["fold across an open proposal"] += 1
		}
	}
	if landed {
		self.landed[kind] += 1
	}
}

// A log of count random changes from seed, whose every base api and every reader took (AdmissionNet fails the test where
// one didn't).
func newTestHonestLog(t *testing.T, seed uint64, count int) *testHonestLog {
	t.Helper()
	net := NewAdmissionNet(t, admissionT2Tier(t))
	t.Cleanup(net.Close)
	net.CompareEveryEntry(false)
	// whoever signs a Delegation owns its tags
	net.SetTagOwners(map[sidecar.Id]sidecar.Id{net.Id("a tag"): net.Owner().MemberId})
	log := &testHonestLog{AdmissionNet: net, random: rand.New(rand.NewPCG(seed, 0x6261736573)), people: []*AdmissionDevice{net.Owner()}, landed: map[string]int{}}
	for range count {
		log.step()
	}
	net.FoldIfAny(true)
	net.CheckAgreement()
	return log
}

// Every kind of change of testHonestLog, and what only some logs reach.
var testHonestLogKinds = []string{"person", "device", "roles", "person removed", "device revoked", "delegation", "delegation revoked",
	"recovery key", "key", "indexer", "enclave", "settings", "fold", "left open", "completed proposal", "more signatures", "fewer signatures",
	"fold across an open proposal"}

func TestEveryBaseAWriterMakesIsTaken(t *testing.T) {
	landed := map[string]int{}
	for seed := range uint64(6) {
		log := newTestHonestLog(t, seed, 80)
		t.Logf("seed %d: %d entries, %d readers", seed, log.Applied(), log.ReaderCount())
		for kind, count := range log.landed {
			landed[kind] += count
		}
	}
	for _, kind := range testHonestLogKinds {
		if landed[kind] == 0 {
			t.Errorf("no log holds %q: %v", kind, landed)
		}
	}
}
