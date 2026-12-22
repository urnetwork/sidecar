//go:build !ios_extension

// The repos granted to an agents' enclave's sponsor, through signed admission, restoration, expiry and revocation
// (DESIGN-COMPUTE §11.4, §16.6, CO-43; INTEGRATION IMP-10).

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A repo of the network's owner that subject is granted, unless role is unspecified.
func (self *testEnclaveNet) grantedRepo(label string, subject Id, role protocol.RepoGrantRole) Id {
	self.t.Helper()
	repoId := testConfigId(label)
	self.mustPost(self.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if role != protocol.RepoGrantRole_REPO_GRANT_ROLE_UNSPECIFIED {
		self.mustPost(self.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: self.header(), RepoId: repoId.Bytes(), Subject: subject.Bytes(), Role: role,
		})
	}
	return repoId
}

// Inside its signed interval the incarnation has in each repo what its sponsor is granted there and no more: nothing in
// one granted to another or to nobody, and never its administration.
func TestAgentsEnclaveSponsorGrantedRepoRights(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	anotherMember, _ := net.consentedMember("another member")
	writer, reader := protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER
	readWrite := AclEvsRead | AclEvsWrite
	want := map[Id]AclEvsRights{net.grantedRepo("written before the enclave", net.member, writer): readWrite}
	_, runner := net.sponsorVaultRunner(true)
	revokedId := net.grantedRepo("taken back", net.member, writer)
	want[revokedId] = readWrite
	want[net.grantedRepo("written after the enclave", net.member, writer)] = readWrite
	want[net.grantedRepo("read", net.member, reader)] = AclEvsRead
	want[net.grantedRepo("another member's", anotherMember, writer)] = 0
	want[net.grantedRepo("nobody's", Id{}, protocol.RepoGrantRole_REPO_GRANT_ROLE_UNSPECIFIED)] = 0
	tag := testConfigId("ordinary agent tag")
	net.withTagOwner(tag, net.member)
	tagged := net.incarnation("tagged by the sponsor")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(tagged, []Id{tag}, false, net.timeMs+time.Hour.Milliseconds(), 0))

	id := runner.sidecarId
	check := func(when string) {
		t.Helper()
		for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
			acl, err := phase.state.Acl()
			if err != nil {
				t.Fatal(err)
			}
			row := phase.state.SidecarRow(id)
			start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
			for repoId, rights := range want {
				for _, at := range []time.Time{start.Add(-time.Millisecond), start, end.Add(-time.Millisecond), end} {
					held := rights
					if at.Before(start) || !at.Before(end) {
						held = 0
					}
					for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
						if access := acl.EvsAccess(AclSidecarSubject(id), repoId, audience, at); access.Rights != held || access.Allowed != (held != 0) {
							t.Errorf("%s, %s: %v at %v for %v got %+v, want rights %v", when, phase.name, repoId, at, audience, access, held)
						}
					}
					holders, err := KeyHolders(phase.state, repoId, at)
					if err != nil || holders.Contains(GkmHolderAgent, id.Bytes()) != (held != 0) || holders.Contains(GkmHolderLeaf, id.Bytes()) {
						t.Errorf("%s, %s: holders of %v at %v are %+v, %v", when, phase.name, repoId, at, holders, err)
					}
				}
				at := time.UnixMilli(phase.state.TimeMs())
				if acl.MayDrop(id, repoId, at).Allowed {
					t.Errorf("%s, %s: a grant of %v let the enclave drop it", when, phase.name, repoId)
				}
				if slices.Contains(phase.state.RepoReaders(repoId), tagged.sidecarId) {
					t.Errorf("%s, %s: a tagged sidecar of the sponsor's reads %v", when, phase.name, repoId)
				}
			}
		}
	}
	check("granted")

	// what is taken back from the sponsor is taken back from their enclave
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{
		Header: net.header(), RepoId: revokedId.Bytes(), Subject: net.member.Bytes(),
	})
	want[revokedId] = 0
	check("taken back")

	// its revocation shrinks each repo it read at that entry
	revoked := net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		for repoId, rights := range want {
			if slices.Contains(phase.state.RepoReaders(repoId), id) || slices.Contains(phase.state.RepoWriters(repoId), id) {
				t.Errorf("%s: a revoked incarnation still reaches %v", phase.name, repoId)
			}
			if shrunkAt := phase.state.ShrunkAt(repoId); rights != 0 && shrunkAt != revoked.Pin.GetVersion() {
				t.Errorf("%s: %v shrank at %d, want the revocation at %d", phase.name, repoId, shrunkAt, revoked.Pin.GetVersion())
			}
		}
	}
}

// The engine's repo checks allow the clock skew at both ends of an enclave's interval, so its own daemon serves it from
// its admission on, and no further out than the skew.
func TestAgentsEnclaveEngineAllowsSkewAtBothEnds(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	repoId := net.grantedRepo("granted", net.member, protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER)
	vaultId, runner := net.sponsorVaultRunner(true)
	id, skew := runner.sidecarId, DefaultAclEngineSettings().ClockSkew
	if skew <= 0 {
		t.Fatal("the engine allows no skew")
	}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		acl, err := phase.state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		engine := NewAclEngine(id, nil, nil, nil)
		if err := engine.Install(acl, nil); err != nil {
			t.Fatal(err)
		}
		row := phase.state.SidecarRow(id)
		start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
		for _, check := range []struct {
			at      time.Time
			allowed bool
		}{
			{at: start.Add(-skew - time.Millisecond), allowed: false},
			{at: start.Add(-skew), allowed: true},
			{at: start, allowed: true},
			{at: start.Add(skew / 2), allowed: true},
			{at: end, allowed: true},
			{at: end.Add(skew - time.Millisecond), allowed: true},
			{at: end.Add(skew), allowed: false},
		} {
			for _, id := range []Id{repoId, vaultId} {
				write := engine.Check(AclSidecarSubject(runner.sidecarId), protocol.AclAction_ACL_ACTION_WRITE, AclResource{Kind: AclResourceRepo, RepoId: id}, check.at)
				if write.Allowed != check.allowed {
					t.Errorf("%s: a write of %v %v after the admission is allowed %t (%v)", phase.name, id, check.at.Sub(start), write.Allowed, write.Reason)
				}
				if read := engine.ReadRequiresReceipt(id, check.at); read.Allowed != check.allowed {
					t.Errorf("%s: a read of %v %v after the admission is allowed %t (%v)", phase.name, id, check.at.Sub(start), read.Allowed, read.Reason)
				}
			}
		}
	}
}
