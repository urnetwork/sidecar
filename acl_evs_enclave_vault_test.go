//go:build !ios_extension

// The sponsor's vault through signed enclave admission, restoration, expiry and revocation (QD-1987).

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sponsor's vault and an agents' incarnation, signed in either creation order.
func (self *testEnclaveNet) sponsorVaultRunner(vaultFirst bool) (Id, testConfigDevice) {
	self.t.Helper()
	vaultId := testConfigId("schedule vault")
	runner := self.incarnation("vault runner")
	create := func() {
		self.mustPost(self.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: self.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
	}
	if vaultFirst {
		create()
	}
	self.mustPost(self.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		self.enclaveAdmission(runner, self.member, testConfigId("vault enclave")))
	if !vaultFirst {
		create()
	}
	return vaultId, runner
}

// Both admission orders reach the same vault stream. A per-generation reader wrap confers no leaf or signing role.
func TestAgentsEnclaveSponsorVaultRights(t *testing.T) {
	for _, vaultFirst := range []bool{true, false} {
		net := newTestEnclaveNet(t)
		vaultId, runner := net.sponsorVaultRunner(vaultFirst)
		id := runner.sidecarId
		for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
			state := phase.state
			at := time.UnixMilli(state.TimeMs())
			acl, err := state.Acl()
			if err != nil {
				t.Fatal(err)
			}
			auth := newConfigRecordAuth(state, at)
			if ownerId, ok := auth.Sponsor(id); !ok || ownerId != net.member || !acl.EvsMember(id, net.member, at) {
				t.Fatalf("%s vault first %t: missing signed sponsor", phase.name, vaultFirst)
			}
			if got, ok := auth.Vault(net.member); !ok || got != vaultId || !auth.Consented(vaultId, net.sponsorDevice.sidecarId) {
				t.Fatalf("%s vault first %t: missing sponsor vault", phase.name, vaultFirst)
			}
			if !auth.Reads(vaultId, id) || !auth.Writes(vaultId, id) ||
				!slices.Contains(state.RepoReaders(vaultId), id) || !slices.Contains(state.RepoWriters(vaultId), id) {
				t.Errorf("%s vault first %t: runner lacks its sponsor's vault stream", phase.name, vaultFirst)
			}
			wrap := AclRepoMember{SidecarId: id, Form: AclRepoMemberWrap}
			leaf := AclRepoMember{SidecarId: id, Form: AclRepoMemberLeaf, LeafCount: 2}
			if !acl.CheckRepoMember(vaultId, wrap, at).Allowed || acl.CheckRepoMember(vaultId, leaf, at).Allowed ||
				len(acl.NonReaders(vaultId, []Id{id}, at)) != 0 {
				t.Errorf("%s vault first %t: a wrap alone should pass delivery", phase.name, vaultFirst)
			}
			for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
				readWrite := aclExchangeScope(vaultId, "rw")
				admin := aclExchangeScope(vaultId, "admin")
				grant, err := AclExchangeScopes(state, &AclExchangeRequest{
					SidecarId: id, Audience: audience, Now: at, Scopes: []string{readWrite, admin},
				})
				if err != nil || !slices.Equal(grant.Scopes, []string{readWrite}) || !slices.Equal(grant.Refused, []string{admin}) {
					t.Errorf("%s vault first %t: exchange for %v returned %+v, %v", phase.name, vaultFirst, audience, grant, err)
				}
				access := acl.EvsAccess(AclSidecarSubject(id), vaultId, audience, at)
				if !access.Allowed || !access.Rights.Has(AclEvsRead|AclEvsWrite) || access.Rights.Has(AclEvsAdmin) {
					t.Errorf("%s vault first %t: audience %v got %+v", phase.name, vaultFirst, audience, access)
				}
			}
			holders, err := KeyHolders(state, vaultId, at)
			if err != nil || !holders.Contains(GkmHolderAgent, id.Bytes()) || holders.Contains(GkmHolderLeaf, id.Bytes()) ||
				!holders.Contains(GkmHolderLeaf, net.sponsorDevice.sidecarId.Bytes()) {
				t.Errorf("%s vault first %t: vault holders %+v, %v", phase.name, vaultFirst, holders, err)
			}
			if _, ok := auth.Member(id); ok || auth.Consented(vaultId, id) || acl.ConfigSigner(id, net.member) ||
				acl.ApprovalCapable(id) || acl.MayDrop(id, vaultId, at).Allowed || state.LeafEntitled(id) ||
				!errors.Is(GkmFormSignerAllowed(state, vaultId, id), ErrGkmNotWriter) {
				t.Errorf("%s vault first %t: vault access conferred owner authority", phase.name, vaultFirst)
			}
		}
	}
}

// Caller refusals apply even when a sponsor or its runner holds a live grant on this vault.
func TestAgentsEnclaveSponsorVaultCallerDenial(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		acl, err := phase.state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		at := time.UnixMilli(phase.state.TimeMs())
		for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
			for _, subject := range []AclSubject{
				AclSidecarSubject(net.sponsorDevice.sidecarId),
				AclSidecarSubject(runner.sidecarId),
				AclClientSubject(testConfigId("vault client"), net.member, nil, ""),
				AclRemoteSubject(testConfigId("remote network")),
				AclPublicSubject(),
			} {
				access := acl.EvsAccess(subject, vaultId, audience, at)
				if access.Allowed != (subject.Kind == AclSubjectSidecar) ||
					access.Rights.Has(AclEvsRead|AclEvsWrite) != (subject.Kind == AclSubjectSidecar) {
					t.Fatalf("%s: unexpected initial access for %v at %v: %+v", phase.name, subject, audience, access)
				}
				for _, reason := range []AclReason{AclReasonAbuseHalt, AclReasonQuota, AclReasonUnapproved} {
					subject.Deny = reason
					access := acl.EvsAccess(subject, vaultId, audience, at)
					if access.Allowed || access.Rights != 0 || access.Reason != reason {
						t.Errorf("%s: %v with caller denial %v at %v got %+v", phase.name, subject, reason, audience, access)
					}
				}
			}
		}
	}
}

// Outside the signed interval the runner holds no vault stream and an expired wrap closes the old generation.
func TestAgentsEnclaveSponsorVaultInterval(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	id := runner.sidecarId
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		state := phase.state
		row := state.SidecarRow(id)
		start := time.UnixMilli(row.GetAdmittedTimeMs())
		end := time.UnixMilli(row.GetNotAfter())
		for _, at := range []time.Time{start.Add(-time.Millisecond), start, end.Add(-time.Millisecond), end} {
			allowed := !at.Before(start) && at.Before(end)
			auth := newConfigRecordAuth(state, at)
			holders, err := KeyHolders(state, vaultId, at)
			if err != nil || holders.Contains(GkmHolderAgent, id.Bytes()) != allowed ||
				auth.Reads(vaultId, id) != allowed || auth.Writes(vaultId, id) != allowed {
				t.Errorf("%s: want stream and wrap %t at %v, %v", phase.name, allowed, at, err)
			}
		}
		at := time.UnixMilli(state.TimeMs())
		if !GkmGatePasses(state, vaultId, state.Pin(), at, end.Add(-time.Millisecond)) ||
			!errors.Is(GkmGateCheck(state, vaultId, state.Pin(), at, end), ErrGkmGateClosed) ||
			!GkmGatePasses(state, vaultId, state.Pin(), end, end) {
			t.Errorf("%s: generation gate missed the runner's expiry", phase.name)
		}
	}
}

// Losing an incarnation shrinks the vault at that entry. A restored gate requires a covering generation too.
func TestAgentsEnclaveSponsorVaultRevocation(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	old := net.log.Pin()
	then := time.UnixMilli(net.timeMs)
	revoked := net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		state := phase.state
		now := time.UnixMilli(state.TimeMs())
		auth := newConfigRecordAuth(state, now)
		id := runner.sidecarId
		holders, err := KeyHolders(state, vaultId, now)
		if err != nil || holders.Contains(GkmHolderAgent, id.Bytes()) || auth.Reads(vaultId, id) || auth.Writes(vaultId, id) ||
			!auth.Writes(vaultId, net.sponsorDevice.sidecarId) {
			t.Errorf("%s: wrong vault rights after revocation, %v", phase.name, err)
		}
		if state.ShrunkAt(vaultId) != revoked.Pin.GetVersion() ||
			!errors.Is(GkmGateCheck(state, vaultId, old, then, now), ErrGkmGateClosed) ||
			!GkmGatePasses(state, vaultId, state.Pin(), now, now) {
			t.Errorf("%s: generation gate missed the loss at %d", phase.name, revoked.Pin.GetVersion())
		}
	}
}

// A different owner, whichever the kind, an ordinary tag and the network's indexer have no such stream. The sponsor's own
// mailbox opens as their agent repos do (TestAgentsEnclaveSponsorAgentRepoRights).
func TestAgentsEnclaveSponsorVaultScope(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	another := testConfigId("unrelated vault")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: another.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	mailbox := testConfigId("unrelated mailbox")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: mailbox.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
	})
	tag := testConfigId("ordinary vault tag")
	net.withTagOwner(tag, net.member)
	tagged := net.incarnation("tagged by sponsor")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(tagged, []Id{tag}, false, net.timeMs+time.Hour.Milliseconds(), 0))
	indexer := net.incarnation("network indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.indexerEnclaveAdmission(indexer, testConfigId("vault indexer")))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		state := phase.state
		at := time.UnixMilli(state.TimeMs())
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		check := func(repoId Id, id Id) {
			t.Helper()
			rights := acl.EvsAccess(AclSidecarSubject(id), repoId, AclTokenAudienceEvs, at).Rights
			if rights&(AclEvsRead|AclEvsWrite|AclEvsAdmin) != 0 || slices.Contains(state.RepoReaders(repoId), id) {
				t.Errorf("%s: unexpected rights %v for %v on %v", phase.name, rights, id, repoId)
			}
		}
		check(another, runner.sidecarId)
		check(mailbox, runner.sidecarId)
		check(vaultId, tagged.sidecarId)
		check(vaultId, indexer.sidecarId)
		for _, audience := range []AclTokenAudience{0, AclTokenAudienceGkm + 1} {
			access := acl.EvsAccess(AclSidecarSubject(runner.sidecarId), vaultId, audience, at)
			if access.Allowed || access.Rights != 0 {
				t.Errorf("%s: unknown audience %d got %+v", phase.name, audience, access)
			}
		}
	}
}

// The incarnation's daemon follows the config before anything else, so it reads that repo as every admitted sidecar
// does, by a wrap, inside its signed interval. It writes, forms and administers nothing there.
func TestAgentsEnclaveReadsTheConfig(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	id := runner.sidecarId
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		state := phase.state
		configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
		if err != nil {
			t.Fatal(err)
		}
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		row := state.SidecarRow(id)
		start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
		for _, at := range []time.Time{start.Add(-time.Millisecond), start, end.Add(-time.Millisecond), end} {
			want := AclEvsRights(0)
			if !at.Before(start) && at.Before(end) {
				want = AclEvsRead
			}
			for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
				if access := acl.EvsAccess(AclSidecarSubject(id), configRepoId, audience, at); access.Rights != want ||
					access.Allowed != (want != 0) {
					t.Errorf("%s: audience %v at %v got %+v, want rights %v", phase.name, audience, at, access, want)
				}
			}
			holders, err := KeyHolders(state, configRepoId, at)
			if err != nil || holders.Contains(GkmHolderAgent, id.Bytes()) != (want != 0) || holders.Contains(GkmHolderLeaf, id.Bytes()) {
				t.Errorf("%s: config holders at %v are %+v, %v", phase.name, at, holders, err)
			}
		}
		at := time.UnixMilli(state.TimeMs())
		read := aclExchangeScope(configRepoId, "r")
		refused := []string{aclExchangeScope(configRepoId, "rw"), aclExchangeScope(configRepoId, "admin")}
		for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
			grant, err := AclExchangeScopes(state, &AclExchangeRequest{
				SidecarId: id, Audience: audience, Now: at, Scopes: append([]string{read}, refused...),
			})
			if err != nil || !slices.Equal(grant.Scopes, []string{read}) || !slices.Equal(grant.Refused, refused) {
				t.Errorf("%s: exchange for %v returned %+v, %v", phase.name, audience, grant, err)
			}
		}
		if slices.Contains(state.RepoWriters(configRepoId), id) || state.IsConfigWriter(id) || state.LeafEntitled(id) {
			t.Errorf("%s: reading the config conferred a writer's or a leaf's place", phase.name)
		}
		if vaultId == configRepoId {
			t.Fatal("the vault and the config are one repo")
		}
	}

	// a revoked incarnation reads it no longer
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		configRepoId, err := IdFromBytes(phase.state.Genesis().GetConfigRepoId())
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(phase.state.RepoReaders(configRepoId), id) {
			t.Errorf("%s: a revoked incarnation still reads the config", phase.name)
		}
	}
}
