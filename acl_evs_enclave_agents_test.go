//go:build !ios_extension

// The sponsor's agents, agent and secret repos and mailbox through signed enclave admission, restoration, expiry and
// revocation (DESIGN-COMPUTE §11.4, §20.4, §25.6, CO-43; INTEGRATION SAFE-1, SAFE-4, TOOL-4 and IMP-11).

package sidecar

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The enclave network with the agent_repos feature on beside enclaves.
func newTestEnclaveAgentsNet(t *testing.T) *testEnclaveNet {
	t.Helper()
	net := newTestEnclaveNet(t)
	for configVersion := uint64(3); configVersion <= testEnclaveConfigVersionCount; configVersion += 1 {
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
			AuthFeatures: uint32(AuthFeatureEnclaves | AuthFeatureAgentRepos),
		}
	}
	if verdict := net.fold(net.owner, net.n, 3); !verdict.Accepted() {
		t.Fatalf("the agent_repos base: %v", verdict.Refusal)
	}
	if !net.log.State().AuthFeatureOn(AuthFeatureEnclaves | AuthFeatureAgentRepos) {
		t.Fatal("the base did not turn both features on")
	}
	return net
}

// The agents repo and one agent's repo that device's member holds.
func (self *testEnclaveNet) agentRepos(device testConfigDevice, label string) []Id {
	self.t.Helper()
	agentsId, agentId := testConfigId(label+" agents"), testConfigId(label+" agent")
	self.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.header(), RepoId: agentsId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_AGENTS,
	})
	self.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.header(), RepoId: agentId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_AGENT, LabelMac: testAgentRepoLabelMac(label),
	})
	return []Id{agentsId, agentId}
}

// A secret repo that device's member holds, as a connection's or a calendar link's is.
func (self *testEnclaveNet) secretRepo(device testConfigDevice, label string) Id {
	self.t.Helper()
	repoId := testConfigId(label + " secret")
	self.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET,
	})
	return repoId
}

// The mailbox that device's member holds.
func (self *testEnclaveNet) mailbox(device testConfigDevice, label string) Id {
	self.t.Helper()
	repoId := testConfigId(label + " mailbox")
	self.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: self.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
	})
	return repoId
}

// Inside its signed interval the incarnation reads, writes and deposits in its sponsor's agents, agent and secret repos
// and their mailbox by a wrap, and administers, forms and drops nothing there.
func TestAgentsEnclaveSponsorAgentRepoRights(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	before := append(net.agentRepos(net.sponsorDevice, "before the enclave"), net.secretRepo(net.sponsorDevice, "before the enclave"),
		net.mailbox(net.sponsorDevice, "the sponsor's"))
	_, runner := net.sponsorVaultRunner(true)
	repoIds := slices.Concat(before, net.agentRepos(net.sponsorDevice, "after the enclave"),
		[]Id{net.secretRepo(net.sponsorDevice, "after the enclave")})
	id := runner.sidecarId
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		state := phase.state
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		row := state.SidecarRow(id)
		start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
		for _, repoId := range repoIds {
			for _, at := range []time.Time{start.Add(-time.Millisecond), start, end.Add(-time.Millisecond), end} {
				want := AclEvsRights(0)
				if !at.Before(start) && at.Before(end) {
					want = AclEvsRead | AclEvsWrite | AclEvsDeposit
				}
				for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
					access := acl.EvsAccess(AclSidecarSubject(id), repoId, audience, at)
					if access.Rights != want || access.Allowed != (want != 0) {
						t.Errorf("%s: %v at %v for %v got %+v, want rights %v", phase.name, repoId, at, audience, access, want)
					}
				}
				holders, err := KeyHolders(state, repoId, at)
				if err != nil || holders.Contains(GkmHolderAgent, id.Bytes()) != (want != 0) || holders.Contains(GkmHolderLeaf, id.Bytes()) {
					t.Errorf("%s: holders of %v at %v are %+v, %v", phase.name, repoId, at, holders, err)
				}
			}
			at := time.UnixMilli(state.TimeMs())
			readWrite, admin := aclExchangeScope(repoId, "rw"), aclExchangeScope(repoId, "admin")
			for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
				grant, err := AclExchangeScopes(state, &AclExchangeRequest{
					SidecarId: id, Audience: audience, Now: at, Scopes: []string{readWrite, admin},
				})
				if err != nil || !slices.Equal(grant.Scopes, []string{readWrite}) || !slices.Equal(grant.Refused, []string{admin}) {
					t.Errorf("%s: exchange for %v at %v returned %+v, %v", phase.name, repoId, audience, grant, err)
				}
			}
			if !slices.Contains(state.RepoReaders(repoId), id) || !slices.Contains(state.RepoWriters(repoId), id) {
				t.Errorf("%s: %v does not list the incarnation among its readers and writers", phase.name, repoId)
			}
			if acl.MayDrop(id, repoId, at).Allowed || !errors.Is(GkmFormSignerAllowed(state, repoId, id), ErrGkmNotWriter) ||
				acl.CheckRepoMember(repoId, AclRepoMember{SidecarId: id, Form: AclRepoMemberLeaf, LeafCount: 2}, at).Allowed {
				t.Errorf("%s: writing %v conferred owner authority", phase.name, repoId)
			}
			for _, reason := range []AclReason{AclReasonAbuseHalt, AclReasonQuota, AclReasonUnapproved} {
				subject := AclSidecarSubject(id)
				subject.Deny = reason
				if access := acl.EvsAccess(subject, repoId, AclTokenAudienceEvs, at); access.Allowed || access.Rights != 0 {
					t.Errorf("%s: %v under the caller's denial %v got %+v", phase.name, repoId, reason, access)
				}
			}
		}
	}

	// its revocation shrinks each of them at that entry, and takes its reads and writes
	revoked := net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		for _, repoId := range repoIds {
			if slices.Contains(phase.state.RepoReaders(repoId), id) || slices.Contains(phase.state.RepoWriters(repoId), id) {
				t.Errorf("%s: a revoked incarnation still reaches %v", phase.name, repoId)
			}
			if shrunkAt := phase.state.ShrunkAt(repoId); shrunkAt != revoked.Pin.GetVersion() {
				t.Errorf("%s: %v shrank at %d, want the revocation at %d", phase.name, repoId, shrunkAt, revoked.Pin.GetVersion())
			}
		}
	}
}

// Another member's agent and secret repos and mailbox stay closed to it, and a tagged sidecar, the network's indexer and
// another member's device take nothing from it.
func TestAgentsEnclaveAgentRepoScope(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	_, runner := net.sponsorVaultRunner(true)
	repoIds := append(net.agentRepos(net.sponsorDevice, "the sponsor's"), net.secretRepo(net.sponsorDevice, "the sponsor's"),
		net.mailbox(net.sponsorDevice, "the sponsor's"))
	_, anotherDevice := net.consentedMember("another member")
	closed := append(net.agentRepos(anotherDevice, "another member's"), net.secretRepo(anotherDevice, "another member's"),
		net.mailbox(anotherDevice, "another member's"))
	tag := testConfigId("ordinary agent tag")
	net.withTagOwner(tag, net.member)
	tagged := net.incarnation("tagged by the sponsor")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(tagged, []Id{tag}, false, net.timeMs+time.Hour.Milliseconds(), 0))
	indexer := net.incarnation("the network's indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.indexerEnclaveAdmission(indexer, testConfigId("indexer enclave")))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		reads := func(repoId Id, id Id) bool {
			return slices.Contains(phase.state.RepoReaders(repoId), id) || slices.Contains(phase.state.RepoWriters(repoId), id)
		}
		for _, repoId := range closed {
			if reads(repoId, runner.sidecarId) {
				t.Errorf("%s: the incarnation reaches %v", phase.name, repoId)
			}
		}
		for _, repoId := range repoIds {
			if !reads(repoId, runner.sidecarId) || reads(repoId, tagged.sidecarId) || reads(repoId, indexer.sidecarId) || reads(repoId, anotherDevice.sidecarId) {
				t.Errorf("%s: %v is open to another than its member's enclave", phase.name, repoId)
			}
		}
	}
}

// The incarnation reads its sponsor's mail while its admission stands and sends, receives and files none, and a tagged
// sidecar and the network's indexer read no member's (INTEGRATION IMP-11).
func TestAgentsEnclaveReadsItsSponsorsMail(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	_, runner := net.sponsorVaultRunner(true)
	tag := testConfigId("ordinary agent tag")
	net.withTagOwner(tag, net.member)
	tagged := net.incarnation("tagged by the sponsor")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(tagged, []Id{tag}, false, net.timeMs+time.Hour.Milliseconds(), 0))
	indexer := net.incarnation("the network's indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.indexerEnclaveAdmission(indexer, testConfigId("indexer enclave")))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		acl, err := phase.state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		row := phase.state.SidecarRow(runner.sidecarId)
		start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
		for _, reader := range []struct {
			name  string
			id    Id
			at    time.Time
			reads bool
		}{
			{name: "the sponsor's own device", id: net.sponsorDevice.sidecarId, at: start, reads: true},
			{name: "the incarnation", id: runner.sidecarId, at: start, reads: true},
			{name: "the incarnation in its last moment", id: runner.sidecarId, at: end.Add(-time.Millisecond), reads: true},
			{name: "the incarnation before its admission", id: runner.sidecarId, at: start.Add(-time.Millisecond)},
			{name: "the incarnation after its admission", id: runner.sidecarId, at: end},
			{name: "a tagged sidecar", id: tagged.sidecarId, at: start},
			{name: "the network's indexer", id: indexer.sidecarId, at: start},
		} {
			memberId, reads := mailReaderOf(acl, reader.id, reader.at)
			if reads != reader.reads || reads && memberId != net.member {
				t.Errorf("%s: %s reads the mail of %v, %t", phase.name, reader.name, memberId, reads)
			}
			if _, works := mailMemberOf(acl, reader.id); works != (reader.id == net.sponsorDevice.sidecarId) {
				t.Errorf("%s: %s does the rest of mail's work: %t", phase.name, reader.name, works)
			}
		}
	}
}
