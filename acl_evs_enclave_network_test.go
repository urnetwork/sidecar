//go:build !ios_extension

// The network's own repos, whose kind defaults name every admitted sidecar, through an agents' enclave's signed
// admission, restoration, expiry and revocation (D-ACL-24, DESIGN §8.5, DESIGN-COMPUTE §11.4, §20.4, §26.6;
// INTEGRATION DAY-2).

package sidecar

import (
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The incarnation signs in the team's directory, lists its services, writes to the Team inbox and deposits in the Team
// record while its admission stands, as the network's other sidecars do. It administers none of them.
func TestAgentsEnclaveReachesItsNetworksRepos(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	features := AuthFeatureEnclaves | AuthFeatureAgentRepos | AuthFeatureListeners
	version := net.log.State().Base().GetConfigVersion() + 1
	for configVersion := version; configVersion <= testEnclaveConfigVersionCount; configVersion += 1 {
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(features)}
	}
	if verdict := net.fold(net.owner, net.n, version); !verdict.Accepted() {
		t.Fatalf("the listeners base: %v", verdict.Refusal)
	}
	_, runner := net.sponsorVaultRunner(true)
	id := runner.sidecarId

	readWrite := AclEvsRead | AclEvsWrite
	repos := []struct {
		name   string
		kind   protocol.RepoKind
		inbox  protocol.RepoInbox
		rights AclEvsRights
	}{
		{name: "directory", kind: protocol.RepoKind_REPO_KIND_DIRECTORY, rights: readWrite},
		{name: "listeners", kind: protocol.RepoKind_REPO_KIND_LISTENERS, rights: readWrite},
		{name: "team inbox", kind: protocol.RepoKind_REPO_KIND_GENERAL, inbox: protocol.RepoInbox_REPO_INBOX_TEAM, rights: readWrite},
		{name: "team record", kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD, rights: AclEvsDeposit},
		{name: "group inbox", kind: protocol.RepoKind_REPO_KIND_GENERAL, inbox: protocol.RepoInbox_REPO_INBOX_GROUP},
		{name: "ledger", kind: protocol.RepoKind_REPO_KIND_RECORD},
	}
	for _, repo := range repos {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: testConfigId(repo.name).Bytes(), Kind: repo.kind, Inbox: repo.inbox,
		})
	}

	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		acl, err := phase.state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		row := phase.state.SidecarRow(id)
		start, end := time.UnixMilli(row.GetAdmittedTimeMs()), time.UnixMilli(row.GetNotAfter())
		for _, repo := range repos {
			repoId := testConfigId(repo.name)
			for _, at := range []time.Time{start.Add(-time.Millisecond), start, end.Add(-time.Millisecond), end} {
				want := repo.rights
				if at.Before(start) || !at.Before(end) {
					want = 0
				}
				for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
					if access := acl.EvsAccess(AclSidecarSubject(id), repoId, audience, at); access.Rights != want || access.Allowed != (want != 0) {
						t.Errorf("%s, %s at %v for %v: %+v, want rights %v", phase.name, repo.name, at.Sub(start), audience, access, want)
					}
				}
				// its key comes as its own wrap, never as a leaf of the repo's group
				holders, err := KeyHolders(phase.state, repoId, at)
				if err != nil || holders.Contains(GkmHolderAgent, id.Bytes()) != want.Has(AclEvsRead) || holders.Contains(GkmHolderLeaf, id.Bytes()) {
					t.Errorf("%s, %s at %v: holders %+v, %v", phase.name, repo.name, at.Sub(start), holders, err)
				}
			}
			if acl.MayDrop(id, repoId, time.UnixMilli(phase.state.TimeMs())).Allowed {
				t.Errorf("%s, %s: the enclave may drop it", phase.name, repo.name)
			}
		}
		if auth := newConfigRecordAuth(phase.state, start); !auth.Writes(testConfigId("directory"), id) {
			t.Errorf("%s: the enclave's announcements have no stream in the directory", phase.name)
		}
	}

	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		for _, repo := range repos {
			repoId := testConfigId(repo.name)
			if slices.Contains(phase.state.RepoReaders(repoId), id) || slices.Contains(phase.state.RepoWriters(repoId), id) {
				t.Errorf("%s: a revoked incarnation still reaches the %s", phase.name, repo.name)
			}
		}
	}
}
