//go:build !ios_extension

// An agents' enclave's RepoCreate of its agents' repos through signed admission, restoration, expiry, suspension and
// revocation (DESIGN-COMPUTE §16.6, §20.5, D-CACL-7; INTEGRATION IMP-8, ENC-2, BOT-14, SAFE-4 and TOOL-4).

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The RepoCreate of an agent repo at the tip.
func (self *testEnclaveNet) agentRepoCreate(label string) *protocol.RepoCreate {
	return &protocol.RepoCreate{
		Header: self.header(), RepoId: testConfigId(label).Bytes(), Kind: protocol.RepoKind_REPO_KIND_AGENT, LabelMac: testAgentRepoLabelMac(label),
	}
}

// The repo is its sponsor's from the entry on: each of the sponsor's devices administers it, the enclave reads and
// writes it alone, and nobody else reaches it. A base's re-application gives the same rows.
func TestAgentsEnclaveCreatesItsAgentRepo(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	second := net.device("the sponsor's second device", net.member)
	net.admitDevice(net.sponsorDevice, second, 0)
	reader := net.device("the sponsor's read-only device", net.member)
	net.admitDevice(net.sponsorDevice, reader, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	_, anotherDevice := net.consentedMember("another member")
	_, runner := net.sponsorVaultRunner(true)
	before := net.n
	created := net.mustPost(runner, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("builder"))
	repoId, id := testConfigId("builder"), runner.sidecarId
	admins := []Id{net.sponsorDevice.sidecarId, second.sidecarId}

	check := func(name string, state *ConfigState) {
		t.Helper()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		at := time.UnixMilli(state.TimeMs())
		repo := acl.Repo(repoId)
		if repo == nil || !bytes.Equal(repo.GetOwnerMemberId(), net.member.Bytes()) || !acl.MemberAgentRepoLabeled(net.member, repoId, testAgentRepoLabelMac("builder")) {
			t.Fatalf("%s: the repo is not its sponsor's: %v", name, repo)
		}
		if creatorId, ok := acl.AgentRepoEnclave(repoId); !ok || creatorId != id {
			t.Errorf("%s: its creator is %v, %t", name, creatorId, ok)
		}
		named := []Id{}
		for _, admin := range repo.GetAdmins() {
			if !bytes.Equal(admin.GetSigner(), id.Bytes()) || admin.GetAt() != created.Pin.GetVersion() {
				t.Errorf("%s: the admin row %v", name, admin)
			}
			named = append(named, Id(admin.GetSidecarId()))
		}
		slices.SortFunc(named, Id.Cmp)
		want := slices.SortedFunc(slices.Values(admins), Id.Cmp)
		if !slices.Equal(named, want) {
			t.Errorf("%s: its admins are %v, want %v", name, named, want)
		}
		for _, adminId := range admins {
			if rights := acl.EvsAccess(AclSidecarSubject(adminId), repoId, AclTokenAudienceEvs, at).Rights; !rights.Has(AclEvsAdmin | AclEvsRead | AclEvsWrite) {
				t.Errorf("%s: the sponsor's device %v has %v", name, adminId, rights)
			}
			if !acl.MayDrop(adminId, repoId, at).Allowed {
				t.Errorf("%s: the sponsor's device %v may not drop", name, adminId)
			}
		}
		if rights := acl.EvsAccess(AclSidecarSubject(id), repoId, AclTokenAudienceEvs, at).Rights; rights != AclEvsRead|AclEvsWrite|AclEvsDeposit {
			t.Errorf("%s: the enclave has %v in its agent's repo", name, rights)
		}
		if acl.MayDrop(id, repoId, at).Allowed || acl.RepoAdminAt(repoId, id, state.Pin().GetVersion()) || EvsRepoAdminIn(state, repoId, id) ||
			!errors.Is(GkmFormSignerAllowed(state, repoId, id), ErrGkmNotWriter) {
			t.Errorf("%s: creating the repo made the enclave its admin", name)
		}
		if rights := acl.EvsAccess(AclSidecarSubject(anotherDevice.sidecarId), repoId, AclTokenAudienceEvs, at).Rights; rights.Has(AclEvsRead) || rights.Has(AclEvsWrite) {
			t.Errorf("%s: another member's device has %v", name, rights)
		}
	}
	check("the entry", net.log.State())
	// a base through the entry before it applies the creation again over its rows
	if fold := net.fold(net.owner, before, net.log.State().Base().GetConfigVersion()+1); !fold.Accepted() {
		t.Fatal(fold.Refusal)
	}
	check("a base before it", net.log.State())
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		check(phase.name, phase.state)
	}

	// it signs nothing else over the repo
	remove := &protocol.RepoAdmin{Header: net.header(), RepoId: repoId.Bytes(), SidecarId: second.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE}
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_ADMIN, remove, ErrConfigRefused)
	add := &protocol.RepoAdmin{Header: net.header(), RepoId: repoId.Bytes(), SidecarId: id.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_ADMIN, add, ErrConfigRefused)
	add.Header = net.header()
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_ADMIN, add, ErrConfigRefused)
	deletion := &protocol.RepoDelete{Header: net.header(), RepoId: repoId.Bytes(), DeletionId: testConfigId("a deletion").Bytes()}
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_DELETE, deletion, ErrConfigRefused)
	deletion.Header = net.header()
	net.mustPost(second, bridge.SignedType_SIGNED_REPO_DELETE, deletion)
}

// Every other kind stays the sponsor's devices', and so does an agent repo of any sidecar but an agents' enclave that
// stands inside its signed interval.
func TestOnlyAStandingAgentsEnclaveCreatesAnAgentRepo(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	_, runner := net.sponsorVaultRunner(true)
	tag := testConfigId("ordinary agent tag")
	net.withTagOwner(tag, net.member)
	tagged := net.incarnation("tagged by the sponsor")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.admission(tagged, []Id{tag}, false, net.timeMs+time.Hour.Milliseconds(), 0))
	indexer := net.incarnation("the network's indexer")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(indexer, testConfigId("indexer enclave")))
	for _, signer := range []testConfigDevice{tagged, indexer, net.incarnation("never admitted")} {
		net.mustRefuse(signer, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("not an enclave's"), ErrConfigRefused)
	}
	for _, kind := range []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET,
		protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_TEAM_RECORD,
	} {
		net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: testConfigId("another kind " + kind.String()).Bytes(), Kind: kind,
		}, ErrConfigRefused)
	}
	unlabeled := net.agentRepoCreate("unlabeled")
	unlabeled.LabelMac = nil
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_CREATE, unlabeled, ErrConfigRefused)

	suspendId := testConfigId("a suspension").Bytes()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: runner.sidecarId.Bytes(), SuspendId: suspendId})
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("while suspended"), ErrConfigRefused)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: runner.sidecarId.Bytes(), SuspendId: suspendId})
	net.mustPost(runner, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("after the unsuspend"))

	// the entry's own time judges its interval
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	row := net.log.State().SidecarRow(runner.sidecarId)
	for _, at := range []struct {
		timeMs int64
		takes  bool
	}{
		{timeMs: row.GetAdmittedTimeMs() - 1}, {timeMs: row.GetAdmittedTimeMs(), takes: true},
		{timeMs: row.GetNotAfter() - 1, takes: true}, {timeMs: row.GetNotAfter()},
	} {
		_, err := acl.CheckStatement(&AclStatement{
			Type: bridge.SignedType_SIGNED_REPO_CREATE, Body: net.agentRepoCreate("at an instant"), N: net.n + 1, TimeMs: at.timeMs,
			Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: runner.sidecarId}},
		}, nil)
		if (err == nil) != at.takes {
			t.Errorf("at %d in [%d, %d): %v", at.timeMs, row.GetAdmittedTimeMs(), row.GetNotAfter(), err)
		}
	}
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(runner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("after its revocation"), ErrConfigRefused)
}

// One standing repo for each agent an incarnation runs: a second RepoCreate under a name it has a repo for, as two sends
// at once or a restarted daemon file, is refused at the log, while another agent's, the name's again once its repo is
// deleted, a later incarnation's and a sponsor's own device's are taken.
func TestAgentsEnclaveHasOneRepoForEachAgent(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	_, runner := net.sponsorVaultRunner(true)
	again := func(label string) *protocol.RepoCreate {
		create := net.agentRepoCreate("builder")
		create.RepoId = testConfigId(label).Bytes()
		return create
	}
	net.mustPost(runner, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("builder"))
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_CREATE, again("a second repo"), ErrConfigRefused)
	net.mustPost(runner, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("tester"))
	successor := net.incarnation("the enclave's next incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(successor, net.member, testConfigId("vault enclave")))
	net.mustPost(successor, bridge.SignedType_SIGNED_REPO_CREATE, again("the successor's"))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, again("the sponsor's own"))
	net.mustRefuse(runner, bridge.SignedType_SIGNED_REPO_CREATE, again("a third repo"), ErrConfigRefused)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: net.header(), RepoId: testConfigId("builder").Bytes(), DeletionId: testConfigId("the first repo's deletion").Bytes(),
	})
	net.mustPost(runner, bridge.SignedType_SIGNED_REPO_CREATE, again("after the deletion"))
}

// A compromise revocation of the enclave tells the person of each agent repo it created once, however many of their
// devices the creation made its admins, and the repo stays theirs.
func TestACascadePlanTellsAnEnclavesAgentRepoOnce(t *testing.T) {
	net := newTestEnclaveAgentsNet(t)
	net.admitDevice(net.sponsorDevice, net.device("the sponsor's second device", net.member), 0)
	_, runner := net.sponsorVaultRunner(true)
	sinceN := net.n
	created := net.mustPost(runner, bridge.SignedType_SIGNED_REPO_CREATE, net.agentRepoCreate("builder"))
	plan, err := net.log.State().CascadePlan(runner.sidecarId, sinceN)
	if err != nil {
		t.Fatal(err)
	}
	want := ConfigCascadeStanding{Kind: "repo_admin", Id: testConfigId("builder"), Signer: runner.sidecarId, At: created.Pin.GetVersion()}
	if !slices.Equal(plan.Stands, []ConfigCascadeStanding{want}) {
		t.Fatalf("the plan tells %+v, want %+v once", plan.Stands, want)
	}
}
