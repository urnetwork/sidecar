// A new device takes nothing from a base about who reads the network's repos and who signed its settings, but what the
// log shows (config_records_evidence.go's configCompareAclPart, config_records_replay.go's judgeHeadRecords). Every
// honest log is taken, whatever its repos went through.

package sidecar

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A new device's start at a base of signer over the newest state's rows, with their access rows changed. It goes on from
// saved, nil for a start from the Genesis.
func (self *testConfigNet) startsOverAccess(signer testConfigDevice, saved *configReplaySaved, change func(rows *protocol.AclRows)) error {
	self.t.Helper()
	twin := *self
	twin.entries = slices.Clone(self.entries)
	state := self.log.State()
	rows, aclRows := state.Rows(), &protocol.AclRows{}
	if err := proto.Unmarshal(rows.GetAcl(), aclRows); err != nil {
		self.t.Fatal(err)
	}
	change(aclRows)
	rows.Acl = testConfigMarshal(self.t, aclRows)
	twin.sequenceUnchecked(twin.makeBase(signer, rows, twin.n, state.Base().GetConfigVersion(), state.threshold))
	source := twin.recordsSource()
	source.saved = saved
	_, err := twin.startsAt(source, twin.entries)
	return err
}

// Fails unless err refuses the base for what, by the device signer.
func testConfigRefusedFor(t *testing.T, name string, err error, signer testConfigDevice, what string) {
	t.Helper()
	refused := testConfigRefusedStart(err)
	if refused == nil || !strings.Contains(refused.Reason, what) {
		t.Errorf("%s: %v", name, err)
		return
	}
	if refused.BaseSignerId == nil || *refused.BaseSignerId != signer.sidecarId {
		t.Errorf("%s: the refusal names %v", name, refused.BaseSignerId)
	}
}

// What a base says of a repo without a statement for it is refused, from the Genesis and from a kept replay.
func TestANewDeviceBelievesNoAccessTheLogDoesNotGive(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("a")
	memberId, laptop := net.consentedMember("m")
	_, friend := net.consentedMember("friend")
	// an admin let the phone in, which consents it to nothing of its person's
	phone := net.device("m phone", memberId)
	net.admitDevice(net.owner, phone, 0)
	vaultId := testConsentRowsRepo(net, laptop, "m vault", protocol.RepoKind_REPO_KIND_VAULT)
	sharedId := testConsentRowsRepo(net, net.owner, "shared", protocol.RepoKind_REPO_KIND_GENERAL)
	deletedId := testConsentRowsRepo(net, net.owner, "deleted", protocol.RepoKind_REPO_KIND_GENERAL)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: sharedId.Bytes(), Subject: friend.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	net.foldKept(net.n)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: sharedId.Bytes(), Subject: phone.sidecarId.Bytes()})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: net.header(), RepoId: deletedId.Bytes(), DeletionId: testConfigId("deletion").Bytes(),
	})
	net.foldKept(net.n)
	_, kept := testConfigReplaysKept(t, net)
	if len(kept) < 2 {
		t.Fatalf("kept %d replays", len(kept))
	}
	at := net.n
	repo := func(rows *protocol.AclRows, repoId Id) *protocol.AclRepo {
		for _, repo := range rows.GetRepos() {
			if bytes.Equal(repo.GetRepoId(), repoId.Bytes()) {
				return repo
			}
		}
		t.Fatalf("no repo %s", repoId)
		return nil
	}
	starts := []*configReplaySaved{nil, kept[0], kept[len(kept)-1]}
	for _, forgery := range []struct {
		name   string
		what   string
		change func(rows *protocol.AclRows)
	}{
		{name: "a share of a person's vault", what: "repo", change: func(rows *protocol.AclRows) {
			vault := repo(rows, vaultId)
			vault.Shares = append(vault.Shares, &protocol.AclRepoShareRow{Subject: admin.sidecarId.Bytes(), Signer: laptop.sidecarId.Bytes(), At: at})
		}},
		{name: "another owner of a vault", what: "repo", change: func(rows *protocol.AclRows) {
			vault := repo(rows, vaultId)
			vault.OwnerMemberId, vault.ConsentedSidecarIds = admin.memberId.Bytes(), [][]byte{admin.sidecarId.Bytes()}
		}},
		{name: "a device its person never let in", what: "repo", change: func(rows *protocol.AclRows) {
			vault := repo(rows, vaultId)
			vault.ConsentedSidecarIds = append(vault.ConsentedSidecarIds, phone.sidecarId.Bytes())
		}},
		{name: "an admin nobody added", what: "repo", change: func(rows *protocol.AclRows) {
			shared := repo(rows, sharedId)
			shared.Admins = append(shared.Admins, &protocol.AclRepoAdminRow{SidecarId: admin.sidecarId.Bytes(), Signer: net.owner.sidecarId.Bytes(), At: at})
		}},
		{name: "a grant nobody gave", what: "repo", change: func(rows *protocol.AclRows) {
			shared := repo(rows, sharedId)
			shared.Grants = append(shared.Grants, &protocol.AclRepoGrantRow{
				Subject: laptop.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, Signer: net.owner.sidecarId.Bytes(), At: at,
			})
		}},
		{name: "a wider grant", what: "repo", change: func(rows *protocol.AclRows) {
			repo(rows, sharedId).Grants[0].Role = protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER
		}},
		{name: "a removal left out", what: "repo", change: func(rows *protocol.AclRows) { repo(rows, sharedId).Revokes = nil }},
		{name: "a deleted repo that stands", what: "repo", change: func(rows *protocol.AclRows) { repo(rows, deletedId).Deletion = nil }},
		{name: "a repo nobody created", what: "repo", change: func(rows *protocol.AclRows) {
			made := proto.CloneOf(repo(rows, sharedId))
			made.RepoId = testConfigId("made up").Bytes()
			rows.Repos = append(rows.Repos, made)
		}},
		{name: "a repo left out", what: "repo", change: func(rows *protocol.AclRows) {
			rows.Repos = slices.DeleteFunc(rows.Repos, func(repo *protocol.AclRepo) bool { return bytes.Equal(repo.GetRepoId(), vaultId.Bytes()) })
		}},
		{name: "an audit nobody agreed to", what: "the audit", change: func(rows *protocol.AclRows) {
			reader := testConfigId("audit tag").Bytes()
			rows.Audit = &protocol.AclAudit{
				ReaderAtoms: [][]byte{reader}, RepoKinds: []uint32{uint32(protocol.RepoKind_REPO_KIND_VAULT)},
				AuditOptIn: testConfigMarshal(t, &protocol.AuditOptIn{ReaderAtoms: [][]byte{reader}, NotAfter: net.timeMs + time.Hour.Milliseconds()}),
			}
		}},
	} {
		for i, saved := range starts {
			testConfigRefusedFor(t, fmt.Sprintf("%s, start %d", forgery.name, i), net.startsOverAccess(admin, saved, forgery.change), admin, forgery.what)
		}
	}
	for i, saved := range starts {
		if err := net.startsOverAccess(admin, saved, func(rows *protocol.AclRows) {}); err != nil {
			t.Errorf("the honest base, start %d: %v", i, err)
		}
	}
}

// A generated log of people's repos and shared ones, from a seed: each kind of repo statement by devices that may make it
// and by ones that may not, devices that gain and lose their person's consent, an admin whose compromise voids what
// they signed, and bases over what an honest compile keeps. It returns how many statements of each type took effect.
func (self *testConfigNet) generateRepos(seed uint64, count int) map[bridge.SignedType]int {
	self.t.Helper()
	random := rand.New(rand.NewPCG(seed, seed^0x2545f4914f6cdd1d))
	pick := func(count int) int { return random.IntN(count) }
	accepted := map[bridge.SignedType]int{}
	post := func(signer testConfigDevice, signedType bridge.SignedType, body proto.Message) {
		if self.post(signer, signedType, body).Accepted() {
			accepted[signedType] += 1
		}
	}
	admin := self.admitAdmin(fmt.Sprintf("generated admin %d", seed))
	devices := []testConfigDevice{}
	for i := range 4 {
		label := fmt.Sprintf("generated person %d %d", seed, i)
		member := testConfigId(label)
		self.admitMember(self.owner, member, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		device := self.device(label+" first device", member)
		self.admitDevice([]testConfigDevice{self.owner, admin}[i%2], device, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
		devices = append(devices, device)
	}
	kinds := []protocol.RepoKind{
		protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_MAILCFG,
		protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_DIRECTORY,
	}
	type madeRepo struct {
		repoId     Id
		creator    testConfigDevice
		deletionId Id
	}
	repos := []*madeRepo{}
	anyone := func() testConfigDevice {
		signers := append(slices.Clone(devices), self.owner, admin)
		return signers[pick(len(signers))]
	}
	create := func(signer testConfigDevice, kind protocol.RepoKind, label string) {
		repo := &madeRepo{repoId: testConfigId(label), creator: signer}
		post(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: self.header(), RepoId: repo.repoId.Bytes(), Kind: kind})
		repos = append(repos, repo)
	}
	create(self.owner, protocol.RepoKind_REPO_KIND_GENERAL, fmt.Sprintf("generated shared repo %d", seed))
	create(devices[1], protocol.RepoKind_REPO_KIND_VAULT, fmt.Sprintf("generated vault %d", seed))
	for i := range count {
		label := fmt.Sprintf("generated %d %d", seed, i)
		repo := repos[pick(len(repos))]
		signer := repo.creator
		if pick(3) == 0 {
			signer = anyone()
		}
		subject := devices[pick(len(devices))]
		repoId := repo.repoId.Bytes()
		switch pick(14) {
		case 0:
			create(anyone(), kinds[pick(len(kinds))], label+" repo")
		case 1, 2:
			post(signer, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{Header: self.header(), RepoId: repoId, Subject: subject.sidecarId.Bytes(),
				Role: protocol.RepoGrantRole(1 + pick(3)), Expires: int64(pick(2)) * (self.timeMs + time.Hour.Milliseconds())})
		case 3, 4:
			post(signer, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{Header: self.header(), RepoId: repoId, Subject: subject.memberId.Bytes()})
		case 5:
			post(signer, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: self.header(), RepoId: repoId,
				Subject: [][]byte{subject.sidecarId.Bytes(), subject.memberId.Bytes()}[pick(2)]})
		case 6, 7:
			post(signer, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{Header: self.header(), RepoId: repoId, SidecarId: subject.sidecarId.Bytes(),
				Change: []protocol.RepoAdminChange{protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE}[pick(2)]})
		case 8:
			if repo.deletionId != (Id{}) {
				post(signer, bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{Header: self.header(), RepoId: repoId, DeletionId: repo.deletionId.Bytes()})
				repo.deletionId = Id{}
				continue
			}
			repo.deletionId = testConfigId(label + " deletion")
			post(signer, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{Header: self.header(), RepoId: repoId, DeletionId: repo.deletionId.Bytes(), Now: pick(4) == 0})
		case 9:
			post(signer, bridge.SignedType_SIGNED_REPO_VERSIONING, &protocol.RepoVersioning{Header: self.header(), RepoId: repoId,
				Lock: []protocol.RepoVersioningLock{protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED, protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED}[pick(2)]})
		case 10:
			device := self.device(label, subject.memberId)
			post([]testConfigDevice{subject, self.owner}[pick(2)], bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.admission(device, nil, false, 0, 0))
			devices = append(devices, device)
		case 11:
			if pick(2) == 0 {
				post(devices[pick(len(devices))], bridge.SignedType_SIGNED_OWNER_CONFIRM, self.ownerConfirm(subject))
				continue
			}
			post(self.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: self.header(), SidecarId: subject.sidecarId.Bytes()})
		case 12:
			lost := []testConfigDevice{subject, admin}[pick(2)]
			if pick(2) == 0 {
				post(self.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, self.revocation(subject, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
				continue
			}
			post(self.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, self.compromise(lost, 1+uint64(pick(int(self.n)))))
		case 13:
			header := self.log.State().base.header
			if 0 < header.GetFoldedThrough() && pick(3) == 0 {
				// as after a changed setting
				self.foldKept(header.GetFoldedThrough())
				continue
			}
			self.foldKept(header.GetVersion() + uint64(pick(int(self.n-header.GetVersion())+1)))
		}
	}
	self.foldKept(self.n)
	return accepted
}

// Wherever an honest log of repos is cut, a new device takes the base there and notes nothing.
func TestAStartTakesEveryHonestLogOfRepos(t *testing.T) {
	accepted := map[bridge.SignedType]int{}
	for seed := uint64(1); seed <= 8; seed += 1 {
		net := newTestConfigNet(t)
		for signedType, count := range net.generateRepos(seed, 160) {
			accepted[signedType] += count
		}
		if net.rowsByHand {
			t.Fatalf("seed %d: a base's rows are not the log's", seed)
		}
		for i, entryBytes := range net.entries {
			entry := &bridge.AuthEntry{}
			if err := proto.Unmarshal(entryBytes, entry); err != nil {
				t.Fatal(err)
			}
			if entry.GetKind() != bridge.AuthEntryKindBase {
				continue
			}
			source := net.recordsSource()
			log, err := net.startsAt(source, net.entries[:i+1])
			if err != nil {
				t.Fatalf("seed %d at %d: %v", seed, entry.GetN(), err)
			}
			if len(source.decided) != 0 {
				t.Errorf("seed %d at %d: decided %+v", seed, entry.GetN(), source.decided[0])
			}
			testConfigStatesEqual(t, net.statesAt[entry.GetN()], log.State())
		}
		_, kept := testConfigReplaysKept(t, net)
		for _, saved := range kept {
			source := net.recordsSource()
			source.saved = saved
			if _, err := net.startsAt(source, net.entries); err != nil {
				t.Fatalf("seed %d from %d: %v", seed, saved.N, err)
			}
		}
	}
	for _, signedType := range []bridge.SignedType{
		bridge.SignedType_SIGNED_REPO_CREATE, bridge.SignedType_SIGNED_REPO_GRANT, bridge.SignedType_SIGNED_EVS_SHARE, bridge.SignedType_SIGNED_REPO_REVOKE,
		bridge.SignedType_SIGNED_REPO_ADMIN, bridge.SignedType_SIGNED_REPO_DELETE, bridge.SignedType_SIGNED_REPO_RESTORE, bridge.SignedType_SIGNED_REPO_VERSIONING,
	} {
		if accepted[signedType] == 0 {
			t.Errorf("no %s took effect", signedType)
		}
	}
}

// An admin let a person's first device in and turns out compromised since before that. The owner confirms the device, which
// stands again and yet has no consent, so it creates no vault and lets no device in. A start judges both as the log did.
func TestAStartKnowsWhomACompromiseLeavesWithoutConsent(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("a")
	memberId := testConfigId("m")
	net.admitMember(net.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop := net.device("m laptop", memberId)
	sinceN := net.n + 1
	net.admitDevice(admin, laptop, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(admin, sinceN))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: laptop.sidecarId.Bytes()})
	state := net.log.State()
	if _, standing := state.standingSidecar(laptop.sidecarId, state.timeMs); !standing {
		t.Fatal("the confirmed laptop doesn't stand")
	}
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: testConfigId("m vault").Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	}, ErrConfigAuthority)
	net.mustRefuse(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("m phone", memberId), nil, false, 0, 0), ErrConfigAuthority)
	net.foldKept(net.n)
	if _, err := net.startsAt(net.recordsSource(), net.entries); err != nil {
		t.Error(err)
	}
}

// An audit ends at its time: the next base leaves it out, so nothing is left to opt out of, and a start judges the late
// opt-out as the log did. While it stands, no base leaves it out or names another reader.
func TestAStartEndsAnAuditWhenTheLogDoes(t *testing.T) {
	team := newTestConfigTeam(t)
	reader := testConfigId("audit tag").Bytes()
	_, optInId := team.propose(team.owner, bridge.SignedType_SIGNED_AUDIT_OPT_IN, &protocol.AuditOptIn{
		Header: team.header(), ReaderAtoms: [][]byte{reader}, NotAfter: team.timeMs + time.Hour.Milliseconds(),
	})
	if verdict := team.cosign(team.adminB, optInId); len(verdict.CompletedProposalId) == 0 {
		t.Fatalf("the opt-in: %v", verdict.Refusal)
	}
	for name, change := range map[string]func(rows *protocol.AclRows){
		"an audit left out": func(rows *protocol.AclRows) { rows.Audit = nil },
		"another reader": func(rows *protocol.AclRows) {
			rows.Audit.ReaderAtoms = append(rows.Audit.ReaderAtoms, testConfigId("another tag").Bytes())
		},
	} {
		testConfigRefusedFor(t, name, team.startsOverAccess(team.adminB, nil, change), team.adminB, "the audit")
	}
	if err := team.startsOverAccess(team.adminB, nil, func(rows *protocol.AclRows) {}); err != nil {
		t.Errorf("the honest base: %v", err)
	}

	team.timeMs += 2 * time.Hour.Milliseconds()
	team.mustPost(team.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, team.memberAdmitStatement("later"))
	team.foldKept(team.n)
	if team.log.State().aclRows.GetAudit() != nil {
		t.Fatal("the audit stands past its time")
	}
	_, optOutId := team.propose(team.owner, bridge.SignedType_SIGNED_AUDIT_OPT_OUT, &protocol.AuditOptOut{Header: team.header()})
	if verdict := team.cosign(team.adminB, optOutId); len(verdict.CompletedProposalId) != 0 {
		t.Fatal("an opt-out of nothing took effect")
	}
	team.foldKept(team.n)
	if _, err := team.startsAt(team.recordsSource(), team.entries); err != nil {
		t.Error(err)
	}
}

// Whether a rule let an agent create a repo, no record says. The base does, and the start notes the one it refused.
func TestAStartAsksTheBaseWhetherAnAgentCreatedARepo(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, _ := net.consentedMember("m")
	agent := net.device("m agent", memberId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, nil, true, net.timeMs+time.Hour.Milliseconds(), 0))
	repoId := testConfigId("agent repo")
	create := func() *protocol.RepoCreate {
		return &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	}
	refusedAt := net.mustRefuse(agent, bridge.SignedType_SIGNED_REPO_CREATE, create(), ErrConfigAuthority).Pin.GetVersion()
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Rules = append(rows.Rules, &protocol.AclRule{
			RuleId: testConfigId("agents' rule").Bytes(), SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_EPHEMERAL).Bytes()},
			Targets: []*protocol.AclTarget{aclWildcardRepoTarget()}, Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_ADMIN)},
		})
	})
	net.mustPost(agent, bridge.SignedType_SIGNED_REPO_CREATE, create())
	// the rule goes, and the repo stays
	net.withAclRows(func(rows *protocol.AclRows) { rows.Rules = nil })
	source := net.recordsSource()
	log, err := net.startsAt(source, net.entries)
	if err != nil {
		t.Fatal(err)
	}
	if log.State().Repo(repoId) == nil {
		t.Error("the agent's repo is gone")
	}
	if len(source.decided) != 1 || source.decided[0].N != refusedAt || source.decided[0].Took {
		t.Errorf("decided %+v, the refused creation at %d", source.decided, refusedAt)
	}
}

// Two bases that fold through the same entry, the later one after a changed setting: its retention point is past the
// earlier one's, so a removed admin and an old forwarding Delegation leave with it alone, and a start takes both. By then
// no base says any more that an agent's first try to create its repo was refused, and the second one stands.
func TestAStartTakesABaseWhoseFoldDidNotMove(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, laptop := net.consentedMember("m")
	phone := net.device("m phone", memberId)
	net.admitDevice(laptop, phone, 0)
	agent := net.device("m agent", memberId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, nil, true, net.timeMs+100*time.Hour.Milliseconds(), 0))
	repoId := testConfigId("agent repo")
	create := func() *protocol.RepoCreate {
		return &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	}
	net.mustRefuse(agent, bridge.SignedType_SIGNED_REPO_CREATE, create(), ErrConfigAuthority)
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Rules = append(rows.Rules, &protocol.AclRule{
			RuleId: testConfigId("agents' rule").Bytes(), SrcAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_EPHEMERAL).Bytes()},
			Targets: []*protocol.AclTarget{aclWildcardRepoTarget()}, Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_ADMIN)},
		})
	})
	createdAt := net.mustPost(agent, bridge.SignedType_SIGNED_REPO_CREATE, create()).Pin.GetVersion()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: laptop.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: laptop.sidecarId.Bytes()})
	first := net.forward(phone, "first")
	net.forward(phone, "second")
	sharedId := testConsentRowsRepo(net, net.owner, "shared", protocol.RepoKind_REPO_KIND_GENERAL)
	for _, change := range []protocol.RepoAdminChange{protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{Header: net.header(), RepoId: sharedId.Bytes(), SidecarId: laptop.sidecarId.Bytes(), Change: change})
	}
	for last := net.n; net.n <= last+configStatementWindow; {
		net.tick(&bridge.ApiTick{})
	}
	rebuilt := 0
	holds := func(admins int, forwarding bool) {
		t.Helper()
		state := net.log.State()
		if shared := state.Repo(sharedId); len(shared.GetAdmins()) != admins || (state.Delegation(first.id) != nil) != forwarding {
			t.Fatalf("the base at %d holds %d admins, the first forwarding %t", state.n, len(shared.GetAdmins()), state.Delegation(first.id) != nil)
		}
		if repo := state.Repo(repoId); repo.GetHoldersShrunkAt() == 0 || len(repo.GetAdmins()) != 1 || repo.GetAdmins()[0].GetAt() != createdAt {
			t.Fatalf("the agent's repo %v, created at %d", repo, createdAt)
		}
		source := net.recordsSource()
		log, err := net.startsAt(source, net.entries)
		if err != nil {
			t.Fatalf("a start at %d: %v", state.n, err)
		}
		if admins := log.State().Repo(repoId).GetAdmins(); len(admins) != 1 || admins[0].GetAt() != createdAt {
			t.Errorf("a start at %d has the agent's repo with %v", state.n, admins)
		}
		// the first try took effect in the replay until the second one came, which no later state may trip over
		history := source.records.log.history
		if view := history.view.Load(); view.from < createdAt {
			rebuilt += 1
			if after, err := history.rebuild(view, createdAt+1); err != nil || len(after.Repo(repoId).GetAdmins()) != 1 {
				t.Errorf("the replay's state after the second try: %v", err)
			}
		}
	}
	foldedThrough := net.n
	net.foldKept(foldedThrough)
	holds(2, true)
	net.foldKept(foldedThrough)
	holds(1, false)
	if rebuilt == 0 {
		t.Error("no replay held the second try")
	}
}

// What a repo's row says of its creation, once the ring names it no longer.
func TestARepoRowSaysWhetherItsCreationTookEffect(t *testing.T) {
	repoId := testConfigId("repo").Bytes()
	admin := func(at uint64) []*protocol.AclRepoAdminRow {
		return []*protocol.AclRepoAdminRow{{SidecarId: testConfigId("agent").Bytes(), Signer: testConfigId("agent").Bytes(), At: at}}
	}
	for _, c := range []struct {
		name string
		repo *protocol.AclRepo
		want configEvidence
	}{
		{name: "no row", repo: &protocol.AclRepo{RepoId: testConfigId("another").Bytes()}, want: configEvidenceRefused},
		{name: "its time", repo: &protocol.AclRepo{RepoId: repoId, HoldersShrunkTimeMs: 7000}, want: configEvidenceTook},
		{name: "a later creation's time", repo: &protocol.AclRepo{RepoId: repoId, HoldersShrunkTimeMs: 9000, Admins: admin(9)}, want: configEvidenceRefused},
		{name: "its creator, after a holder left", repo: &protocol.AclRepo{RepoId: repoId, HoldersShrunkAt: 12, HoldersShrunkTimeMs: 12000, Admins: admin(7)}, want: configEvidenceTook},
		{name: "neither", repo: &protocol.AclRepo{RepoId: repoId, HoldersShrunkAt: 12, HoldersShrunkTimeMs: 12000, Admins: admin(10)}, want: configEvidenceNone},
	} {
		if got := repoEvidence([]*protocol.AclRepo{c.repo}, repoId, 7, 7000); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// A head's settings and version rules are taken where a device that might sign them stood at some base, though it is gone
// since, and refused where none did. A start that was stopped remembers which it took, for the same head alone.
func TestAStartAsksWhoSignedItsHeadsSettings(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.device("owner laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	_, person := net.consentedMember("m")
	networkAdmin, itAdmin := net.device("network admin laptop", testConfigId("network admin")), net.device("it admin laptop", testConfigId("it admin"))
	for _, device := range []testConfigDevice{networkAdmin, itAdmin} {
		net.admitMember(net.owner, device.memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		net.admitDevice(net.owner, device, 0)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()},
		NetworkAdmins: [][]byte{networkAdmin.memberId.Bytes()}, ItAdmins: [][]byte{itAdmin.memberId.Bytes()},
	})
	net.foldKept(net.n)
	stoodAt := net.n
	// one that comes and goes between two bases signs no head
	brief := net.device("owner tablet", net.ownerMemberId)
	net.admitDevice(net.owner, brief, 0)
	for _, device := range []testConfigDevice{brief, laptop} {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	}
	net.foldKept(net.n)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("later"))
	net.foldKept(net.n)

	stranger := testConfigDevice{sidecarId: net.owner.sidecarId, memberId: net.ownerMemberId, key: person.key}
	settings := func(signer testConfigDevice) []byte {
		return net.sign(signer, bridge.SignedType_SIGNED_SERVICE_SETTINGS, testCarrySettings())
	}
	rules := func(signer testConfigDevice) []byte {
		return net.sign(signer, bridge.SignedType_SIGNED_VERSIONING_RULES, testCarryRules())
	}
	for _, c := range []struct {
		name     string
		settings []byte
		rules    []byte
		// the path of the record that is refused, empty for none
		refused string
	}{
		{name: "the owner's", settings: settings(net.owner), rules: rules(net.owner), refused: ""},
		{name: "a laptop's that is gone since", settings: settings(laptop), rules: rules(laptop), refused: ""},
		{name: "a network admin's rules", settings: nil, rules: rules(networkAdmin), refused: ""},
		{name: "a network admin's settings", settings: settings(networkAdmin), rules: nil, refused: ConfigHeadServiceSettingsPath},
		{name: "an IT admin's settings", settings: settings(itAdmin), rules: nil, refused: ConfigHeadServiceSettingsPath},
		{name: "an IT admin's rules beside the owner's settings", settings: settings(net.owner), rules: rules(itAdmin), refused: ConfigHeadVersioningRulesPath},
		{name: "a person's settings", settings: settings(person), rules: nil, refused: ConfigHeadServiceSettingsPath},
		{name: "a device's that no base saw", settings: settings(brief), rules: nil, refused: ConfigHeadServiceSettingsPath},
		{name: "another key's under the owner's name", settings: settings(stranger), rules: nil, refused: ConfigHeadServiceSettingsPath},
	} {
		source := net.recordsSource()
		source.head = testCarryHead(t, net, c.settings, c.rules)
		_, err := net.startsAt(source, net.entries)
		if c.refused == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		testConfigRefusedFor(t, c.name, err, net.owner, c.refused)
	}

	head, kept := testCarryHead(t, net, settings(laptop), nil), []*configReplaySaved{}
	source := net.recordsSource()
	source.head = head
	source.save = func(saved *configReplaySaved) error {
		kept = append(kept, testConfigReplayRead(t, saved))
		return nil
	}
	if _, err := net.startsAt(source, net.entries); err != nil {
		t.Fatal(err)
	}
	if len(kept) < 3 {
		t.Fatalf("kept %d replays", len(kept))
	}
	for _, saved := range kept {
		if len(saved.HeadRecords) != 1 || saved.HeadRecords[0].Taken != (stoodAt <= saved.N) {
			t.Errorf("kept at %d: %+v", saved.N, saved.HeadRecords)
		}
		again := net.recordsSource()
		again.head, again.saved = head, saved
		if _, err := net.startsAt(again, net.entries); err != nil {
			t.Errorf("from %d: %v", saved.N, err)
		}
		other := newConfigRecordsReplay(net.log, source.records.configRecordsReplayArgs)
		if err := other.holdHead(testCarryHead(t, net, settings(itAdmin), nil)); err != nil {
			t.Fatal(err)
		}
		if other.goOn(saved) {
			t.Errorf("a start under other settings goes on from %d", saved.N)
		}
	}
}
