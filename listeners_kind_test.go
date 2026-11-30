// LSTN-M13-05: the listeners feature's repo kind (DESIGN-COMPUTE §26.6, D-LSTN-3, D-ACL-24's shape) in the ACL engine:
// what EvsAccess gives each subject, which no document widens or narrows; its admins the config writers; the access
// log's statements it refuses and takes; a rule naming it refused at validation; its group leaf-ranked; its kind
// default's row; and §2.8's rows naming the kind with no row of its own. Pure, on every leg.

package sidecar

import (
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The statement cast with the network's listeners repo, created by the owner's device, a config writer, beside an
// ephemeral device, a parked one and a tag for the agent's rule.
type testListenersKindCast struct {
	*aclStatementCast
	burner      Id
	parked      Id
	listenersId Id
}

func newTestListenersKindCast() *testListenersKindCast {
	cast := &testListenersKindCast{aclStatementCast: newAclStatementCast()}
	fixture := cast.fixture
	cast.burner = fixture.device(cast.member, cast.laptop.Bytes())
	fixture.admission(cast.burner).Ephemeral = true
	cast.parked = fixture.device(cast.member, cast.laptop.Bytes())
	fixture.view.parked[cast.parked] = true
	repoId, row := fixture.repo(protocol.RepoKind_REPO_KIND_LISTENERS, Id{})
	row.Admins = []*protocol.AclRepoAdminRow{{SidecarId: cast.ownerDevice.Bytes(), Signer: cast.ownerDevice.Bytes(), At: fixture.next()}}
	cast.listenersId = repoId
	return cast
}

// §26.6's table as EvsAccess gives it, with no document and with one: every admitted sidecar reads, ephemeral and
// tagged ones included; every one not read_only writes; the config writers administer; a read_only device reads alone;
// a revoked or parked one gets nothing; and the readers and writers sets agree. No deposit anywhere.
func TestListenersKindDefaultsTable(t *testing.T) {
	for _, hasDocument := range []bool{false, true} {
		cast := newTestListenersKindCast()
		cast.fixture.rows.HasDocument = hasDocument
		state := cast.fixture.state(t)
		written := AclEvsRead | AclEvsWrite
		cases := []struct {
			name      string
			sidecarId Id
			rights    AclEvsRights
		}{
			{name: "the owner's device, a config writer and the creator", sidecarId: cast.ownerDevice, rights: written | AclEvsAdmin},
			{name: "the admin's device, a config writer", sidecarId: cast.adminDevice, rights: written | AclEvsAdmin},
			{name: "a member's laptop", sidecarId: cast.laptop, rights: written},
			{name: "a member's second device", sidecarId: cast.phone, rights: written},
			{name: "another member's device", sidecarId: cast.stranger, rights: written},
			{name: "a tagged agent", sidecarId: cast.agent, rights: written},
			{name: "an ephemeral device", sidecarId: cast.burner, rights: written},
			{name: "a read_only device", sidecarId: cast.pageWorker, rights: AclEvsRead},
			{name: "a revoked device", sidecarId: cast.revoked},
			{name: "a parked device", sidecarId: cast.parked},
		}
		readers := []Id{}
		writers := []Id{}
		for _, c := range cases {
			for _, audience := range []AclTokenAudience{AclTokenAudienceEvs, AclTokenAudienceGkm} {
				if rights := aclTestRights(state, c.sidecarId, cast.listenersId, audience); rights != c.rights {
					t.Errorf("document %t, %s at %d: %b, want %b", hasDocument, c.name, audience, rights, c.rights)
				}
			}
			if c.rights.Has(AclEvsRead) {
				readers = append(readers, c.sidecarId)
			}
			if c.rights.Has(AclEvsWrite) {
				writers = append(writers, c.sidecarId)
			}
		}
		slices.SortFunc(readers, Id.Cmp)
		slices.SortFunc(writers, Id.Cmp)
		if got := state.RepoReaders(cast.listenersId, aclTestNow); !slices.Equal(got, readers) {
			t.Errorf("document %t: readers %v, want %v", hasDocument, got, readers)
		}
		if got := state.RepoWriters(cast.listenersId, aclTestNow); !slices.Equal(got, writers) {
			t.Errorf("document %t: writers %v, want %v", hasDocument, got, writers)
		}
	}
}

// No document widens or narrows the kind (D-ACL-24): a rule naming the repo outright with every evs action, evs:*, and
// the audit block's reader add nothing and take nothing away, for a tagged agent and an ephemeral device alike.
func TestListenersKindNoRuleWidensOrNarrows(t *testing.T) {
	everything := []protocol.AclAction{protocol.AclAction_ACL_ACTION_DEPOSIT, protocol.AclAction_ACL_ACTION_READ,
		protocol.AclAction_ACL_ACTION_WRITE, protocol.AclAction_ACL_ACTION_ADMIN}
	rightsOf := func(withRules bool) map[Id]AclEvsRights {
		cast := newTestListenersKindCast()
		fixture := cast.fixture
		if withRules {
			tagId := fixture.tag(cast.member)
			fixture.admission(cast.agent).TagIds = append(fixture.admission(cast.agent).TagIds, tagId)
			everyone := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SIDECAR)
			fixture.rule([]Id{tagId, everyone}, []*protocol.AclTarget{aclRepoTarget(cast.listenersId)}, everything...)
			fixture.rule([]Id{tagId, everyone}, []*protocol.AclTarget{{RepoId: make([]byte, len(Id{}))}}, everything...)
		}
		state := fixture.state(t)
		rights := map[Id]AclEvsRights{}
		for _, sidecarId := range []Id{cast.agent, cast.burner, cast.pageWorker, cast.laptop} {
			rights[sidecarId] = aclTestRights(state, sidecarId, cast.listenersId, AclTokenAudienceEvs)
		}
		return rights
	}
	without, with := rightsOf(false), rightsOf(true)
	if len(without) != len(with) {
		t.Fatalf("%d subjects and %d", len(without), len(with))
	}
	// the casts draw fresh ids, so the subjects compare by the order they were asked in
	withoutRights, withRights := []AclEvsRights{}, []AclEvsRights{}
	for _, rights := range without {
		withoutRights = append(withoutRights, rights)
	}
	for _, rights := range with {
		withRights = append(withRights, rights)
	}
	slices.Sort(withoutRights)
	slices.Sort(withRights)
	if !slices.Equal(withoutRights, withRights) {
		t.Errorf("rules changed the kind's rights: %v to %v", withoutRights, withRights)
	}
}

// The kind's admins are the config writers by kind (§26.6): the creator's admin row counts only while it writes config
// heads, a config writer that created nothing administers, a RepoAdmin row of another device adds nothing, and a deleted
// repo leaves the config writers admin alone.
func TestListenersKindAdminsAreTheConfigWriters(t *testing.T) {
	cast := newTestListenersKindCast()
	fixture := cast.fixture
	row := fixture.rows.Repos[len(fixture.rows.Repos)-1]
	row.Admins = append(row.Admins, &protocol.AclRepoAdminRow{SidecarId: cast.laptop.Bytes(), Signer: cast.ownerDevice.Bytes(), At: fixture.next()})
	// the creator stops writing config heads
	fixture.view.configWriters[cast.ownerDevice] = false
	state := fixture.state(t)
	if rights := aclTestRights(state, cast.ownerDevice, cast.listenersId, AclTokenAudienceEvs); rights.Has(AclEvsAdmin) {
		t.Errorf("a creator that writes no config heads administers: %b", rights)
	}
	if rights := aclTestRights(state, cast.laptop, cast.listenersId, AclTokenAudienceEvs); rights.Has(AclEvsAdmin) {
		t.Errorf("an admin row's device administers: %b", rights)
	}
	if rights := aclTestRights(state, cast.adminDevice, cast.listenersId, AclTokenAudienceEvs); !rights.Has(AclEvsAdmin) {
		t.Errorf("a config writer does not administer: %b", rights)
	}
	// deleted: the config writers' admin alone, nothing else to anyone
	row.Deletion = &protocol.AclRepoDeletionRow{DeletionId: NewId().Bytes(), DeletedAt: fixture.next(), DeletedTimeMs: aclTestNow.UnixMilli()}
	state = fixture.state(t)
	if access := state.EvsAccess(AclSidecarSubject(cast.adminDevice), cast.listenersId, AclTokenAudienceEvs, aclTestNow); access.Rights != AclEvsAdmin {
		t.Errorf("a config writer on the deleted repo: %+v", access)
	}
	if access := state.EvsAccess(AclSidecarSubject(cast.laptop), cast.listenersId, AclTokenAudienceEvs, aclTestNow); access.Allowed || access.Reason != AclReasonRepoDeleted {
		t.Errorf("a member's device on the deleted repo: %+v", access)
	}
}

// §26.6's refusals at the access log: a RepoCreate only by a config writer, one a network, a second refused standing or
// deleted; RepoAdmin adds, RepoGrant, RepoRevoke, RepoVersioning and EvsShare refused whoever signs; a RepoAdmin
// remove and a RepoDelete by a config writer taken, a RepoDelete by any other refused; and the kind takes no drop.
func TestListenersKindStatements(t *testing.T) {
	cast := newTestListenersKindCast()
	fixture := cast.fixture
	state := fixture.state(t)
	repoId := cast.listenersId.Bytes()
	member := cast.laptop.Bytes()
	check := func(name string, statement *AclStatement, refusal error) {
		t.Helper()
		_, err := state.CheckStatement(statement, nil)
		if refusal == nil {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			return
		}
		if aclTestRefusal(err) != refusal {
			t.Errorf("%s: %v, want %v", name, err, refusal)
		}
	}
	create := func() *protocol.RepoCreate {
		return &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS}
	}
	check("a second RepoCreate by a config writer", fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create(), cast.adminDevice), ErrConfigRule)
	check("a RepoCreate by a member's device", fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create(), cast.laptop), ErrConfigAuthority)
	check("a RepoCreate by a tagged agent", fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create(), cast.agent), ErrConfigAuthority)
	check("a RepoAdmin add by a config writer", fixture.statement(bridge.SignedType_SIGNED_REPO_ADMIN,
		&protocol.RepoAdmin{RepoId: repoId, SidecarId: member, Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}, cast.ownerDevice), ErrConfigRule)
	check("a RepoAdmin remove by a config writer", fixture.statement(bridge.SignedType_SIGNED_REPO_ADMIN,
		&protocol.RepoAdmin{RepoId: repoId, SidecarId: cast.ownerDevice.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE}, cast.adminDevice), nil)
	check("a RepoGrant by a config writer", fixture.statement(bridge.SignedType_SIGNED_REPO_GRANT,
		&protocol.RepoGrant{RepoId: repoId, Subject: member, Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER}, cast.ownerDevice), ErrConfigRule)
	check("a RepoRevoke by a config writer", fixture.statement(bridge.SignedType_SIGNED_REPO_REVOKE,
		&protocol.RepoRevoke{RepoId: repoId, Subject: member}, cast.ownerDevice), ErrConfigRule)
	check("a RepoVersioning by a config writer", fixture.statement(bridge.SignedType_SIGNED_REPO_VERSIONING,
		&protocol.RepoVersioning{RepoId: repoId, Lock: protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED}, cast.ownerDevice), ErrConfigRule)
	check("an EvsShare by a config writer", fixture.statement(bridge.SignedType_SIGNED_EVS_SHARE,
		&protocol.EvsShare{RepoId: repoId, Subject: cast.agent.Bytes()}, cast.ownerDevice), ErrConfigRule)
	check("a RepoDelete by a member's device", fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE,
		&protocol.RepoDelete{RepoId: repoId, DeletionId: NewId().Bytes()}, cast.laptop), ErrConfigAuthority)
	check("a RepoDelete by a config writer", fixture.statement(bridge.SignedType_SIGNED_REPO_DELETE,
		&protocol.RepoDelete{RepoId: repoId, DeletionId: NewId().Bytes()}, cast.adminDevice), nil)
	if decision := state.MayDrop(cast.ownerDevice, cast.listenersId, aclTestNow); decision.Allowed {
		t.Errorf("a config writer may drop in the listeners repo: %+v", decision)
	}

	// a second RepoCreate is refused once the first is deleted too, and a network with none takes a config writer's
	deleted := newTestListenersKindCast()
	deleted.fixture.rows.Repos[len(deleted.fixture.rows.Repos)-1].Deletion = &protocol.AclRepoDeletionRow{
		DeletionId: NewId().Bytes(), DeletedAt: deleted.fixture.next(), DeletedTimeMs: aclTestNow.UnixMilli()}
	deletedState := deleted.fixture.state(t)
	if _, err := deletedState.CheckStatement(deleted.fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create(), deleted.adminDevice), nil); aclTestRefusal(err) != ErrConfigRule {
		t.Errorf("a RepoCreate beside a deleted listeners repo: %v", err)
	}
	none := newAclStatementCast()
	noneState := none.fixture.state(t)
	if _, err := noneState.CheckStatement(none.fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create(), none.adminDevice), nil); err != nil {
		t.Errorf("a config writer's first RepoCreate: %v", err)
	}
	if _, err := noneState.CheckStatement(none.fixture.statement(bridge.SignedType_SIGNED_REPO_CREATE, create(), none.pageWorker), nil); err == nil {
		t.Error("a read_only device's RepoCreate was taken")
	}
}

// A grant naming the listeners repo is refused at validation, whatever it allows, as one naming the config or the
// directory is (D-ACL-24); the nearest grant on a general repo passes.
func TestListenersKindRuleNamingItRefusedAtValidation(t *testing.T) {
	world := newAclValidateWorld()
	world.repo("listeners", protocol.RepoKind_REPO_KIND_LISTENERS, Id{})
	for _, action := range []string{"read", "write", "admin", "deposit"} {
		refused := aclValidateDocument(`"grants": [{"src": ["tag:db"], "dst": ["evs:listeners"], "allow": ["` + action + `"]}]`)
		if err := aclValidate(world, refused, nil, nil); err == nil || !strings.Contains(err.Error(), "listeners repo") {
			t.Errorf("%s on the listeners repo: %v", action, err)
		}
	}
	accepted := aclValidateDocument(`"grants": [{"src": ["tag:db"], "dst": ["evs:notes"], "allow": ["read"]}]`)
	if err := aclValidate(world, accepted, nil, nil); err != nil {
		t.Errorf("the general repo's grant: %v", err)
	}
}

// The kind's place among the readers' predicates: known, not owner-bound, owning nothing, taking no grant, no deposit
// and no versioning rule, its group leaf-ranked, its RepoCreate needing the listeners feature, and its row in the kind
// table read by every admitted sidecar and written by every one not read_only, no document adding a right.
func TestListenersKindPredicates(t *testing.T) {
	kind := protocol.RepoKind_REPO_KIND_LISTENERS
	// evs's own predicate is the default leg's, which acl_compute_repo_kinds_test.go holds to the same answer
	if !aclRepoKindKnown(kind) || mlsCheckUrGroup(&MlsUrGroup{Kind: kind}) != nil {
		t.Error("the listeners kind is unknown to a reader")
	}
	if aclRepoKindOwnerBound(kind) || !AclRepoKindOwnerFits(kind, false) || AclRepoKindOwnerFits(kind, true) {
		t.Error("the listeners kind binds an owner")
	}
	if aclRepoKindTakesGrants(kind) || GkmRepoKindTakesDeposits(kind) || aclRepoKindVersioningNamed(kind) || aclRepoKindGeneral(kind) {
		t.Error("the listeners kind takes grants, deposits, versioning rules or the wildcard")
	}
	if !aclRepoKindLeafRanked(kind) || !GkmSignerHintedGroup(&protocol.AclRepo{Kind: kind}) {
		t.Error("the listeners group is not leaf-ranked or signer-hinted")
	}
	if GkmDirectoryRepoCheck(&protocol.AclRepo{Kind: kind, OwnerMemberId: NewId().Bytes()}) == nil {
		t.Error("a listeners repo with an owner is driven")
	}
	row, found := aclKindDefault(kind)
	if !found || row.Read != AclKindAudienceAdmitted || row.Write != AclKindAudienceNotReadOnly || row.Deposit != AclKindAudienceNone ||
		row.DocumentRights != 0 || row.Wildcard || row.OwnerBound || row.MailIndexers != 0 {
		t.Errorf("the kind table's row: %+v %t", row, found)
	}
	if !aclRepoKindListeners(kind) || aclRepoKindListeners(protocol.RepoKind_REPO_KIND_DIRECTORY) {
		t.Error("aclRepoKindListeners")
	}
}

// §26.11: the kind adds no metadata row; api-7's and evs-1's kind lists name it (§14.6, CARCH's rows). The native legs
// read the list; a Worker has no file system.
func TestListenersKindMetadataRows(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("a Worker has no file system: the native legs read metadata_list.yml")
	}
	listBytes, err := os.ReadFile("metadata_list.yml")
	if err != nil {
		t.Fatal(err)
	}
	rowOf := func(id string) string {
		text := string(listBytes)
		start := strings.Index(text, "\n"+id+":\n")
		if start < 0 {
			return ""
		}
		rest := text[start+len(id)+3:]
		for _, line := range strings.SplitAfter(rest, "\n") {
			if line != "" && line[0] != ' ' && line[0] != '#' && line[0] != '\n' {
				end := strings.Index(rest, line)
				return rest[:end]
			}
		}
		return rest
	}
	for _, id := range []string{"api-7", "evs-1"} {
		if row := rowOf(id); !strings.Contains(row, "listeners, one a network") {
			t.Errorf("%s's row does not name the listeners kind", id)
		}
	}
	if strings.Contains(string(listBytes), "\nlisteners-1:") || strings.Contains(string(listBytes), "\nlstn-1:") {
		t.Error("the listeners kind added a metadata row of its own")
	}
}
