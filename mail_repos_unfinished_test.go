//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One RepoCreate of another device that then breaks off: in the log, and with no key.
func (self *mailReposTestWorld) begin(signer Id, kind protocol.RepoKind) Id {
	self.t.Helper()
	repoId := NewEvsRepoId()
	if err := self.file(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: repoId.Bytes(), Kind: kind}); err != nil {
		self.t.Fatal(err)
	}
	return repoId
}

// Another device began to turn mail on and is gone. This one says so, before a press and at one, and changes nothing. On
// a person's yes to that very repo it deletes it, for 7 days restorable, makes its own and turns mail on.
func TestMailClientEnableOverWhatAnotherDeviceLeft(t *testing.T) {
	for name, state := range map[string]protocol.EvsRepoState{
		"before its key":       protocol.EvsRepoState_EVS_REPO_KEYING,
		"before it was placed": protocol.EvsRepoState_EVS_REPO_STATE_UNSPECIFIED,
	} {
		t.Log(name)
		world := newMailClientTestWorld(t)
		ctx := t.Context()
		_, other := world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_ADMIN)
		world.repos.rebuild()
		left := world.repos.begin(other, protocol.RepoKind_REPO_KIND_MAILCFG)
		world.repos.setEvsState(left, state)
		client := world.newClient()

		if _, err := client.Enable(ctx); !errors.Is(err, ErrMailBegunElsewhere) || !errors.Is(err, ErrMailConfigUnseated) || client.Enabled() {
			t.Fatalf("turning on alone: %v, on %t", err, client.Enabled())
		}
		status, err := client.Status(ctx)
		if err != nil || status.Unfinished == nil || *status.Unfinished != (MailUnfinished{RepoId: left, SidecarId: other, MayReplace: true}) {
			t.Fatalf("the status: %+v, %v", status.Unfinished, err)
		}
		if _, err := client.EnableOver(ctx, left, SidecarActUnconfirmed); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("with no person's word: %v", err)
		}
		if _, err := client.EnableOver(ctx, NewEvsRepoId(), SidecarActConfirmed); !errors.Is(err, ErrMailNotUnfinished) {
			t.Errorf("over another repo than the one that stands: %v", err)
		}
		if filed := world.repos.filedTypes(); len(filed) != 1 || client.Enabled() || world.api.enableCount != 0 {
			t.Fatalf("without a yes to it, %v were filed, on %t", filed, client.Enabled())
		}

		if _, err := client.EnableOver(ctx, left, SidecarActConfirmed); err != nil || !client.Enabled() || world.api.enableCount != 1 {
			t.Fatalf("over it: %v, on %t", err, client.Enabled())
		}
		want := []bridge.SignedType{
			bridge.SignedType_SIGNED_REPO_CREATE, bridge.SignedType_SIGNED_REPO_ADMIN, bridge.SignedType_SIGNED_REPO_DELETE,
			bridge.SignedType_SIGNED_REPO_CREATE, bridge.SignedType_SIGNED_REPO_CREATE,
		}
		if filed := world.repos.filedTypes(); !slices.Equal(filed, want) {
			t.Errorf("filed %v, want %v", filed, want)
		}
		if deletion := world.repos.state().Repo(left).GetDeletion(); deletion.GetDeletedAt() == 0 || deletion.GetNow() {
			t.Errorf("the repo it replaced: %+v", deletion)
		}
		repos, _, err := client.mailRepos()
		if err != nil {
			t.Fatal(err)
		}
		made, found := repos.MailConfigRepo()
		if !found || made == left || repos.keyStands(ctx, made) != nil {
			t.Errorf("the network's mailcfg is %s, found %t", made, found)
		}
		if status, err := client.Status(ctx); err != nil || status.Unfinished != nil || !status.Enabled {
			t.Errorf("the status after: %+v, %v", status, err)
		}

		// the yes given twice does nothing more
		if _, err := client.EnableOver(ctx, left, SidecarActConfirmed); err != nil || len(world.repos.filedTypes()) != len(want) {
			t.Errorf("once more: %v, %v filed", err, world.repos.filedTypes())
		}
		// and the device that began it takes the one that stands
		if repo, err := world.repos.repos(other).EnsureMailConfig(ctx); err != nil || repo.RepoId() != made || len(world.repos.filedTypes()) != len(want) {
			t.Errorf("the other device, back again: %v", err)
		}
	}
}

// A mailcfg that was finished is only waited for: nothing says that it was left, and no yes replaces it, also where its
// device finished it after the person was asked. Nor does anything where evs or gkm can't say, or while the network's
// repos are in two stores.
func TestMailClientEnableOverLeavesWhatWasFinished(t *testing.T) {
	const keying, active = protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ACTIVE
	stays := func(t *testing.T, world *mailClientTestWorld, client *MailClient, left Id, want error) {
		t.Helper()
		if status, err := client.Status(t.Context()); err != nil || status.Unfinished != nil {
			t.Errorf("the status: %+v, %v", status.Unfinished, err)
		}
		if _, err := client.Enable(t.Context()); err == nil || errors.Is(err, ErrMailBegunElsewhere) {
			t.Errorf("turning on alone: %v", err)
		}
		if _, err := client.EnableOver(t.Context(), left, SidecarActConfirmed); err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("over it: %v, want %v", err, want)
		}
		if deleted := world.repos.filedCount(bridge.SignedType_SIGNED_REPO_DELETE); deleted != 0 || client.Enabled() {
			t.Errorf("%d repos were deleted, on %t", deleted, client.Enabled())
		}
	}
	begun := func(t *testing.T) (*mailClientTestWorld, *MailClient, Id) {
		world := newMailClientTestWorld(t)
		_, other := world.repos.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
		world.repos.rebuild()
		left := world.repos.begin(other, protocol.RepoKind_REPO_KIND_MAILCFG)
		return world, world.newClient(), left
	}

	t.Log("finished before")
	{
		world, client, left := begun(t)
		world.repos.setEvsState(left, active)
		stays(t, world, client, left, ErrMailNotUnfinished)
	}
	t.Log("gkm can't say")
	{
		world, client, left := begun(t)
		world.repos.failKey = ErrGkmUnavailable
		stays(t, world, client, left, ErrGkmUnavailable)
	}
	t.Log("evs refuses")
	{
		world, client, left := begun(t)
		world.repos.handles = newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
		stays(t, world, client, left, nil)
	}
	for name, storage := range map[string]*SidecarStorageState{
		"while the storage moves":     {Migration: string(SidecarMigrationClashed)},
		"in a downgrade's grace":      {GraceKind: StorageGraceKindChosen},
		"where the move broke off":    {Migration: "failed"},
		"while the move is not begun": {Migration: "pending"},
	} {
		t.Log(name)
		world, client, left := begun(t)
		client.storageStateOverride = func() *SidecarStorageState { return storage }
		stays(t, world, client, left, ErrMailNotUnfinished)
	}
	t.Log("once the move is done")
	{
		_, client, left := begun(t)
		client.storageStateOverride = func() *SidecarStorageState { return &SidecarStorageState{Migration: string(SidecarMigrationDone)} }
		if status, err := client.Status(t.Context()); err != nil || status.Unfinished == nil || status.Unfinished.RepoId != left {
			t.Errorf("the status: %+v, %v", status.Unfinished, err)
		}
	}
	t.Log("finished after the person was asked")
	{
		world, client, left := begun(t)
		if status, err := client.Status(t.Context()); err != nil || status.Unfinished == nil {
			t.Fatalf("the status: %+v, %v", status, err)
		}
		// between this device's RepoAdmin and its RepoDelete
		world.repos.setEvsState(left, keying)
		world.repos.landed = func(signedType bridge.SignedType) {
			if signedType == bridge.SignedType_SIGNED_REPO_ADMIN {
				world.repos.setEvsState(left, active)
			}
		}
		if _, err := client.EnableOver(t.Context(), left, SidecarActConfirmed); !errors.Is(err, ErrMailNotUnfinished) || client.Enabled() ||
			world.repos.filedCount(bridge.SignedType_SIGNED_REPO_DELETE) != 0 {
			t.Errorf("over one that was finished meanwhile: %v, on %t", err, client.Enabled())
		}
	}
}

// The person's own mailbox, left by another of their devices: mail doesn't go on over one that takes none, and their yes
// makes a new one, while the network's mailcfg stays.
func TestMailClientEnableOverAMailboxLeftBehind(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := t.Context()
	phone := world.repos.fixture.device(world.member, world.device.Bytes())
	world.repos.rebuild()
	left := world.repos.begin(phone, protocol.RepoKind_REPO_KIND_MAILBOX)
	client := world.newClient()
	if _, err := client.Enable(ctx); !errors.Is(err, ErrMailBegunElsewhere) || client.Enabled() || world.api.enableCount != 0 {
		t.Fatalf("over a mailbox with no key: %v, on %t", err, client.Enabled())
	}
	status, err := client.Status(ctx)
	if err != nil || status.Unfinished == nil || *status.Unfinished != (MailUnfinished{RepoId: left, SidecarId: phone, MayReplace: true}) {
		t.Fatalf("the status: %+v, %v", status.Unfinished, err)
	}
	repos, _, err := client.mailRepos()
	if err != nil {
		t.Fatal(err)
	}
	configRepoId, _ := repos.MailConfigRepo()
	if _, err := client.EnableOver(ctx, left, SidecarActConfirmed); err != nil || !client.Enabled() {
		t.Fatalf("over it: %v, on %t", err, client.Enabled())
	}
	mailboxId, found := repos.Mailbox(world.member)
	if kept, _ := repos.MailConfigRepo(); !found || mailboxId == left || kept != configRepoId || repos.keyStands(ctx, mailboxId) != nil {
		t.Errorf("the mailbox is %s, found %t, and the mailcfg was replaced: %t", mailboxId, found, kept != configRepoId)
	}
}

// A device that writes no config is told what was left and replaces nothing. Nor does anybody replace a repo that isn't
// the mail's.
func TestMailReposReplaceUnfinishedIsItsOwnersOrAnAdmins(t *testing.T) {
	world := newMailReposTestWorld(t)
	ctx := t.Context()
	_, ownerDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	adminId, adminDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_ADMIN)
	memberId, memberDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.rebuild()
	config := world.begin(ownerDevice, protocol.RepoKind_REPO_KIND_MAILCFG)
	mailbox := world.begin(memberDevice, protocol.RepoKind_REPO_KIND_MAILBOX)
	repo := world.begin(memberDevice, protocol.RepoKind_REPO_KIND_GENERAL)

	unfinished, err := world.repos(memberDevice).Unfinished(ctx, memberId)
	if err != nil || unfinished == nil || *unfinished != (MailUnfinished{RepoId: config, SidecarId: ownerDevice}) {
		t.Fatalf("to a member: %+v, %v", unfinished, err)
	}
	filedCount := len(world.filedTypes())
	for name, each := range map[string]struct {
		sidecarId Id
		repoId    Id
	}{
		"a member's device, the network's mailcfg": {sidecarId: memberDevice, repoId: config},
		"an admin's device, a member's mailbox":    {sidecarId: adminDevice, repoId: mailbox},
		"an admin's device, a repo of files":       {sidecarId: adminDevice, repoId: repo},
		"the device that began it":                 {sidecarId: ownerDevice, repoId: config},
	} {
		if err := world.repos(each.sidecarId).ReplaceUnfinished(ctx, each.repoId); !errors.Is(err, ErrMailNotUnfinished) || len(world.filedTypes()) != filedCount {
			t.Errorf("%s: %v, %v filed", name, err, world.filedTypes())
		}
	}
	if unfinished, err := world.repos(adminDevice).Unfinished(ctx, adminId); err != nil || unfinished == nil || !unfinished.MayReplace {
		t.Errorf("to an admin: %+v, %v", unfinished, err)
	}
	// its own is resumed, and is nobody's to replace for it
	if unfinished, err := world.repos(ownerDevice).Unfinished(ctx, NewId()); err != nil || unfinished != nil {
		t.Errorf("to the device that began it: %+v, %v", unfinished, err)
	}
}

// A device whose creation broke off, still running when another replaced its repo: it doesn't go on with the deleted
// one, whether or not the new one stands yet. And the device that replaced it doesn't take the old one again while its
// state still shows it, but does once it was restored.
func TestMailReposTakeWhatStandsAfterAReplacement(t *testing.T) {
	world := newMailReposTestWorld(t)
	ctx := t.Context()
	_, firstDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	_, secondDevice := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.rebuild()
	first, second := world.repos(firstDevice), world.repos(secondDevice)
	broken := errors.New("the connection broke")
	world.failCreation = broken
	if _, err := first.EnsureMailConfig(ctx); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	left, _ := first.MailConfigRepo()

	before := world.state()
	if err := second.ReplaceUnfinished(ctx, left); err != nil {
		t.Fatal(err)
	}
	if repoId, found := first.MailConfigRepo(); found {
		t.Fatalf("%s stands after it was deleted", repoId)
	}
	second.state = func() *AclState { return before }
	if repoId, found := second.MailConfigRepo(); found {
		t.Errorf("the device that replaced it still takes %s", repoId)
	}
	second.state = world.state

	repo, err := first.EnsureMailConfig(ctx)
	if err != nil || repo.RepoId() == left {
		t.Fatalf("the first device's next: %v", err)
	}
	if last := world.creations[len(world.creations)-1]; last.ResumeRepoId != nil {
		t.Errorf("it went on with %s", last.ResumeRepoId)
	}
	if taken, found := second.MailConfigRepo(); !found || taken != repo.RepoId() {
		t.Errorf("the second device takes %s, found %t", taken, found)
	}

	deletionId := world.state().Repo(left).GetDeletion().GetDeletionId()
	if err := world.file(secondDevice, bridge.SignedType_SIGNED_REPO_RESTORE, &protocol.RepoRestore{RepoId: left.Bytes(), DeletionId: deletionId}); err != nil {
		t.Fatal(err)
	}
	for name, repos := range map[string]*MailRepos{"the first": first, "the second": second} {
		if taken, found := repos.MailConfigRepo(); !found || taken != left {
			t.Errorf("restored, %s device takes %s, found %t", name, taken, found)
		}
	}
}

// Activated is evs's own word: a repo it keys or never placed was never active, and what it doesn't say is an error.
func TestEvsRepoActivated(t *testing.T) {
	repoId := NewEvsRepoId()
	for _, each := range []struct {
		name   string
		state  protocol.EvsRepoState
		status int
		code   protocol.EvsRefusalCode
		want   bool
		fails  bool
	}{
		{name: "keying", state: protocol.EvsRepoState_EVS_REPO_KEYING},
		{name: "active", state: protocol.EvsRepoState_EVS_REPO_ACTIVE, want: true},
		{name: "moving", state: protocol.EvsRepoState_EVS_REPO_MOVING, want: true},
		{name: "no state", fails: true},
		{name: "never placed", status: http.StatusNotFound, code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND},
		{name: "a 404 that isn't evs's", status: http.StatusNotFound, fails: true},
		{name: "deleted", status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, fails: true},
		{name: "refused", status: http.StatusForbidden, code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE, fails: true},
	} {
		asked := ""
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			asked = request.Method + " " + request.URL.Path
			if each.status != 0 {
				evsTestRefuse(writer, &evsTestRefusal{status: each.status, reply: &protocol.EvsRefusalReply{Code: each.code}})
				return
			}
			body, _ := proto.Marshal(&protocol.EvsRepoObject{RepoId: repoId.Bytes(), State: each.state})
			writer.Write(body)
		}), newEvsTestStore(t))
		active, err := test.client.Repo(repoId).Activated(t.Context())
		if active != each.want || (err != nil) != each.fails || asked != "GET /evs/v1/repos/"+evsUrlId(repoId) {
			t.Errorf("%s: %t, %v, by %q", each.name, active, err, asked)
		}
	}
}

// A store that the network's storage has moved to says nothing of a mailbox that isn't there: it stayed where the storage
// was, until a device of its member's brings it. Nobody is offered to replace it, and a yes from before deletes nothing.
func TestMailReposUnfinishedIsNotWhatStayedBehind(t *testing.T) {
	world := newMailReposTestWorld(t)
	ctx := t.Context()
	memberId, phone := world.fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	laptop := world.fixture.device(memberId, phone.Bytes())
	world.rebuild()
	left := world.begin(phone, protocol.RepoKind_REPO_KIND_MAILBOX)
	world.setEvsState(left, protocol.EvsRepoState_EVS_REPO_STATE_UNSPECIFIED)
	repos := world.repos(laptop)
	if unfinished, err := repos.Unfinished(ctx, memberId); err != nil || unfinished == nil || unfinished.RepoId != left {
		t.Fatalf("in the store that the network began with: %+v, %v", unfinished, err)
	}
	// the mailbox was filed at aclTestNow
	world.configActiveMs = aclTestNow.Add(24 * time.Hour).UnixMilli()
	filedCount := len(world.filedTypes())
	if unfinished, err := repos.Unfinished(ctx, memberId); err != nil || unfinished != nil {
		t.Fatalf("in a store that came later: %+v, %v", unfinished, err)
	}
	if err := repos.ReplaceUnfinished(ctx, left); !errors.Is(err, ErrMailNotUnfinished) || len(world.filedTypes()) != filedCount {
		t.Fatalf("a yes to it: %v", err)
	}
}
