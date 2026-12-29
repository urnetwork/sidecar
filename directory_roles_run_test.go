//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	testDirectorySales = "group:sales-0123456789ab@directory"
	testDirectoryIt    = "group:it-ba9876543210@directory"
)

// Whoever makes the steps, as a test sets it: what it answers for each, and what it was told to make.
type testDirectoryActor struct {
	read *DirectoryRoles
	// the log's count for a step, 1 for none, and what each policy plan says beside its digest
	needed map[string]int
	policy AclPolicyEditPlan
	// what the nth signature or save does, and what a plan made after it answers for the effect
	signed map[int]DirectoryRolesStepSigned
	failed map[int]error
	moved  func(made []string)
	// what each change of a built-in role may lose, and the yeses to lose it
	inboxes   []*InboxKeysAnswer
	losesKeys int
	// how many more people a built-in role finds a paid seat for, nil for a Team held to no number
	freeSeats *int

	made []string
	// differs with each head
	head int
}

func (self *testDirectoryActor) name(step *DirectoryRolesStep) string {
	return strings.TrimSpace(fmt.Sprintf("%s %s%s %s", step.Kind, step.RoleKey, step.Role, step.Group))
}

func (self *testDirectoryActor) neededFor(step *DirectoryRolesStep) int {
	return max(1, self.needed[step.Kind])
}

func (self *testDirectoryActor) make(name string, digest string) (*DirectoryRolesStepSigned, error) {
	if err := self.failed[len(self.made)]; err != nil {
		return nil, err
	}
	signed := self.signed[len(self.made)]
	self.made = append(self.made, name+" by "+digest)
	self.head += 1
	if self.moved != nil {
		self.moved(self.made)
	}
	return &signed, nil
}

func (self *testDirectoryActor) DirectoryRoles(ctx context.Context) (*DirectoryRoles, error) {
	return self.read, nil
}

func (self *testDirectoryActor) PlanDirectoryPolicy(ctx context.Context, editing *AclPolicyEditing) (*AclPolicyEditPlan, error) {
	plan := self.policy
	if plan.Digest = fmt.Sprintf("policy at %d", self.head); plan.Refusals != nil || plan.PreviewOnly {
		plan.Digest = ""
	}
	plan.ConfigVersion = uint64(self.head)
	for _, edit := range editing.Edits {
		plan.Changes = append(plan.Changes, &AclPolicyEditChange{Act: edit.Act, Email: edit.Email, Group: edit.Group})
	}
	return &plan, nil
}

func (self *testDirectoryActor) SaveDirectoryPolicy(ctx context.Context, editing *AclPolicyEditing, digest string) error {
	texts := []string{}
	for _, edit := range editing.Edits {
		texts = append(texts, strings.TrimSpace(edit.Act+" "+edit.Group+edit.BuiltIn+" "+edit.Email+edit.Directory))
	}
	_, err := self.make("policy "+strings.Join(texts, ", "), digest)
	return err
}

func (self *testDirectoryActor) PlanDirectoryFollow(ctx context.Context, step *DirectoryRolesStep) (*SidecarFollowPlan, error) {
	return &SidecarFollowPlan{Needed: self.neededFor(step), Digest: "follow " + step.RoleKey + step.Group}, nil
}

func (self *testDirectoryActor) SignDirectoryFollow(ctx context.Context, step *DirectoryRolesStep, digest string) (*DirectoryRolesStepSigned, error) {
	return self.make(self.name(step), digest)
}

func (self *testDirectoryActor) PlanDirectoryRights(ctx context.Context, step *DirectoryRolesStep) (*SidecarRightsPlan, error) {
	return &SidecarRightsPlan{Needed: self.neededFor(step), Digest: fmt.Sprintf("rights of %d", len(step.MemberIds))}, nil
}

func (self *testDirectoryActor) SignDirectoryRights(ctx context.Context, step *DirectoryRolesStep, digest string) (*DirectoryRolesStepSigned, error) {
	return self.make(self.name(step), digest)
}

func (self *testDirectoryActor) PlanDirectoryRole(ctx context.Context, step *DirectoryRolesStep) (*SidecarRolePlan, error) {
	plan := &SidecarRolePlan{MemberId: step.MemberIds[0], Needed: self.neededFor(step), Digest: fmt.Sprintf("role at %d", self.head),
		Roles: []*TeamAccessRoleChange{{MemberId: step.MemberIds[0], After: step.Role}}, Inboxes: self.inboxes}
	if self.freeSeats != nil && *self.freeSeats <= len(self.made) {
		plan.Seats = TeamSeatsAnswerOf(&QuotaRefusal{LimitKey: QuotaLimitKeyTeamSeats, Limit: 3, Used: 3, Upgrade: true})
	}
	return plan, nil
}

func (self *testDirectoryActor) SignDirectoryRole(ctx context.Context, step *DirectoryRolesStep, digest string, losesKeys bool) (*DirectoryRolesStepSigned, error) {
	if losesKeys {
		self.losesKeys += 1
	}
	return self.make(self.name(step), digest)
}

// A Team whose own role with a right follows Sales, whose Admin follows IT, and where two people of each wait.
func newTestDirectoryActor() (actor *testDirectoryActor, own *DirectoryRole, admin *DirectoryRole) {
	roleId, holder := Id{7}, Id{1}
	own = &DirectoryRole{Key: "role:" + roleId.String(), Kind: TeamAccessRoleOwn, Name: "Sales desk", Group: testDirectorySales, Signed: true, Manages: true,
		RoleId: &roleId, PolicyGroup: "group:desk", Rights: MemberRightDevices.Names(), HolderIds: []Id{holder}, MemberIds: []Id{holder}}
	admin = &DirectoryRole{Key: teamAccessBuiltInKey(bridge.MemberRole_MEMBER_ROLE_ADMIN), Kind: TeamAccessRoleBuiltIn, Name: "admin", Group: testDirectoryIt, Signed: true, Manages: true}
	person := func(id byte, role *DirectoryRole, reason string) *DirectoryRolePerson {
		return &DirectoryRolePerson{MemberId: Id{id}, Email: fmt.Sprintf("p%d@team-test.example", id), Group: role.Group, RoleKey: role.Key, Reason: reason}
	}
	return &testDirectoryActor{read: &DirectoryRoles{Connected: true, MayChange: true, Roles: []*DirectoryRole{own, admin},
		Groups: []*DirectoryRoleGroup{
			{Group: testDirectorySales, Name: "Sales", RoleKey: own.Key, MemberIds: []Id{{2}, {3}}}, {Group: testDirectoryIt, Name: "IT", RoleKey: admin.Key, MemberIds: []Id{{4}, {5}}},
			{Group: "group:new-aaaaaaaaaaaa@directory", Name: "New"}, {Group: "group:old-bbbbbbbbbbbb@directory", Name: "old", Gone: true},
		},
		Waiting: []*DirectoryRolePerson{person(2, own, ""), person(3, own, ""), person(4, admin, ""), person(5, admin, ""), person(6, admin, DirectoryRoleNoDevice)},
		Leaving: []*DirectoryRolePerson{{MemberId: holder, Email: "p1@team-test.example", RoleKey: own.Key, PolicyEmails: []string{"P1@team-test.example"}}},
	}}, own, admin
}

func testDirectoryRun(t *testing.T, actor *testDirectoryActor, change *DirectoryRolesChange) (*DirectoryRolesPlan, *DirectoryRolesSigned, error) {
	t.Helper()
	plan, err := PlanDirectoryRoles(t.Context(), actor, change)
	if err != nil {
		t.Fatal(err)
	}
	if len(actor.made) != 0 {
		t.Fatalf("the plan made %q", actor.made)
	}
	signed, err := SignDirectoryRoles(t.Context(), actor, plan, false)
	return plan, signed, err
}

// Access comes before the rights that go with it, and rights go before access: nobody holds a right without the role.
func TestDirectoryRolesOrder(t *testing.T) {
	actor, own, _ := newTestDirectoryActor()
	plan, signed, err := testDirectoryRun(t, actor, &DirectoryRolesChange{Act: DirectoryRolesGive, People: actor.read.Waiting[:2]})
	want := []string{
		"policy person_add group:desk p2@team-test.example, person_add group:desk p3@team-test.example by policy at 0", "rights " + own.Key + " by rights of 3",
	}
	if err != nil || !slices.Equal(actor.made, want) || signed.StepCount != 2 || signed.Waits || signed.Pending || len(plan.People) != 2 || plan.Policy == nil || plan.Needed != 1 {
		t.Fatalf("made %q, %+v, %+v, %v", actor.made, plan, signed, err)
	}
	actor, own, _ = newTestDirectoryActor()
	if _, _, err := testDirectoryRun(t, actor, &DirectoryRolesChange{Act: DirectoryRolesTake, People: actor.read.Leaving}); err != nil ||
		!slices.Equal(actor.made, []string{"rights " + own.Key + " by rights of 0", "policy person_remove group:desk P1@team-test.example by policy at 1"}) {
		t.Fatalf("made %q, %v", actor.made, err)
	}
}

// A group stands for one role: another role that followed it stops first in the policy, and in the log.
func TestDirectoryRolesFollowMovesAGroup(t *testing.T) {
	actor, own, admin := newTestDirectoryActor()
	plan, _, err := testDirectoryRun(t, actor, &DirectoryRolesChange{Act: DirectoryRolesFollow, RoleKey: admin.Key, Group: testDirectorySales})
	if err != nil || len(actor.made) != 3 || !strings.HasPrefix(actor.made[0], "policy ") || !strings.HasPrefix(actor.made[1], "follow "+own.Key) ||
		!strings.HasPrefix(actor.made[2], "follow "+admin.Key+" "+testDirectorySales) {
		t.Fatalf("made %q, %v", actor.made, err)
	}
	if plan.GroupName != "Sales" || plan.LackCount != 2 || plan.BesideCount != 0 {
		t.Errorf("it says %q, %d lack it, %d beside", plan.GroupName, plan.LackCount, plan.BesideCount)
	}
	for name, change := range map[string]*DirectoryRolesChange{
		"a group that is gone":           {Act: DirectoryRolesFollow, RoleKey: own.Key, Group: "group:old-bbbbbbbbbbbb@directory"},
		"an Owner":                       {Act: DirectoryRolesFollow, RoleKey: teamAccessBuiltInKey(bridge.MemberRole_MEMBER_ROLE_OWNER), Group: testDirectorySales},
		"somebody who can't be given it": {Act: DirectoryRolesGive, People: actor.read.Waiting[4:]},
		"somebody who doesn't wait":      {Act: DirectoryRolesGive, People: actor.read.Leaving},
		"another address":                {Act: DirectoryRolesGive, People: []*DirectoryRolePerson{{MemberId: Id{2}, Email: "p9@team-test.example", RoleKey: own.Key}}},
		"no act":                         {},
	} {
		if _, err := PlanDirectoryRoles(t.Context(), actor, change); !errors.Is(err, ErrDirectoryRolesMoved) {
			t.Errorf("%s: %v", name, err)
		}
	}
	actor.read.MayChange = false
	if _, err := PlanDirectoryRoles(t.Context(), actor, &DirectoryRolesChange{Act: DirectoryRolesGive, People: actor.read.Waiting[:1]}); !errors.Is(err, ErrSidecarRightsNotHeld) {
		t.Errorf("no Owner and no Admin: %v", err)
	}
}

// Where Admins sign together, one person becomes an Admin by one change, and the plan names nobody else.
func TestDirectoryRolesMakesOneAdminAtATime(t *testing.T) {
	give := func(actor *testDirectoryActor) *DirectoryRolesChange {
		return &DirectoryRolesChange{Act: DirectoryRolesGive, People: actor.read.Waiting[2:4]}
	}
	actor, _, _ := newTestDirectoryActor()
	if plan, signed, err := testDirectoryRun(t, actor, give(actor)); err != nil || len(plan.People) != 2 || plan.LeftCount != 0 || signed.StepCount != 2 {
		t.Errorf("one signature: %+v, %+v, %v", plan, signed, err)
	}
	actor, _, _ = newTestDirectoryActor()
	actor.needed, actor.signed = map[string]int{DirectoryRolesStepRole: 2}, map[int]DirectoryRolesStepSigned{0: {Waits: true}}
	if plan, signed, err := testDirectoryRun(t, actor, give(actor)); err != nil || len(plan.People) != 1 || plan.People[0].MemberId != (Id{4}) || plan.LeftCount != 1 ||
		plan.Needed != 2 || signed.StepCount != 1 || !signed.Waits {
		t.Errorf("two signatures: %+v, %+v, %v", plan, signed, err)
	}
	// the first one made it two
	actor, _, _ = newTestDirectoryActor()
	actor.signed = map[int]DirectoryRolesStepSigned{0: {Waits: true}}
	if _, signed, err := testDirectoryRun(t, actor, give(actor)); err != nil || signed.StepCount != 1 || !signed.Waits {
		t.Errorf("a first that waits: made %q, %+v, %v", actor.made, signed, err)
	}
}

// Signing stops at the first step that isn't what was shown, fails, or got no answer, and says how many were made.
func TestDirectoryRolesStops(t *testing.T) {
	failure := errors.New("the network refused it")
	for name, test := range map[string]struct {
		change  func(actor *testDirectoryActor)
		err     error
		steps   int
		pending bool
	}{
		"the first moved":   {change: func(actor *testDirectoryActor) { actor.head = 5 }, err: ErrSidecarApprovalChanged},
		"the first failed":  {change: func(actor *testDirectoryActor) { actor.failed = map[int]error{0: failure} }, err: failure},
		"the second failed": {change: func(actor *testDirectoryActor) { actor.failed = map[int]error{1: failure} }, err: failure, steps: 1},
		"the second does something else": {change: func(actor *testDirectoryActor) {
			actor.moved = func([]string) { actor.policy.Warnings = []*AclPolicyWarning{{Id: AclPolicyWarnAdmins, Hard: true}} }
		}, err: ErrSidecarApprovalChanged, steps: 1},
		"the second is made by now": {change: func(actor *testDirectoryActor) { actor.moved = func([]string) { actor.policy.Unchanged = true } }, steps: 1},
		"no answer to the first": {change: func(actor *testDirectoryActor) {
			actor.signed = map[int]DirectoryRolesStepSigned{0: {Pending: true}}
		}, steps: 1, pending: true},
	} {
		// rights first, and then the policy, whose digest moves with the head
		actor, _, _ := newTestDirectoryActor()
		plan, err := PlanDirectoryRoles(t.Context(), actor, &DirectoryRolesChange{Act: DirectoryRolesTake, People: actor.read.Leaving})
		if err != nil {
			t.Fatal(err)
		}
		if name == "the first moved" {
			// the policy's step first
			if plan, err = PlanDirectoryRoles(t.Context(), actor, &DirectoryRolesChange{Act: DirectoryRolesGive, People: actor.read.Waiting[:1]}); err != nil {
				t.Fatal(err)
			}
		}
		test.change(actor)
		signed, err := SignDirectoryRoles(t.Context(), actor, plan, false)
		if !errors.Is(err, test.err) || signed.StepCount != test.steps || signed.Pending != test.pending || len(actor.made) != test.steps {
			t.Errorf("%s: made %q, %+v, %v", name, actor.made, signed, err)
		}
	}
}

// What the policy says about the change is an error of its own, before anything is signed.
func TestDirectoryRolesPolicySaysNo(t *testing.T) {
	for want, plan := range map[error]AclPolicyEditPlan{
		ErrDirectoryRolesMoved:  {Conflicts: []int{0}},
		ErrDirectoryRolesTests:  {Failed: []*AclPolicyEditFailedCheck{{}}},
		ErrDirectoryRolesPolicy: {Departed: []string{"gone@team-test.example"}},
		ErrDirectoryRolesDevice: {PreviewOnly: true},
	} {
		actor, _, _ := newTestDirectoryActor()
		actor.policy = plan
		if _, err := PlanDirectoryRoles(t.Context(), actor, &DirectoryRolesChange{Act: DirectoryRolesGive, People: actor.read.Waiting[:1]}); !errors.Is(err, want) || len(actor.made) != 0 {
			t.Errorf("%v: %v, made %q", want, err, actor.made)
		}
	}
}

// A role that takes keys along is held until the person says to lose them, and a yes counts for what was named alone.
func TestDirectoryRolesLosingKeys(t *testing.T) {
	record := &InboxKeysAnswer{RepoId: Id{8}, Inbox: InboxKindRecord, Keys: InboxKeysNobody, Holds: true}
	actor, _, _ := newTestDirectoryActor()
	actor.inboxes = []*InboxKeysAnswer{record, {RepoId: Id{9}, Inbox: "admin", Keys: InboxKeysOthers}}
	plan, err := PlanDirectoryRoles(t.Context(), actor, &DirectoryRolesChange{Act: DirectoryRolesGive, People: actor.read.Waiting[2:4]})
	if err != nil || !plan.Held() || len(plan.Inboxes) != 2 {
		t.Fatalf("planned %+v, %v", plan, err)
	}
	if signed, err := SignDirectoryRoles(t.Context(), actor, plan, false); !errors.Is(err, ErrInboxKeysLost) || signed.StepCount != 0 || len(actor.made) != 0 {
		t.Fatalf("without a yes: made %q, %+v, %v", actor.made, signed, err)
	}
	actor.inboxes = append(actor.inboxes, &InboxKeysAnswer{RepoId: Id{10}, Inbox: "admin", Keys: InboxKeysNobody, Holds: true})
	if signed, err := SignDirectoryRoles(t.Context(), actor, plan, true); !errors.Is(err, ErrSidecarApprovalChanged) || signed.StepCount != 0 || len(actor.made) != 0 {
		t.Fatalf("more was lost than was named: made %q, %+v, %v", actor.made, signed, err)
	}
	// what arrived meanwhile holds nothing any more
	actor.inboxes = []*InboxKeysAnswer{record}
	if signed, err := SignDirectoryRoles(t.Context(), actor, plan, true); err != nil || signed.StepCount != 2 || actor.losesKeys != 2 {
		t.Fatalf("with the yes: made %q, %+v, %v", actor.made, signed, err)
	}
}

// A role that takes a paid seat where the Team has none free is refused before the first step, by the limit's sentence. A
// seat that goes between the plan and the signature, or between one person and the next, refuses the step that lacks it,
// and what was made before it counts.
func TestDirectoryRolesNeedAFreeSeat(t *testing.T) {
	seats := func(count int) *int { return &count }
	actor, _, _ := newTestDirectoryActor()
	give := &DirectoryRolesChange{Act: DirectoryRolesGive, People: actor.read.Waiting[2:4]}
	actor.freeSeats = seats(0)
	_, err := PlanDirectoryRoles(t.Context(), actor, give)
	requireTestSeatsRefusal(t, "the plan", err)

	for free := range 2 {
		actor.freeSeats = seats(2)
		plan, err := PlanDirectoryRoles(t.Context(), actor, give)
		if err != nil || len(plan.People) != 2 || len(actor.made) != 0 {
			t.Fatalf("with seats free: %+v, %v, made %q", plan, err, actor.made)
		}
		actor.freeSeats = seats(free)
		signed, err := SignDirectoryRoles(t.Context(), actor, plan, false)
		requireTestSeatsRefusal(t, fmt.Sprintf("a yes with %d left", free), err)
		if signed.StepCount != free || len(actor.made) != free {
			t.Errorf("a yes with %d left: %+v, made %q", free, signed, actor.made)
		}
	}
}

// Whoever the provider took out of the group earlier loses the role as soon as it follows: the yes names them, and doesn't
// count them among those who keep it.
func TestDirectoryRolesFollowNamesWhoLoses(t *testing.T) {
	actor, own, admin := newTestDirectoryActor()
	own.Group, own.Signed, own.MemberIds, own.HolderIds = "", false, []Id{{1}, {2}, {7}}, []Id{{1}, {2}, {8}}
	left := func(id byte) *DirectoryGroupPerson {
		return &DirectoryGroupPerson{MemberId: Id{id}, Email: fmt.Sprintf("p%d@team-test.example", id), SinceMillis: 5}
	}
	// one left and has both parts of the role, one the policy's, one the log's, and one nothing
	actor.read.Groups[0].RoleKey, actor.read.Groups[0].Left = "", []*DirectoryGroupPerson{left(8), left(7), left(1), left(9)}
	actor.read.Groups[0].Source = DirectoryGroupSignIn
	own.MemberIds = append(own.MemberIds, Id{6})
	plan, err := PlanDirectoryRoles(t.Context(), actor, &DirectoryRolesChange{Act: DirectoryRolesFollow, RoleKey: own.Key, Group: testDirectorySales})
	if err != nil {
		t.Fatal(err)
	}
	losing := []Id{}
	for _, person := range plan.Losing {
		losing = append(losing, person.MemberId)
		if person.Email == "" || person.GroupName != "Sales" || person.RoleKey != own.Key || person.Reason != "" {
			t.Errorf("named as %+v", person)
		}
	}
	if !slices.Equal(losing, []Id{{1}, {7}, {8}}) || plan.BesideCount != 1 || plan.LackCount != 1 || !plan.BySignIn {
		t.Errorf("%v lose it, %d keep it, %d lack it, by sign-in %t", losing, plan.BesideCount, plan.LackCount, plan.BySignIn)
	}
	// an Admin without whom fewer signatures were asked stays until a person decides, and an admin may be the one that left
	admin.Group, admin.Signed, admin.MemberIds, admin.KeptIds = "", false, []Id{{1}, {4}}, []Id{{1}}
	actor.read.Groups[1].RoleKey, actor.read.Groups[1].Left = "", []*DirectoryGroupPerson{left(1)}
	if plan, err = PlanDirectoryRoles(t.Context(), actor, &DirectoryRolesChange{Act: DirectoryRolesFollow, RoleKey: admin.Key, Group: testDirectoryIt}); err != nil ||
		len(plan.Losing) != 1 || plan.Losing[0].Reason != DirectoryRoleSignatures || plan.BesideCount != 0 || plan.BySignIn {
		t.Errorf("of the admins: %+v, %v", plan, err)
	}
	// an Admin's inbox has keys, so they may keep the role until a day after they left; nobody waits for an own role's
	day := (24 * time.Hour).Milliseconds()
	for _, c := range []struct {
		role *DirectoryRole
		at   int64
		want int64
	}{{role: admin, at: 5 + day - 1, want: 5 + day}, {role: admin, at: 5 + day}, {role: own, at: 5}} {
		admin.KeptIds, actor.read.AtMillis = nil, c.at
		group := testDirectoryIt
		if c.role == own {
			group = testDirectorySales
		}
		if losing := actor.read.Losing(c.role, group); len(losing) == 0 || losing[0].KeysUntilMillis != c.want {
			t.Errorf("%s at %d: %+v", c.role.Key, c.at, losing)
		}
	}
	if role := actor.read.RoleOf(own.RoleId, ""); role != own || actor.read.RoleOf(nil, "admin") != admin || actor.read.RoleOf(&Id{99}, "") != nil {
		t.Errorf("the role of a waiting change is %+v", role)
	}
}
