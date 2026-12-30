//go:build !ios_extension && !sidecar_http

// A person's change of the roles that follow groups, made as one thing by whoever shows it, an app or ur (DESIGN-UI TM8):
//
//	plan   every step (directory_roles_steps.go) is planned at the newest state, and the change says whom it is about, the
//	       most signatures that one step takes, and what else the policy's save would do. Nothing is signed
//	sign   step by step. Each is planned again just before, and signed only while it does what was shown
//	stop   at the first step that can't be made, and at one whose post got no answer: what comes next would be planned
//	       without it. What was made stays, and what is left can be asked again
//	keys   a role may take the keys of the admin inbox or of the Team's record along, or what was moved into a repo
//	       (config_inbox_keys.go). The plan says so, and nothing is signed until the person says to lose it
//	Admin  the list of the admins changes whole, so while one change of it waits for signatures no second one is begun.
//	       Where it takes more than one signature, one person becomes an Admin by one change, and the rest wait
//
// Whoever makes the steps is a DirectoryRolesActor: this device's core (DirectoryRolesActorOf), or a daemon by its methods.

package sidecar

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// this device can't save the access policy, which the change needs
	ErrDirectoryRolesDevice = errors.New("this device can show the change and can't save the access policy")
	// a test of the policy, or a rule of it, refuses the change
	ErrDirectoryRolesPolicy = errors.New("the access policy doesn't take this change")
	// the policy's tests fail with it
	ErrDirectoryRolesTests = errors.New("a test of the access policy fails with this change")
)

// Makes the steps of a change. Each Plan method signs nothing, and each other one signs what digest names.
type DirectoryRolesActor interface {
	DirectoryRoles(ctx context.Context) (*DirectoryRoles, error)
	PlanDirectoryPolicy(ctx context.Context, editing *AclPolicyEditing) (*AclPolicyEditPlan, error)
	SaveDirectoryPolicy(ctx context.Context, editing *AclPolicyEditing, digest string) error
	// each signature's answer is never nil without an error
	PlanDirectoryFollow(ctx context.Context, step *DirectoryRolesStep) (*SidecarFollowPlan, error)
	SignDirectoryFollow(ctx context.Context, step *DirectoryRolesStep, digest string) (*DirectoryRolesStepSigned, error)
	PlanDirectoryRights(ctx context.Context, step *DirectoryRolesStep) (*SidecarRightsPlan, error)
	SignDirectoryRights(ctx context.Context, step *DirectoryRolesStep, digest string) (*DirectoryRolesStepSigned, error)
	PlanDirectoryRole(ctx context.Context, step *DirectoryRolesStep) (*SidecarRolePlan, error)
	// with losesKeys though the keys that the plan holds for go for good
	SignDirectoryRole(ctx context.Context, step *DirectoryRolesStep, digest string, losesKeys bool) (*DirectoryRolesStepSigned, error)
}

// What the signature of one step did.
type DirectoryRolesStepSigned struct {
	// it waits for the signatures of others
	Waits bool
	// signed and kept, and its post goes again (SidecarRoleResult.Pending)
	Pending bool
}

// A change as it is shown to the person who makes it.
type DirectoryRolesPlan struct {
	Act string
	// follow and unfollow: the role, its group from then on or until now, and how the two differ
	Role      *DirectoryRole
	Group     string
	GroupName string
	// follow: how many of the group lack the role; how many have it whom the provider never named in the group, who keep it;
	// and who has it though the provider took them out of the group, from whom the devices take it as soon as it follows
	LackCount   int
	BesideCount int
	Losing      []*DirectoryRolePerson
	// follow: the group is known from sign-ins, and one that names no groups counts as being in none
	BySignIn bool
	// give and take: whom, and how many of those asked for wait for this change first
	People    []*DirectoryRolePerson
	LeftCount int
	// the most signatures that one step takes, and whether an Owner's is missing
	Needed     int
	NeedsOwner bool
	// what the save of the policy does, nil for none
	Policy *AclPolicyEditPlan
	// what may be lost for good with the roles, each once
	Inboxes []*InboxKeysAnswer

	steps []*directoryRolesPlannedStep
}

// One step of a planned change, with the digest of what it would sign, its effect and how many signatures it needs.
type directoryRolesPlannedStep struct {
	step *DirectoryRolesStep
	// its plan's digest, and that of what it does without the state that it was planned at
	digest string
	effect string
	needed int
}

// Whether the change waits for the person's yes to what is lost.
func (self *DirectoryRolesPlan) Held() bool {
	return slices.ContainsFunc(self.Inboxes, func(inbox *InboxKeysAnswer) bool { return inbox.Holds })
}

// Whether shown names each loss that holds this one.
func (self *DirectoryRolesPlan) lossesWithin(shown *DirectoryRolesPlan) bool {
	return !slices.ContainsFunc(self.Inboxes, func(inbox *InboxKeysAnswer) bool {
		return inbox.Holds && !slices.ContainsFunc(shown.Inboxes, func(held *InboxKeysAnswer) bool {
			return held.Holds && held.RepoId == inbox.RepoId && held.Inbox == inbox.Inbox
		})
	})
}

// What signing did.
type DirectoryRolesSigned struct {
	// a step waits for the signatures of others
	Waits bool
	// the last one was signed, and whether it arrived isn't known. Those after it weren't begun
	Pending bool
	// how many steps were made
	StepCount int
}

// What the step does now.
func planDirectoryRolesStep(ctx context.Context, actor DirectoryRolesActor, step *DirectoryRolesStep, plan *DirectoryRolesPlan) (*directoryRolesPlannedStep, error) {
	planned := &directoryRolesPlannedStep{step: step, needed: 1}
	needsOwner := false
	switch step.Kind {
	case DirectoryRolesStepPolicy:
		read, err := actor.PlanDirectoryPolicy(ctx, step.editing())
		if err != nil {
			return nil, err
		}
		switch {
		case read.Unchanged:
			return planned, nil
		case len(read.Conflicts) != 0:
			return nil, ErrDirectoryRolesMoved
		case len(read.Failed) != 0:
			return nil, ErrDirectoryRolesTests
		case len(read.Refusals) != 0 || len(read.Departed) != 0:
			return nil, ErrDirectoryRolesPolicy
		case read.PreviewOnly:
			return nil, ErrDirectoryRolesDevice
		case read.Digest == "":
			return nil, ErrDirectoryRolesPolicy
		}
		planned.digest = read.Digest
		effect := *read
		// of the head that it goes onto, which each save of anybody moves
		effect.Digest, effect.ConfigVersion, effect.LeftOut, effect.Pending = "", 0, nil, nil
		planned.effect = teamAccessDigest(&effect)
		if plan.Policy == nil {
			// whom this change gives a role is in its group
			shown := *read
			shown.Warnings = slices.DeleteFunc(slices.Clone(read.Warnings), func(warning *AclPolicyWarning) bool { return warning.Id == AclPolicyWarnFollows })
			plan.Policy = &shown
		}
	case DirectoryRolesStepFollow:
		read, err := actor.PlanDirectoryFollow(ctx, step)
		if err != nil {
			return nil, err
		}
		planned.digest, planned.effect, planned.needed, needsOwner = read.Digest, read.Digest, read.Needed, read.NeedsOwner
	case DirectoryRolesStepRights:
		read, err := actor.PlanDirectoryRights(ctx, step)
		if err != nil {
			return nil, err
		}
		planned.digest, planned.effect, planned.needed, needsOwner = read.Digest, read.Digest, read.Needed, read.NeedsOwner
	case DirectoryRolesStepRole:
		read, err := actor.PlanDirectoryRole(ctx, step)
		if err != nil {
			return nil, err
		}
		if err := read.Seats.err(); err != nil {
			// told before the first step is made
			return nil, err
		}
		// how many sign, and how many from then on, may be others after the person before this one: the log counts them
		planned.digest, planned.needed, needsOwner = read.Digest, read.Needed, read.NeedsOwner
		planned.effect = teamAccessDigest(&SidecarRolePlan{MemberId: read.MemberId, Roles: read.Roles, Address: read.Address, NoAddress: read.NoAddress, Replaces: read.Replaces})
		for _, inbox := range read.Inboxes {
			if inbox == nil {
				continue
			}
			same := slices.IndexFunc(plan.Inboxes, func(held *InboxKeysAnswer) bool { return held.RepoId == inbox.RepoId && held.Inbox == inbox.Inbox })
			switch {
			case same < 0:
				plan.Inboxes = append(plan.Inboxes, inbox)
			case inbox.Holds && !plan.Inboxes[same].Holds:
				plan.Inboxes[same] = inbox
			}
		}
	default:
		return nil, ErrDirectoryRolesMoved
	}
	plan.Needed = max(plan.Needed, planned.needed)
	plan.NeedsOwner = plan.NeedsOwner || needsOwner
	return planned, nil
}

// The edits as the policy's plan and save take them.
func (self *DirectoryRolesStep) editing() *AclPolicyEditing {
	return &AclPolicyEditing{Edits: self.Edits, Members: self.Members}
}

// Whether the step changes the list of the network's admins.
func (self *DirectoryRolesStep) ofAdmins(change *DirectoryRolesChange) bool {
	return self.Kind == DirectoryRolesStepRole && (change.Act == DirectoryRolesTake && self.RoleKey == teamAccessBuiltInKey(bridge.MemberRole_MEMBER_ROLE_ADMIN) ||
		configRoleInAdminSet(TeamAccessRoleOf(self.Role)))
}

// A built-in role's TeamAccessRole.Key.
func teamAccessBuiltInKey(role bridge.MemberRole) string {
	return TeamAccessRoleBuiltIn + ":" + teamAccessRoleName(role)
}

// What change would do now, to show it. Signs nothing.
func PlanDirectoryRoles(ctx context.Context, actor DirectoryRolesActor, change *DirectoryRolesChange) (*DirectoryRolesPlan, error) {
	read, err := actor.DirectoryRoles(ctx)
	if err != nil {
		return nil, err
	}
	if !read.MayChange {
		return nil, ErrSidecarRightsNotHeld
	}
	steps, err := read.Steps(change)
	if err != nil {
		return nil, err
	}
	if len(steps) == 0 {
		return nil, ErrSidecarRoleSame
	}
	plan := &DirectoryRolesPlan{Act: change.Act, People: []*DirectoryRolePerson{}}
	admins, stopped := 0, map[Id]bool{}
	for _, step := range steps {
		if step.ofAdmins(change) {
			if admins += 1; 1 < admins && 1 < plan.adminsNeeded(change) {
				stopped[step.MemberIds[0]] = true
				continue
			}
		}
		planned, err := planDirectoryRolesStep(ctx, actor, step, plan)
		if err != nil {
			return nil, err
		}
		if planned.digest != "" {
			plan.steps = append(plan.steps, planned)
		}
	}
	if len(plan.steps) == 0 {
		return nil, ErrSidecarRoleSame
	}
	switch change.Act {
	case DirectoryRolesFollow, DirectoryRolesUnfollow:
		plan.Role = read.role(change.RoleKey)
		plan.Group = change.Group
		if change.Act == DirectoryRolesUnfollow {
			plan.Group = plan.Role.Group
		}
		for _, group := range read.Groups {
			if group.Group == plan.Group {
				plan.GroupName, plan.BySignIn = group.Name, group.Source == DirectoryGroupSignIn
			}
		}
		if change.Act == DirectoryRolesFollow {
			plan.LackCount, plan.BesideCount = read.between(plan.Role, plan.Group)
			plan.Losing = read.Losing(plan.Role, plan.Group)
		}
	default:
		for _, person := range change.People {
			if role := read.role(person.RoleKey); role != nil && role.RoleId == nil && stopped[person.MemberId] {
				plan.LeftCount += 1
				continue
			}
			plan.People = append(plan.People, person)
		}
	}
	return plan, nil
}

// The signatures that the change of the admins planned already takes.
func (self *DirectoryRolesPlan) adminsNeeded(change *DirectoryRolesChange) int {
	needed := 1
	for _, planned := range self.steps {
		if planned.step.ofAdmins(change) {
			needed = max(needed, planned.needed)
		}
	}
	return needed
}

// How many people of the group lack the role, and how many have it whom the provider never named in the group.
func (self *DirectoryRoles) between(role *DirectoryRole, group string) (lackCount int, besideCount int) {
	for _, row := range self.Groups {
		if row.Group != group {
			continue
		}
		in, left := map[Id]bool{}, map[Id]bool{}
		for _, person := range row.Left {
			left[person.MemberId] = true
		}
		for _, memberId := range row.MemberIds {
			in[memberId] = true
			if !role.Has(memberId) {
				lackCount += 1
			}
		}
		beside := map[Id]bool{}
		for _, memberId := range slices.Concat(role.HolderIds, role.MemberIds) {
			if !in[memberId] && !left[memberId] && !beside[memberId] {
				beside[memberId] = true
				besideCount += 1
			}
		}
	}
	return lackCount, besideCount
}

// Makes plan's steps while each still does what plan says of it. The answer counts what was made, with an error too.
// losesKeys is the person's yes to what plan is Held for: ErrInboxKeysLost, with nothing signed, without it.
func SignDirectoryRoles(ctx context.Context, actor DirectoryRolesActor, plan *DirectoryRolesPlan, losesKeys bool) (*DirectoryRolesSigned, error) {
	signed := &DirectoryRolesSigned{}
	if plan.Held() && !losesKeys {
		return signed, ErrInboxKeysLost
	}
	for i, shown := range plan.steps {
		if err := ctx.Err(); err != nil {
			return signed, err
		}
		now := &DirectoryRolesPlan{}
		planned, err := planDirectoryRolesStep(ctx, actor, shown.step, now)
		if err != nil {
			return signed, err
		}
		if planned.digest == "" {
			// somebody did it meanwhile, which can only be the policy's half
			continue
		}
		if planned.digest != shown.digest && (i == 0 || planned.effect != shown.effect) {
			return signed, ErrSidecarApprovalChanged
		}
		if !now.lossesWithin(plan) {
			// the yes was to what was named
			return signed, ErrSidecarApprovalChanged
		}
		made := &DirectoryRolesStepSigned{}
		switch step := shown.step; step.Kind {
		case DirectoryRolesStepPolicy:
			err = actor.SaveDirectoryPolicy(ctx, step.editing(), planned.digest)
		case DirectoryRolesStepFollow:
			made, err = actor.SignDirectoryFollow(ctx, step, planned.digest)
		case DirectoryRolesStepRights:
			made, err = actor.SignDirectoryRights(ctx, step, planned.digest)
		case DirectoryRolesStepRole:
			made, err = actor.SignDirectoryRole(ctx, step, planned.digest, losesKeys)
		}
		if err != nil {
			return signed, err
		}
		signed.StepCount += 1
		signed.Waits = signed.Waits || made.Waits
		if made.Pending {
			signed.Pending = true
			return signed, nil
		}
		if made.Waits && shown.step.Kind == DirectoryRolesStepRole && slices.ContainsFunc(plan.steps[i+1:], func(later *directoryRolesPlannedStep) bool {
			return later.step.Kind == DirectoryRolesStepRole
		}) {
			// a second change of the admins would take the place of the one that waits
			return signed, nil
		}
	}
	return signed, nil
}

// This device's core as the maker of the steps, for an act that the person confirmed in place.
type directoryRolesCoreActor struct {
	*Sidecar
	// the presence check of one act
	check func() SidecarPresenceCheck
}

// self as the maker of a change's steps. check gives each act its own presence check, nil for none.
func (self *Sidecar) DirectoryRolesActorOf(check func() SidecarPresenceCheck) DirectoryRolesActor {
	return &directoryRolesCoreActor{Sidecar: self, check: check}
}

// The presence check for the next act, or nil where the actor has none.
func (self *directoryRolesCoreActor) presence() SidecarPresenceCheck {
	if self.check == nil {
		return nil
	}
	return self.check()
}

// Plans the edits of the policy that pair roles with groups, signing nothing.
func (self *directoryRolesCoreActor) PlanDirectoryPolicy(ctx context.Context, editing *AclPolicyEditing) (*AclPolicyEditPlan, error) {
	return self.PlanAclPolicyEdits(ctx, editing)
}

// Saves the planned edits of the policy, as the person confirmed them.
func (self *directoryRolesCoreActor) SaveDirectoryPolicy(ctx context.Context, editing *AclPolicyEditing, digest string) error {
	_, err := self.SaveAclPolicyEdits(ctx, editing, digest, SidecarActConfirmed)
	return err
}

// Plans that a role follows a group, or no longer does.
func (self *directoryRolesCoreActor) PlanDirectoryFollow(ctx context.Context, step *DirectoryRolesStep) (*SidecarFollowPlan, error) {
	return self.PlanRoleFollow(step.RoleKey, step.Group)
}

// Signs the statement by which a role follows a group.
func (self *directoryRolesCoreActor) SignDirectoryFollow(ctx context.Context, step *DirectoryRolesStep, digest string) (*DirectoryRolesStepSigned, error) {
	return directoryRolesStepSigned(self.SignRoleFollow(ctx, step.RoleKey, step.Group, digest, SidecarActConfirmed, self.presence()))
}

// Plans giving or taking a role's rights for the step's people.
func (self *directoryRolesCoreActor) PlanDirectoryRights(ctx context.Context, step *DirectoryRolesStep) (*SidecarRightsPlan, error) {
	rights, err := step.memberRights()
	if err != nil {
		return nil, err
	}
	return self.PlanRoleRights(*step.RoleId, rights, step.MemberIds, step.Addresses)
}

// Signs the planned rights for the step's people.
func (self *directoryRolesCoreActor) SignDirectoryRights(ctx context.Context, step *DirectoryRolesStep, digest string) (*DirectoryRolesStepSigned, error) {
	rights, err := step.memberRights()
	if err != nil {
		return nil, err
	}
	return directoryRolesStepSigned(self.SignRoleRights(ctx, *step.RoleId, rights, step.MemberIds, step.Addresses, digest, SidecarActConfirmed, self.presence()))
}

// Plans a change of the built-in role that one person has.
func (self *directoryRolesCoreActor) PlanDirectoryRole(ctx context.Context, step *DirectoryRolesStep) (*SidecarRolePlan, error) {
	return self.PlanRoleChangeWithKeys(ctx, step.MemberIds[0], TeamAccessRoleOf(step.Role), step.Addresses[step.MemberIds[0]])
}

// Signs that change of role, saying too whether the person accepted that somebody loses keys by it.
func (self *directoryRolesCoreActor) SignDirectoryRole(ctx context.Context, step *DirectoryRolesStep, digest string, losesKeys bool) (*DirectoryRolesStepSigned, error) {
	memberId := step.MemberIds[0]
	return directoryRolesStepSigned(self.SignRoleChangeWith(ctx, &SidecarRoleChangeArgs{
		MemberId: memberId, Role: TeamAccessRoleOf(step.Role), Address: step.Addresses[memberId], Digest: digest, Origin: SidecarActConfirmed, Check: self.presence(),
		LoseInboxes: losesKeys,
	}))
}

// What one signed step came to: whether it waits for more signatures, and what is still pending.
func directoryRolesStepSigned(result *SidecarRoleResult, err error) (*DirectoryRolesStepSigned, error) {
	if err != nil {
		return nil, err
	}
	return &DirectoryRolesStepSigned{Waits: result.ProposalId != "", Pending: result.Pending}, nil
}
