//go:build !ios_extension && !sidecar_http

// The devices that take a role from somebody who left its group at the company's sign-in provider (DESIGN §7.6), with
// nobody's press: every Owner's and Admin's own device, an app's or a daemon's, and the indexer that
// ServiceSettings.scim_signer names. What they act on is the server's unsigned word, which is why each act here only takes.
//
//	log      a RoleLeave for each person who left the group of a role that the log says follows it (config_role_follow.go):
//	         an own role's rights, or Admin, Billing admin and Auditor
//	policy   the person out of the own role's group in the policy, by a save as any other, on a device that can save it.
//	         The scim_signer can't, so the access that a group gives ends when an Owner's or Admin's device is next on
//	never    a gain; a role whose group the log doesn't name, or that the provider doesn't tell of; somebody whom the provider
//	         never named in the group; an Owner's built-in role; an Admin whose going changes how many signatures are asked
//	browser  ur.io's page takes it as an app does, and asks for no passkey (owner decision 1660): the act takes a role and
//	         gives nobody anything, and k of the Owners and Admins signed that the role follows this group. Every other
//	         change of a Team there asks for it (owner decision 1316)
//	keys     somebody who loses Admin, Billing admin or Auditor may hold the only keys of the admin inbox or of the Team's
//	         record (config_inbox_keys.go). A person's device that would lose them leaves the role to one that holds them, for
//	         KeysWait from when the provider said that they left, and takes it then all the same
//	when     at the start, at each change of the log, and every PollInterval. A device other than the scim_signer waits a
//	         part of LeaveDelay that its id says, so that one of many signs and the rest find it done
//
// A save that the policy's own tests refuse, or that a person's session key has to confirm, isn't made: the person is
// listed under Leaving, for a person to decide (directory_roles.go).

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const sidecarDirectoryRolesComponentName = "directory-roles"

// Tunables.
type DirectoryRolesSettings struct {
	// 10 minutes on a person's device, which a push and each start add to, and 1 minute on the scim_signer.
	PollInterval           time.Duration
	ScimSignerPollInterval time.Duration
	// The longest that a person's device waits before it signs: 30 s.
	LeaveDelay time.Duration
	// How long somebody who left keeps a role while their devices alone may hold keys that go with it: 24 h.
	KeysWait time.Duration
	// The most RoleLeaves of one pass, and the most that may fail in it: 64, inside the network's append limits.
	PassMaxCount int
}

// How often the devices look for people who left a group, and how much one pass does, unless a host says otherwise.
func DefaultDirectoryRolesSettings() *DirectoryRolesSettings {
	return &DirectoryRolesSettings{PollInterval: 10 * time.Minute, ScimSignerPollInterval: time.Minute, LeaveDelay: 30 * time.Second, KeysWait: 24 * time.Hour, PassMaxCount: 64}
}

// What one pass did.
type DirectoryRolesPass struct {
	// This device may take roles.
	Acts bool
	// RoleLeaves signed, those that wait for keys (KeysWait), those that failed, which the next pass tries again, and
	// people taken out of the policy's groups.
	Left       int
	KeysWaited int
	Failed     int
	Removed    int
}

// The part of a device that takes a role from somebody who left its group, with nobody pressing anything.
type directoryRolesComponent struct {
	sidecar  *Sidecar
	settings *DirectoryRolesSettings
	// the read of the groups through one generation's api; a test gives its own
	groups    func(ctx context.Context, api *SidecarApi) (*DirectoryGroups, error)
	closeOnce sync.Once
	closed    chan struct{}
}

// The component that every host of a person's device runs. settings nil for the defaults.
func (self *Sidecar) NewDirectoryRolesComponent(settings *DirectoryRolesSettings) SidecarComponent {
	if settings == nil {
		settings = DefaultDirectoryRolesSettings()
	}
	return &directoryRolesComponent{sidecar: self, settings: settings, closed: make(chan struct{}),
		groups: func(ctx context.Context, api *SidecarApi) (*DirectoryGroups, error) { return api.DirectoryGroups(ctx) }}
}

// The component's name on the Sidecar.
func (self *directoryRolesComponent) Name() string { return sidecarDirectoryRolesComponentName }

// Starts the loop on a device that has an identity and a connection to api.
func (self *directoryRolesComponent) Attach(env *SidecarEnv) error {
	if env.Identity == nil || env.SidecarApi == nil {
		// a generation that is in no network takes nothing from anybody
		return nil
	}
	go self.run(env.Ctx, env.Identity.SidecarId, env.SidecarApi)
	return nil
}

// Stops the loop; calling it again does nothing.
func (self *directoryRolesComponent) Close() {
	self.closeOnce.Do(func() { close(self.closed) })
}

// Whether this device may take roles at the newest state, whether as the scim_signer, and whether any role follows a
// group at all, without which the server isn't asked.
func (self *Sidecar) directoryRolesActs(sidecarId Id) (acts bool, scimSigner bool) {
	state, err := self.memberRevokeState()
	if err != nil || !slices.ContainsFunc(state.RoleFollows(), func(row *bridge.RoleFollowRow) bool { return len(row.GetGroupSha256()) != 0 }) {
		return false, false
	}
	now := self.clock.Now()
	if state.ScimSignerStanding(sidecarId, now) {
		return true, true
	}
	signer := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}}
	return len(state.countedAt(signer, ConfigTargets{}, now.UnixMilli())) == 1, false
}

// The part of LeaveDelay that this device waits.
func (self *directoryRolesComponent) delay(sidecarId Id) time.Duration {
	if self.settings.LeaveDelay <= 0 {
		return 0
	}
	return time.Duration(binary.BigEndian.Uint64(sidecarId[8:]) % uint64(self.settings.LeaveDelay))
}

// Makes a pass at each interval and on each change of what this device may sign, until it is closed.
func (self *directoryRolesComponent) run(ctx context.Context, sidecarId Id, api *SidecarApi) {
	wake := make(chan struct{}, 1)
	poke := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	var authority SidecarAuthority
	remove := func() {}
	defer func() { remove() }()
	clock := self.sidecar.clock
	wait := func(duration time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-self.closed:
			return false
		case <-clock.After(duration):
			return ctx.Err() == nil
		}
	}
	for ctx.Err() == nil {
		if current := self.sidecar.authority(); current != authority {
			remove()
			authority, remove = current, func() {}
			if authority != nil {
				remove = authority.AddEntryCallback(func(*SidecarAuthorityEntry) { poke() })
			}
		}
		acts, scimSigner := self.sidecar.directoryRolesActs(sidecarId)
		interval := self.settings.PollInterval
		if scimSigner {
			interval = self.settings.ScimSignerPollInterval
		}
		if acts {
			if !scimSigner && !wait(self.delay(sidecarId)) {
				return
			}
			if _, err := self.pass(ctx, api); err != nil && ctx.Err() == nil {
				self.sidecar.log.Infof("[config]a pass over the roles that follow a group didn't take all: %s", err)
			}
		}
		// its own entries wake it too, and find nothing more to take; the pause keeps a busy log from asking the server
		// at every entry
		if !wait(min(interval, time.Minute)) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-self.closed:
			return
		case <-wake:
		case <-clock.After(max(interval-time.Minute, 0)):
		}
	}
}

// Reads the groups once and takes the roles of those who have left them.
func (self *directoryRolesComponent) pass(ctx context.Context, api *SidecarApi) (*DirectoryRolesPass, error) {
	groups, err := self.groups(ctx, api)
	if err != nil {
		return nil, err
	}
	return self.sidecar.leaveDirectoryRoles(ctx, groups, self.settings)
}

// Takes, from everybody whom groups says left, the roles that follow those groups, as far as this device can.
func (self *Sidecar) leaveDirectoryRoles(ctx context.Context, groups *DirectoryGroups, settings *DirectoryRolesSettings) (*DirectoryRolesPass, error) {
	return self.leaveDirectoryRolesBy(ctx, groups, settings, self.signRoleLeave)
}

// The same with leave to sign for one person, signRoleLeave but in a test. One whose leave fails keeps the role until the
// next pass, and ends neither the others' nor the policy's part: the first such error is answered once both are done.
func (self *Sidecar) leaveDirectoryRolesBy(ctx context.Context, groups *DirectoryGroups, settings *DirectoryRolesSettings,
	leave func(ctx context.Context, role ConfigFollowRole, memberId Id) error) (*DirectoryRolesPass, error) {
	pass := &DirectoryRolesPass{}
	identity := self.currentIdentity()
	if identity == nil {
		return pass, ErrSidecarNoIdentity
	}
	acts, scimSigner := self.directoryRolesActs(identity.SidecarId)
	if pass.Acts = acts; !acts {
		return pass, nil
	}
	read, err := self.readDirectoryRoles(groups)
	if err != nil {
		return pass, err
	}
	edits, most := []*AclPolicyEdit{}, max(settings.PassMaxCount, 1)
	failed := error(nil)
	for _, role := range read.roles {
		// Signed says that the log names this very group
		group := groups.Named(role.Group)
		if !role.Signed || group == nil {
			continue
		}
		for _, person := range group.People {
			if person.In || read.state.Member(person.MemberId) == nil {
				continue
			}
			if role.PolicyGroup != "" {
				for _, email := range read.policyEmails(role, person.MemberId) {
					edits = append(edits, &AclPolicyEdit{Act: AclPolicyEditPersonRemove, Group: role.PolicyGroup, Email: email})
				}
			}
			if !read.state.followRoleHeld(role.role, person.MemberId) || most <= pass.Left || most <= pass.Failed {
				continue
			}
			if err := self.holdDirectoryLeave(ctx, role.role, person, settings); err != nil {
				if ctx.Err() != nil {
					return pass, ctx.Err()
				}
				pass.KeysWaited += 1
				continue
			}
			err := leave(ctx, role.role, person.MemberId)
			switch {
			case err == nil, errors.Is(err, ErrSidecarActPending):
				pass.Left += 1
			case errors.Is(err, ErrConfigRule), errors.Is(err, ErrConfigAuthority):
				// somebody else's took it, or a person has to
			case ctx.Err() != nil:
				return pass, ctx.Err()
			default:
				if pass.Failed += 1; failed == nil {
					failed = err
				}
			}
		}
	}
	if scimSigner && !self.mayGiveRights(read.state) || len(edits) == 0 {
		return pass, failed
	}
	if 0 < pass.Left {
		// the log moved by what was just signed, and a save planned on the state before that is refused. SidecarAuthorityCatchUp,
		// which the page Worker's leg does not name
		if catchUp, ok := self.authority().(interface {
			CatchUp(ctx context.Context) error
		}); ok {
			if err := catchUp.CatchUp(ctx); err != nil {
				return pass, errors.Join(failed, err)
			}
		}
	}
	pass.Removed, err = self.removeFromPolicyGroups(ctx, edits)
	return pass, errors.Join(failed, err)
}

// Holds what takes a built-in role from somebody who left its group while their devices alone may hold keys that go with
// it, for KeysWait from when the provider said that they left. An own role reads no inbox.
func (self *Sidecar) holdDirectoryLeave(ctx context.Context, role ConfigFollowRole, person *DirectoryGroupPerson, settings *DirectoryRolesSettings) error {
	if role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return nil
	}
	over := !self.clock.Now().Before(time.UnixMilli(person.SinceMillis).Add(settings.KeysWait))
	return self.holdRoleChange(ctx, person.MemberId, bridge.MemberRole_MEMBER_ROLE_MEMBER, over)
}

// The addresses by which the role's group in the policy names the member.
func (self *directoryRolesRead) policyEmails(role *DirectoryRole, memberId Id) []string {
	emails := []string{}
	if role.PolicyGroup == "" {
		return emails
	}
	for _, held := range self.view.roles {
		if held.Kind != TeamAccessRoleGroup || held.Key != role.PolicyGroup {
			continue
		}
		for _, person := range held.People {
			if person.MemberId != nil && *person.MemberId == memberId {
				emails = append(emails, person.Email)
			}
		}
	}
	return emails
}

// Signs one RoleLeave on the RoleFollow that stands, judged at the newest state before anything is signed.
func (self *Sidecar) signRoleLeave(ctx context.Context, role ConfigFollowRole, memberId Id) error {
	state, err := self.memberRevokeState()
	if err != nil {
		return err
	}
	body := &bridge.RoleLeave{MemberId: memberId.Bytes(), RoleId: role.roleIdBytes(), BuiltIn: role.BuiltIn, FollowAt: state.roleFollows[role].GetAt()}
	if _, _, err := state.checkRoleLeaveBody(body, state.Pin().GetVersion()+1); err != nil {
		return err
	}
	// The RoleFollow, which k of the Owners and Admins signed, is the confirmation that this stands on. So it goes past
	// runRoleAct, which has a browser ask for the passkey: the one change of a Team that doesn't (owner decision 1660)
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_ROLE_LEAVE, body); err != nil {
		return err
	}
	_, err = act.Run(ctx, nil)
	return err
}

// Saves the policy without these people in these groups, where nothing but that changes and the policy's tests pass.
func (self *Sidecar) removeFromPolicyGroups(ctx context.Context, edits []*AclPolicyEdit) (int, error) {
	for _, edit := range edits {
		if edit.Act != AclPolicyEditPersonRemove {
			return 0, ErrSidecarActMode
		}
	}
	edits = edits[:min(len(edits), aclPolicyEditMaxCount)]
	writer, save, plan, err := self.aclPolicyEditPlan(ctx, &AclPolicyEditing{Edits: edits}, false)
	switch {
	case errors.Is(err, ErrConfigWriterNotWriter):
		// this device saves no policy
		return 0, nil
	case err != nil:
		return 0, err
	case plan.Unchanged || writer == nil || save == nil || plan.Digest == "" || len(plan.People) != 0:
		return 0, nil
	}
	save.unasked()
	if _, err := AclSave(ctx, writer, save); err != nil {
		return 0, err
	}
	return len(edits), nil
}

// Leaves out of a save that nobody confirms what turns address moves on for good: a device keeps its address, which gives it
// nothing, until a person's next change of a role does (acl_save_address_moves.go).
func (self *AclSavePlan) unasked() {
	self.settings = nil
}
