//go:build !ios_extension && !sidecar_http

// What a save of the network's rules does to the addresses of a Team's devices (§7.9's Authorization features, §17.4's
// Role ranges; owner decisions 909, 911, 1286). The access policy alone says which roles there are, in which order, who
// holds each and where its addresses lie (acl_policy_roles.go), so every save that changes one of these changes who
// stands where, whichever way it was asked: an edit of a role or of its people, or a whole document.
//
//	on       address_moves, which no network turns off again, turns on with the first such save on an Owner's or Admin's
//	         device once the services implement it and api lists no device of the team that lacks it. The bit is signed
//	         in the head that holds the changed roles (AclSavePlan.settings), so no base holds a role's new devices with
//	         moves off. A save that leaves no role with a range turns nothing on, and one of a Network admin's device,
//	         which may change the rules and sign no settings, doesn't either
//	who      a device whose address lies where its role has none by the saved rules: outside the range of its first role
//	         that has one, or, with no such role, inside a role's (teamBridgeAddressPolicy). Each takes another by a
//	         statement of its own once it has read the save (bridge_address_move.go), and its connections end and are
//	         made again. While moves are off all of them keep their addresses, and one keeps it too while the range it
//	         belongs in is full
//	shown    the plan says whether addresses move, that this save turns it on, and each of those devices, and the digest
//	         that a person confirms covers all of it. In a browser the person's key is asked with the same facts
//
// Nothing here creates or uses a key.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether the addresses of a Team's devices move with their role (the file's on row).
type TeamAddressMoves struct {
	// On for the network, for good.
	On bool
	// Off, and a change of a role made on this device now turns them on: it is an Owner's or Admin's, the services
	// implement moves, and api lists no device that lacks them.
	Ready bool
	// Off, the devices whose last stated features lack moves, as api lists them to an Owner's or Admin's device, to be
	// updated first, and whether more do; none elsewhere and while no answer of api's is current.
	LackingSidecarIds []Id
	LackingMore       bool
	// In a save's plan, the devices whose address its rules have elsewhere, in id order.
	Moving []*TeamAddressMove
}

// One device whose address belongs elsewhere by a save's rules.
type TeamAddressMove struct {
	SidecarId Id
	// The address that it holds, which it leaves.
	Address netip.Addr
	// The key of the role whose range it belongs in, as TeamAccessDevice.RangeRole has it, and that range; empty and
	// invalid for a device that belongs outside every role's.
	Role  string
	Range netip.Prefix
	// It keeps its address for now: every one that it could take is held, or it left as many in the last 30 days as one
	// device may.
	Waits bool
}

// The words of TeamAddressMovesAnswer.State.
const (
	// A device whose role changes takes an address of the new one's range.
	TeamAddressMovesOn = "on"
	// Every device can take a move: the next change of a role on an Owner's or Admin's device turns moves on, and a
	// plan's own save does.
	TeamAddressMovesReady = "ready"
	// Devices keep the address they hold: the ones listed update first, or, with none listed, an Owner's or Admin's
	// device with a current answer from the server says who does.
	TeamAddressMovesWaiting = "waiting"
)

// Whether addresses move with their devices' roles, as it is answered.
type TeamAddressMovesAnswer struct {
	State string `json:"state"`
	// While waiting, the devices that must update first, and whether more must.
	Devices     []Id `json:"devices,omitempty"`
	DevicesMore bool `json:"devices_more,omitempty"`
	// In a plan, the devices whose address its rules have elsewhere, the first of them, and how many there are. They move
	// once it is saved and reconnect then, but for the ones that wait; while the state is waiting all of them stay.
	Moving      []*TeamAddressMoveAnswer `json:"moving,omitempty"`
	MovingCount int                      `json:"moving_count,omitempty"`
}

// One device whose address belongs elsewhere, as it is answered.
type TeamAddressMoveAnswer struct {
	SidecarId Id     `json:"sidecar_id"`
	Address   string `json:"address,omitempty"`
	Role      string `json:"role,omitempty"`
	Range     string `json:"range,omitempty"`
	Waits     bool   `json:"waits,omitempty"`
}

// The answer, nil for none.
func (self *TeamAddressMoves) Answer() *TeamAddressMovesAnswer {
	if self == nil {
		return nil
	}
	answer := &TeamAddressMovesAnswer{State: TeamAddressMovesWaiting, Devices: self.LackingSidecarIds, DevicesMore: self.LackingMore, MovingCount: len(self.Moving)}
	switch {
	case self.On:
		answer.State, answer.Devices, answer.DevicesMore = TeamAddressMovesOn, nil, false
	case self.Ready:
		answer.State, answer.Devices, answer.DevicesMore = TeamAddressMovesReady, nil, false
	}
	for _, move := range self.Moving[:min(len(self.Moving), aclPolicyEffectMaxCount)] {
		row := &TeamAddressMoveAnswer{SidecarId: move.SidecarId, Address: move.Address.String(), Role: move.Role, Waits: move.Waits}
		if move.Range.IsValid() {
			row.Range = move.Range.String()
		}
		answer.Moving = append(answer.Moving, row)
	}
	return answer
}

// Whether addresses move at state, by the core answer core, nil while none is current, for the device sidecarId of a
// release implementing implemented.
func teamAddressMovesAt(state *ConfigState, core *SidecarSyncCore, sidecarId Id, implemented AuthFeature) *TeamAddressMoves {
	status := authFeatureStatusAt(state, core, sidecarId, implemented, AuthFeatureAddressMoves)
	if status.On {
		return &TeamAddressMoves{On: true}
	}
	return &TeamAddressMoves{
		Ready:             status.MayTurnOn && status.PausingKnown && !status.PausingMore && len(status.PausingSidecarIds) == 0,
		LackingSidecarIds: status.PausingSidecarIds, LackingMore: status.PausingMore,
	}
}

// Whether the addresses of the team's devices move with their role now: ErrSidecarActNoAuthority before a verified state.
func (self *Sidecar) TeamAddressMoves() (*TeamAddressMoves, error) {
	state, err := self.configState()
	if err != nil {
		return nil, ErrSidecarActNoAuthority
	}
	return teamAddressMovesAt(state, self.authFeatureCore(), self.authFeatureSidecarId(), AuthFeaturesImplemented()), nil
}

// Whether the two hold the same roles, in one order, with the same people, devices' tag and range each. Which group at the
// company's provider one follows says nothing of where anybody stands.
func aclRolesSame(before []AclLocalRole, after []AclLocalRole) bool {
	return slices.EqualFunc(before, after, func(a AclLocalRole, b AclLocalRole) bool {
		a.Directory, b.Directory = "", ""
		return a.AclOwnRole == b.AclOwnRole && a.TagId == b.TagId && slices.Equal(a.MemberIds, b.MemberIds)
	})
}

// The network as this device's bridge reads it at the newest verified state: who holds which address.
func (self *Sidecar) addressMovesView(ctx context.Context) (*bridgeFileView, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, ErrAgentPlanNoState
	}
	filer, err := NewBridgeFiler(&BridgeFilerArgs{Sidecar: self, Config: authority.client, Heads: authority.client.args.Heads})
	if err != nil {
		return nil, err
	}
	return filer.view(ctx)
}

// How many addresses in a range are held or were in the last 30 days, for edits that ask for a role's range by its size
// alone; nil for edits that don't.
func (self *Sidecar) roleRangeHeld(ctx context.Context, edits []*AclPolicyEdit) (func(hosts aclRoleRange) int, error) {
	if !slices.ContainsFunc(edits, func(edit *AclPolicyEdit) bool {
		return edit != nil && (strings.HasPrefix(edit.Range, "/") || edit.Role != nil && strings.HasPrefix(edit.Role.Range, "/"))
	}) {
		return nil, nil
	}
	view, err := self.addressMovesView(ctx)
	if err != nil {
		return nil, err
	}
	return view.ledger.heldIn, nil
}

// How many addresses of a range are held, or tombstones at the ledger's time.
func (self *BridgeLedger) heldIn(hosts aclRoleRange) int {
	count := 0
	for hostBits := hosts.first; hostBits <= hosts.last; hostBits += 1 {
		if self.HostBitsTaken(hostBits) {
			count += 1
		}
	}
	return count
}

// Works out what plan, made at state over tip, does to where the team's devices stand, where it changes the network's
// roles, and has it turn address moves on (the file's comment). A plan that leaves them as they are is left as it is.
func (self *Sidecar) planAddressMoves(ctx context.Context, plan *AclSavePlan, state *ConfigState, tip *ConfigHeadTip) error {
	inForce := tip.published
	if inForce == nil {
		inForce = plan.BaseHead
	}
	before, err := aclRolesOfHead(inForce, state)
	if err != nil {
		return err
	}
	after, err := aclRolesOfHead(plan.Head, state)
	if err != nil {
		return err
	}
	if aclRolesSame(before, after) {
		return nil
	}
	view, err := self.addressMovesView(ctx)
	if err != nil {
		return err
	}
	return plan.moveAddresses(view, after, teamAddressMovesAt(state, self.authFeatureCore(), view.self, AuthFeaturesImplemented()))
}

// Has the plan, whose rules leave the network roles, turn address moves on where moves finds them ready, and notes which
// of the devices that view knows belong elsewhere by them. The digest covers both.
func (self *AclSavePlan) moveAddresses(view *bridgeFileView, roles []AclLocalRole, moves *TeamAddressMoves) error {
	if view.policy.community() {
		// no role of a network that keeps its own storage says where a device stands
		return nil
	}
	saved := *view
	saved.policy = hostedBridgeAddressPolicyOf(roles, view.state)
	if _, ranged := saved.policy.(*teamBridgeAddressPolicy); !ranged && !moves.On {
		// no role is left to move to, so the save turns nothing on and its plan says nothing of moves: a person confirms
		// nothing that the save doesn't do
		return nil
	}
	if moves.Ready {
		current, _, err := self.BaseHead.ServiceSettings()
		if err != nil {
			return err
		}
		settings := &protocol.ServiceSettings{}
		if current != nil {
			settings = proto.Clone(current).(*protocol.ServiceSettings)
		}
		settings.AuthFeatures |= uint32(AuthFeatureAddressMoves)
		if err := CheckServiceSettings(settings); err != nil {
			return err
		}
		self.settings = settings
	}
	planned := *moves
	var err error
	if planned.Moving, err = saved.addressMoves(); err != nil {
		return err
	}
	self.AddressMoves = &planned
	// who must update first is no part of what is signed, so a device that did meanwhile leaves the plan as it was shown
	shown, err := json.Marshal(struct {
		On     bool
		Ready  bool
		Moving []*TeamAddressMove
	}{On: moves.On, Ready: moves.Ready, Moving: planned.Moving})
	if err != nil {
		return err
	}
	self.Digest = sha256.Sum256(slices.Concat([]byte("urnetwork-sidecar-v1/acl-save-address-moves\x00"), self.Digest[:], shown))
	return nil
}

// The standing devices whose address lies where their role has none by the view's policy, in id order.
func (self *bridgeFileView) addressMoves() ([]*TeamAddressMove, error) {
	policy, ok := self.policy.(*teamBridgeAddressPolicy)
	if !ok || self.block == nil {
		return []*TeamAddressMove{}, nil
	}
	plan, err := NewBridgeAddressPlan(self.block, self.ledger)
	if err != nil {
		return nil, err
	}
	// how many addresses each role's range still has for a device that comes, nil for none's
	free := map[*AclLocalRole]int{}
	moves := []*TeamAddressMove{}
	for _, sidecarId := range self.state.SidecarIds() {
		if row := self.state.SidecarRow(sidecarId); row == nil || row.GetRevokedAt() != 0 || !self.moveDue(sidecarId) {
			continue
		}
		role := policy.roleOf(sidecarId)
		if _, counted := free[role]; !counted {
			free[role] = 0
			for hostBits := uint32(0x100); hostBits < bridgeUpperHostBits; hostBits += 1 {
				if policy.holds(role, hostBits) && plan.lowerHostFree(hostBits) {
					free[role] += 1
				}
			}
		}
		move := &TeamAddressMove{SidecarId: sidecarId, Address: self.addressOf(sidecarId)}
		if role != nil {
			move.Role, move.Range = role.key(), role.hosts.prefix(self.block.GetIpv4Prefix())
		}
		if _, own := self.ownTombstone(sidecarId); !own {
			// the one that it left is held for it alone, and any other is taken from what is left
			move.Waits = free[role] == 0 || self.ledger.MovesHeld(sidecarId)
			if !move.Waits {
				free[role] -= 1
			}
		}
		moves = append(moves, move)
	}
	return moves, nil
}

// Adds what a save does to the devices' addresses to what the person is asked: that they move with the roles from now on,
// and the devices that move by it.
func (self *TeamAddressMoves) facts(facts *harnessSaveFacts, names map[Id]string) {
	if self == nil || !self.On && !self.Ready {
		return
	}
	if self.Ready {
		facts.part(HarnessSaveWordAddressMovesOn, "the addresses of the Team's devices move with their roles from now on, for good")
	}
	moving := []Id{}
	for _, move := range self.Moving {
		if !move.Waits {
			moving = append(moving, move.SidecarId)
		}
	}
	if len(moving) != 0 {
		facts.devices(HarnessSaveFactReconnects, names, moving...)
	}
}

// Refuses a save that turns a feature on at a state where its device may not sign the settings that hold it.
func (self *AclSavePlan) checkSettingsSigner(state *ConfigState, sidecarId Id) error {
	if self.settings == nil {
		return nil
	}
	if err := configServiceSettingsSigner(state, sidecarId); err != nil {
		return errors.Join(ErrAclSaveStale, err)
	}
	return nil
}
