//go:build !js && !ios && !android && !sdk_mobile_bind

// The invites a remote-mode app's daemon keeps, and the joins the app reads for it (identity_member_invite.go; DESIGN
// §7.5). The app holds the person's sign-in, so it makes the invite at api, adds the fragment, whose join secret it
// draws, and reads the joins; the daemon holds the device's identity, so it seals the secret, checks each join and
// signs. No reply holds a secret (I-7): a link goes in, and never out.
//
//	members.invite.inviter   what a link says of this device and its network; refused where it may let nobody in
//	members.invite.keep      Confirm: the link, with the address and the role the person typed
//	members.invite.list      the invites that can still let a device in, with the addresses typed
//	members.invite.forget    Confirm: erases one
//	members.joins.take       every join api lists now, each with its admission item or why it has
//	                         none. The app sends it as it reads, so it is no act of the person's; it signs nothing
//	members.joins.read       the same for `ur`, which has no sign-in to read them with: the daemon reads the joins of its
//	                         own member's invites by the device's credential, and takes them
//	members.join.ask         Confirm: the invited person's own device asks to be let in, with the link they were sent
//	members.join.state       whether the log let it in, whether it asked and still waits, and its own safety number, which
//	                         the inviting person compares; it sends the join again while it waits
//
// The items are approvals.list's, decided by approvals.decide.begin. All but members.join.state are a person's alone: a
// control session's, and none that descends from an agent of a network the daemon hosts.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The methods.
const (
	DaemonMethodMembersInviter      = "members.invite.inviter"
	DaemonMethodMembersInviteKeep   = "members.invite.keep"
	DaemonMethodMembersInviteList   = "members.invite.list"
	DaemonMethodMembersInviteForget = "members.invite.forget"
	DaemonMethodMembersJoinsTake    = "members.joins.take"
	DaemonMethodMembersJoinsRead    = "members.joins.read"
	DaemonMethodMembersJoinAsk      = "members.join.ask"
	DaemonMethodMembersJoinState    = "members.join.state"
)

// Params that name no invite or join. The text names nothing they held.
var errDaemonMembersParams = errors.New("the params name no invite, address, role or join")

// The most joins one call takes, over the pages api lists.
const daemonMembersJoinLimit = 1000

// What a members call takes when it needs only the network.
type DaemonMembersParams struct {
	Network string `json:"network,omitempty"`
}

// members.invite.inviter's reply. Bytes are base64.
type DaemonMembersInviterReply struct {
	GenesisSha256     []byte `json:"genesis_sha256"`
	PinVersion        uint64 `json:"pin_version"`
	PinChain          []byte `json:"pin_chain"`
	SidecarId         Id     `json:"sidecar_id"`
	IdentityPublicKey []byte `json:"identity_public_key"`
	// The network, which the request for the invite names, so that api refuses a sign-in to another one.
	NetworkId Id `json:"network_id"`
}

// The inviter as an app makes a link with it.
func (self *DaemonMembersInviterReply) Inviter() *SidecarInviter {
	return &SidecarInviter{
		GenesisSha256: self.GenesisSha256, Pin: &bridge.AuthPin{Version: self.PinVersion, Chain: self.PinChain},
		SidecarId: self.SidecarId, IdentityPublicKey: self.IdentityPublicKey,
	}
}

// An invite this device made, to be kept with its link, address, role and expiry.
type DaemonMembersInviteKeepParams struct {
	Network string `json:"network,omitempty"`
	// A secret on its way to the invited person.
	Link  string `json:"link"`
	Email string `json:"email"`
	// A MemberRole's number.
	Role       int32 `json:"role"`
	ExpireAtMs int64 `json:"expire_at_ms"`
}

// Says what it is and nothing it holds.
func (self *DaemonMembersInviteKeepParams) String() string {
	return "DaemonMembersInviteKeepParams{}"
}

// Keeps the invite's link and address out of %#v.
func (self *DaemonMembersInviteKeepParams) GoString() string {
	return self.String()
}

// Names the kept invite to forget.
type DaemonMembersInviteForgetParams struct {
	Network  string `json:"network,omitempty"`
	InviteId Id     `json:"invite_id"`
}

// One invite as members.invite.list and approvals.list answer it.
type DaemonMemberInvite struct {
	InviteId   Id     `json:"invite_id"`
	Email      string `json:"email"`
	Role       int32  `json:"role"`
	AdmitRole  int32  `json:"admit_role"`
	MadeAtMs   int64  `json:"made_at_ms"`
	ExpireAtMs int64  `json:"expire_at_ms"`
	// approvals.list's: the person is in the network already.
	MemberStands bool `json:"member_stands,omitempty"`
}

// An invite as a reply carries it.
func NewDaemonMemberInvite(invite *SidecarMemberInvite) *DaemonMemberInvite {
	return &DaemonMemberInvite{
		InviteId: invite.InviteId, Email: invite.Email, Role: int32(invite.Role), AdmitRole: int32(invite.AdmitRole),
		MadeAtMs: invite.MadeAt.UnixMilli(), ExpireAtMs: invite.ExpireAt.UnixMilli(),
	}
}

// The invites kept, as the daemon answers them.
type DaemonMembersInviteListReply struct {
	Invites []*DaemonMemberInvite `json:"invites"`
}

// One join as api lists it.
type DaemonMemberJoin struct {
	SidecarId Id     `json:"sidecar_id"`
	MemberId  Id     `json:"member_id"`
	InviteId  Id     `json:"invite_id"`
	Mac       []byte `json:"mac"`
}

// The joins api lists, handed to the daemon to take.
type DaemonMembersJoinsTakeParams struct {
	Network string `json:"network,omitempty"`
	// Every join api lists, all its pages: an item whose join is left out leaves the list.
	Joins []*DaemonMemberJoin `json:"joins"`
}

// What a join came to: an item, or a reason.
type DaemonMemberJoinResult struct {
	SidecarId  Id  `json:"sidecar_id"`
	ApprovalId *Id `json:"approval_id,omitempty"`
	// A SidecarRefusal value, or empty with no item where the device is let in or refused already, or could not be read.
	RefusalId string `json:"refusal_id,omitempty"`
}

// What became of each join that was taken.
type DaemonMembersJoinsTakeReply struct {
	Results []*DaemonMemberJoinResult `json:"results"`
}

// The wire form of each join's result, with a refusal ID in place of the error.
func newDaemonMembersJoinsTakeReply(results []*SidecarMemberJoinResult) *DaemonMembersJoinsTakeReply {
	reply := &DaemonMembersJoinsTakeReply{Results: []*DaemonMemberJoinResult{}}
	for _, result := range results {
		reply.Results = append(reply.Results, &DaemonMemberJoinResult{
			SidecarId: result.SidecarId, ApprovalId: result.ApprovalId, RefusalId: SidecarAdmissionRefusalId(result.Err),
		})
	}
	return reply
}

// An accepted invite and the membership it made, to ask to join with.
type DaemonMembersJoinAskParams struct {
	Network string `json:"network,omitempty"`
	// The invite as the person was sent it: a secret, which this device erases once it asked.
	Link string `json:"link"`
	// The person's membership, which api made when they accepted the invite.
	MemberId Id `json:"member_id"`
}

// Says what it is and nothing it holds.
func (self *DaemonMembersJoinAskParams) String() string {
	return "DaemonMembersJoinAskParams{}"
}

// Keeps the invite's link out of %#v.
func (self *DaemonMembersJoinAskParams) GoString() string {
	return self.String()
}

// A SidecarJoinState.
type DaemonMembersJoinStateReply struct {
	LetIn        bool   `json:"let_in"`
	Waits        bool   `json:"waits"`
	SafetyNumber string `json:"safety_number,omitempty"`
	KeyRefused   bool   `json:"key_refused,omitempty"`
}

// Whether call is the person's app or terminal, not an agent's.
func daemonMembersControl(call *DaemonCall) bool {
	return call.Hello != nil && call.Hello.Mode == DaemonModeControl
}

// Decodes a call's params strictly, taking none as all defaults.
func decodeDaemonMembersParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if decoder.Decode(params) != nil {
		return errDaemonMembersParams
	}
	return nil
}

// Refuses method to every caller but the person's app or terminal.
func daemonMembersPersonOnly(method *DaemonMethod, hosted func() []DaemonNetwork) *DaemonMethod {
	handler := method.Handler
	method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
		if !daemonMembersControl(call) || harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
			return nil, ErrSidecarActMode
		}
		return handler(ctx, call)
	}
	return method
}

// The methods, each on its call's network's Sidecar. hosted lists the daemon's networks.
func DaemonMembersMethods(hosted func() []DaemonNetwork) []*DaemonMethod {
	methods := daemonMembersMethods()
	for _, method := range methods {
		if method.Name != DaemonMethodMembersJoinState {
			daemonMembersPersonOnly(method, hosted)
		}
	}
	return methods
}

// The daemon methods for inviting members and taking their joins.
func daemonMembersMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodMembersInviter,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonMembersParams(call, &DaemonMembersParams{}); err != nil {
					return nil, err
				}
				inviter, err := call.Sidecar.Inviter()
				if err != nil {
					return nil, err
				}
				return &DaemonMembersInviterReply{
					GenesisSha256: inviter.GenesisSha256, PinVersion: inviter.Pin.GetVersion(), PinChain: inviter.Pin.GetChain(),
					SidecarId: inviter.SidecarId, IdentityPublicKey: inviter.IdentityPublicKey, NetworkId: call.NetworkId,
				}, nil
			},
		},
		{
			Name:    DaemonMethodMembersInviteKeep,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonMembersInviteKeepParams{}
				if err := decodeDaemonMembersParams(call, params); err != nil {
					return nil, err
				}
				return nil, call.Sidecar.KeepMemberInvite(params.Link, params.Email, bridge.MemberRole(params.Role), time.UnixMilli(params.ExpireAtMs))
			},
		},
		{
			Name:    DaemonMethodMembersInviteList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonMembersParams(call, &DaemonMembersParams{}); err != nil {
					return nil, err
				}
				invites, err := call.Sidecar.MemberInvites()
				if err != nil {
					return nil, err
				}
				reply := &DaemonMembersInviteListReply{Invites: []*DaemonMemberInvite{}}
				for _, invite := range invites {
					reply.Invites = append(reply.Invites, NewDaemonMemberInvite(invite))
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodMembersInviteForget,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonMembersInviteForgetParams{}
				if err := decodeDaemonMembersParams(call, params); err != nil || params.InviteId == (Id{}) {
					return nil, errDaemonMembersParams
				}
				return nil, call.Sidecar.ForgetMemberInvite(params.InviteId)
			},
		},
		{
			Name:    DaemonMethodMembersJoinsTake,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonMembersJoinsTakeParams{}
				if err := decodeDaemonMembersParams(call, params); err != nil {
					return nil, err
				}
				if daemonMembersJoinLimit < len(params.Joins) {
					return nil, errDaemonMembersParams
				}
				joins := make([]*SidecarMemberJoin, 0, len(params.Joins))
				for _, join := range params.Joins {
					if join == nil {
						return nil, errDaemonMembersParams
					}
					joins = append(joins, &SidecarMemberJoin{SidecarId: join.SidecarId, MemberId: join.MemberId, InviteId: join.InviteId, Mac: join.Mac})
				}
				results, err := call.Sidecar.TakeMemberJoins(ctx, joins)
				if err != nil {
					return nil, err
				}
				return newDaemonMembersJoinsTakeReply(results), nil
			},
		},
		{
			Name:    DaemonMethodMembersJoinsRead,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonMembersParams(call, &DaemonMembersParams{}); err != nil {
					return nil, err
				}
				results, err := call.Sidecar.ReadMemberJoins(ctx)
				if err != nil {
					return nil, err
				}
				return newDaemonMembersJoinsTakeReply(results), nil
			},
		},
		{
			Name:    DaemonMethodMembersJoinAsk,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonMembersJoinAskParams{}
				if err := decodeDaemonMembersParams(call, params); err != nil || params.MemberId == (Id{}) {
					return nil, errDaemonMembersParams
				}
				invite, err := ParseMemberInvite(params.Link, nil)
				if err != nil {
					return nil, err
				}
				// api refuses the join of a device whose sign-in is ephemeral, which this one cannot tell
				return nil, call.Sidecar.AskToJoin(ctx, invite, params.MemberId, false)
			},
		},
		{
			Name:    DaemonMethodMembersJoinState,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonMembersParams(call, &DaemonMembersParams{}); err != nil {
					return nil, err
				}
				state, err := call.Sidecar.JoinState(ctx)
				if err != nil {
					return nil, err
				}
				return &DaemonMembersJoinStateReply{LetIn: state.LetIn, Waits: state.Waits, SafetyNumber: state.SafetyNumber, KeyRefused: state.KeyRefused}, nil
			},
		},
	}
}
