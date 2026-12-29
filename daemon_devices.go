//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The daemon's control methods for §5.6's revocation of a member's own devices (CORE-M3-04; D-CORE-20, D-CORE-13,
// I-4, FS-98, FS-124): what `ur devices`, `ur devices revoke` and `ur approve <proposal_id>` send, and what a
// remote-mode app's control calls reach (CORE-M8-03, D-SDK-30).
//
//	devices.list      Devices(): this member's admitted sidecars, this one first
//	devices.waiting   WaitingDevices(): the devices this member set up that wait to be let in, which api lists
//	devices.refuse    RefuseWaitingDevice: a Confirm method that takes one of those, or a colleague's or a stranger's, off
//	                  the network's list. It signs nothing
//	devices.preview   PreviewDeviceRevoke: the plan a person reads, of a device named by its sidecar_id or its config
//	                  device name; signs nothing
//	devices.revoke    RevokeDevice of a previewed plan: a Confirm method, so it runs only from a control call whose
//	                  sender confirmed on /dev/tty or in an app's UI, never from mcp or hook mode (D-CORE-13). Under
//	                  Presence it runs the daemon's presence prompt (daemon_presence.go) over the act's countersigned
//	                  bytes; a host with no authenticator, or one holding no live key of this sidecar's, signs nothing
//	                  (REVOKE_CANCELLED). At k > 1 it answers the proposal's id, the target suspended in the same act
//	devices.revoke.begin, devices.revoke.finish
//	                  a remote-mode app's RevokeDevice by §5.8's two calls (daemon_approvals.go): the first, with
//	                  devices.revoke's params, builds the act and answers its countersigned bytes and an act id,
//	                  signing nothing; the second sends the evidence the app's SignWithPresence made over them and
//	                  answers devices.revoke's reply, the daemon signing only then. Where every live presence key of
//	                  this sidecar's is one the host's own authenticator holds, the first answers no bytes and the
//	                  second runs the daemon's presence prompt instead, outside its request bound (owner decision
//	                  290, QD-518). Both are Confirm methods
//	devices.proposal  PreviewRevokeProposal: an open revocation proposal's plan, for a cosigner to read
//	devices.cosign    CosignRevokeProposal: a Confirm method, under the same approval and prompt
//	devices.cosign.begin, devices.cosign.finish
//	                  a remote-mode app's cosign by the same two calls, the second answering devices.cosign's reply
//
// §5.6's refusals are answers, not rpc errors: a reply carries {code, position} in refusal and nothing else, so a
// caller shows REVOKE_PARKS_SELF's entry and never parses a message. Everything else, a locked or unenrolled sidecar
// among them, is the rpc's error. A reply holds ids, names, positions and times, and never a key, a token or a
// statement's bytes (I-7).

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The methods.
const (
	// ur devices.
	DaemonMethodDevicesList = "devices.list"
	// ur devices, for the ones that wait to be let in.
	DaemonMethodDevicesWaiting = "devices.waiting"
	// Takes a device that waits off the network's list, as the person confirmed (identity_waiting_refuse.go).
	DaemonMethodDevicesRefuse = "devices.refuse"
	// ur devices revoke, before the person confirms.
	DaemonMethodDevicesPreview = "devices.preview"
	// Beside the plan: whether the removal would leave notes or settings behind that the person may keep.
	DaemonMethodDevicesKeep = "devices.keep"
	// ur devices revoke, confirmed.
	DaemonMethodDevicesRevoke = "devices.revoke"
	// ur approve <proposal_id>, before the person confirms.
	DaemonMethodDevicesProposal = "devices.proposal"
	// ur approve <proposal_id>, confirmed.
	DaemonMethodDevicesCosign = "devices.cosign"
	// A remote-mode app's RevokeDevice, its first call: the act built, its countersigned bytes answered.
	DaemonMethodDevicesRevokeBegin = "devices.revoke.begin"
	// Its second call: the evidence in, the act signed.
	DaemonMethodDevicesRevokeFinish = "devices.revoke.finish"
	// A remote-mode app's cosign, its first call.
	DaemonMethodDevicesCosignBegin = "devices.cosign.begin"
	// Its second call.
	DaemonMethodDevicesCosignFinish = "devices.cosign.finish"
)

// One of §5.6's refusals as a reply carries it.
type DaemonDeviceRefusal struct {
	// A REVOKE_ code, and for devices.refuse a SidecarRefuse* value.
	Code string `json:"code"`
	// REVOKE_PARKS_SELF: the entry that puts this sidecar in P. REVOKE_LOSES_FILES: the first position that loses nothing.
	Position uint64 `json:"position,omitempty"`
}

// One device as devices.list answers it.
type DaemonDevice struct {
	SidecarId Id     `json:"sidecar_id"`
	Name      string `json:"name,omitempty"`
	This      bool   `json:"this,omitempty"`
	ReadOnly  bool   `json:"read_only,omitempty"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
	// It can answer this member's approvals. An older daemon leaves it out.
	CanApprove bool   `json:"can_approve,omitempty"`
	State      string `json:"state"`
	// MemberDevice.RevokeReason. An older daemon leaves it out.
	RevokeReason string `json:"revoke_reason,omitempty"`
	// In milliseconds since the epoch; 0 for none seen.
	AdmittedAtMs int64 `json:"admitted_at_ms,omitempty"`
	LastChangeMs int64 `json:"last_change_ms,omitempty"`
	// MemberDevice.LetIn.
	LetIn *DeviceLetIn `json:"let_in,omitempty"`
	// MemberDevice.KeepsFilesFrom.
	KeepsFilesFromMs int64 `json:"keeps_files_from_ms,omitempty"`
}

// devices.list's params.
type DaemonDevicesListParams struct {
	Network string `json:"network,omitempty"`
}

// devices.list's reply.
type DaemonDevicesListReply struct {
	Devices []*DaemonDevice `json:"devices"`
	// The devices this one removed of which something is still being saved: see DeviceRevokesSaving.
	Saving []Id `json:"saving,omitempty"`
	// Those whose notes and settings the person kept in vain: see DeviceRevokesNotKept.
	NotKept []Id `json:"not_kept,omitempty"`
}

// devices.waiting's reply. Its params are devices.list's.
type DaemonDevicesWaitingReply struct {
	Devices []*SidecarWaitingDevice `json:"devices"`
}

// devices.refuse's params: a device that waits, by its sidecar_id alone.
type DaemonDevicesRefuseParams struct {
	Network   string `json:"network,omitempty"`
	SidecarId Id     `json:"sidecar_id"`
}

// devices.refuse's reply, empty where the device waits no more by this call.
type DaemonDevicesRefuseReply struct {
	Refusal *DaemonDeviceRefusal `json:"refusal,omitempty"`
}

// One row of a plan.
type DaemonDeviceRevokeItem struct {
	Effect string `json:"effect"`
	Kind   string `json:"kind"`
	// In hex.
	Id       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Position uint64 `json:"position,omitempty"`
}

// devices.preview's params.
type DaemonDevicesPreviewParams struct {
	Network string `json:"network,omitempty"`
	// The target: a sidecar_id, or a config device name one of the member's devices carries.
	Device string `json:"device"`
	// "lost" or "compromise".
	Reason string `json:"reason"`
	// compromise: the loss time the person gave, in milliseconds since the epoch; 0 for none.
	LostAtMs int64 `json:"lost_at_ms,omitempty"`
	// compromise: a position the person moved since_n to; 0 for the proposed one.
	SinceN uint64 `json:"since_n,omitempty"`
	// In place of all of these but the network: the alarm whose revoke answer the plan is (PreviewApprovalRevoke).
	ApprovalId *Id `json:"approval_id,omitempty"`
}

// A plan as devices.preview answers it.
type DaemonDeviceRevokePlan struct {
	PlanId    Id     `json:"plan_id"`
	SidecarId Id     `json:"sidecar_id"`
	Name      string `json:"name,omitempty"`
	Reason    string `json:"reason"`
	SinceN    uint64 `json:"since_n,omitempty"`
	// In milliseconds since the epoch; 0 for none.
	SinceTimeMs int64                     `json:"since_time_ms,omitempty"`
	Items       []*DaemonDeviceRevokeItem `json:"items"`
	Signatures  int                       `json:"signatures"`
	Presence    bool                      `json:"presence,omitempty"`
	Loses       *DaemonDeviceRevokeLoses  `json:"loses,omitempty"`
	// DeviceRevokePlan.SignOut.
	SignOut string `json:"sign_out,omitempty"`
}

// What no device could open any more after a removal: see DeviceRevokeLoses.
type DaemonDeviceRevokeLoses struct {
	Projects int `json:"projects,omitempty"`
	Vaults   int `json:"vaults,omitempty"`
	Others   int `json:"others,omitempty"`
	// A removal from this position on, or for a loss at this time or later, in milliseconds since the epoch, loses nothing.
	// The time is 0 where none is known.
	KeepsFromN  uint64 `json:"keeps_from_n"`
	KeepsFromMs int64  `json:"keeps_from_ms,omitempty"`
	// In hex: what the removal or the cosign is asked for with, once the person was shown this.
	Digest string `json:"digest"`
}

// devices.preview's reply: the plan, or §5.6's refusal.
type DaemonDevicesPreviewReply struct {
	Plan    *DaemonDeviceRevokePlan `json:"plan,omitempty"`
	Refusal *DaemonDeviceRefusal    `json:"refusal,omitempty"`
}

// devices.keep's params.
type DaemonDevicesKeepParams struct {
	Network string `json:"network,omitempty"`
	PlanId  Id     `json:"plan_id"`
}

// devices.keep's reply: when the device last changed the notes and the settings that count now, in milliseconds since
// the epoch, 0 for one it leaves as it is. Both 0 where there is nothing to ask: see DeviceRevokeKeep.
type DaemonDevicesKeepReply struct {
	MemoryMs int64 `json:"memory_ms,omitempty"`
	ConfigMs int64 `json:"config_ms,omitempty"`
}

// devices.revoke's params.
type DaemonDevicesRevokeParams struct {
	Network string `json:"network,omitempty"`
	PlanId  Id     `json:"plan_id"`
	// The plan's key items the person left selected, each in hex.
	RevokeKeyIds []string `json:"revoke_key_ids,omitempty"`
	// The person's answer to devices.keep: keep the device's notes and settings.
	Keep bool `json:"keep,omitempty"`
	// The plan's Loses.Digest, which the person was shown and wants so.
	Loses string `json:"loses,omitempty"`
}

// What a removal that keeps the device's notes and settings kept: see DeviceRevokeKept.
type DaemonDeviceRevokeKept struct {
	Memory   bool     `json:"memory,omitempty"`
	Config   bool     `json:"config,omitempty"`
	Saving   bool     `json:"saving,omitempty"`
	SetAgain []string `json:"set_again,omitempty"`
}

// devices.revoke's reply.
type DaemonDevicesRevokeReply struct {
	// The SidecarRevoke's entry; 0 while a proposal pends or a post's answer is lost.
	Position uint64 `json:"position,omitempty"`
	// §7.9's proposal_id in hex while k > 1 pends: authority_pending, the target suspended at once.
	ProposalId string `json:"proposal_id,omitempty"`
	// The park and void items that entered after the preview and joined unasked.
	Joined []*DaemonDeviceRevokeItem `json:"joined,omitempty"`
	// The keys whose KeyRevoke the act signed, each in hex.
	RevokedKeyIds []string `json:"revoked_key_ids,omitempty"`
	// The statements are signed and kept, and a post's answer was lost: they go again with the same bytes.
	Pending bool `json:"pending,omitempty"`
	// See DeviceRevocation.StillSignedIn.
	StillSignedIn bool `json:"still_signed_in,omitempty"`
	// The vault was read to its end before the removal: see DeviceRevocation.VaultRead.
	VaultRead bool `json:"vault_read,omitempty"`
	// What was kept of the device's notes and settings where the call said Keep: see DeviceRevokeKept.
	Kept    *DaemonDeviceRevokeKept `json:"kept,omitempty"`
	Refusal *DaemonDeviceRefusal    `json:"refusal,omitempty"`
}

// devices.proposal's and devices.cosign's params.
type DaemonDevicesProposalParams struct {
	Network string `json:"network,omitempty"`
	// §7.9's proposal_id in hex.
	ProposalId string `json:"proposal_id"`
	// devices.cosign: the proposal's Loses.Digest, which the person was shown and wants so.
	Loses string `json:"loses,omitempty"`
}

// An open revocation proposal as devices.proposal answers it.
type DaemonDeviceRevokeProposal struct {
	ProposalId string `json:"proposal_id"`
	SidecarId  Id     `json:"sidecar_id"`
	Name       string `json:"name,omitempty"`
	MemberId   Id     `json:"member_id"`
	Reason     string `json:"reason"`
	SinceN     uint64 `json:"since_n,omitempty"`
	// In milliseconds since the epoch; 0 for none.
	SinceTimeMs int64                     `json:"since_time_ms,omitempty"`
	Items       []*DaemonDeviceRevokeItem `json:"items"`
	ProposedAt  uint64                    `json:"proposed_at"`
	NotAfterMs  int64                     `json:"not_after_ms"`
	// Each in hex.
	Signers []string `json:"signers"`
	// The counted signatures it takes; 0 where the daemon cannot say.
	Signatures int  `json:"signatures,omitempty"`
	Suspended  bool `json:"suspended,omitempty"`
	Presence   bool `json:"presence,omitempty"`

	Loses *DaemonDeviceRevokeLoses `json:"loses,omitempty"`
}

// devices.proposal's reply. Unknown is an id no open revocation proposal has.
type DaemonDevicesProposalReply struct {
	Proposal *DaemonDeviceRevokeProposal `json:"proposal,omitempty"`
	Unknown  bool                        `json:"unknown,omitempty"`
}

// devices.cosign's reply.
type DaemonDevicesCosignReply struct {
	// The cosign's entry; 0 while its post's answer is lost.
	Position uint64               `json:"position,omitempty"`
	Pending  bool                 `json:"pending,omitempty"`
	Unknown  bool                 `json:"unknown,omitempty"`
	Refusal  *DaemonDeviceRefusal `json:"refusal,omitempty"`
}

// A param that names no device, plan, key or proposal. The text names nothing it held.
var errDaemonDevicesParams = errors.New("the params name no device, plan, key or proposal")

// A call's params into params, refusing a field it does not know; none is an empty object.
func decodeDaemonDevicesParams(call *DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(params); err != nil {
		return errDaemonDevicesParams
	}
	return nil
}

// A time as a reply carries it, 0 for none.
func daemonDevicesMs(at time.Time) int64 {
	if at.IsZero() {
		return 0
	}
	return at.UnixMilli()
}

// Devices as a reply carries them.
func daemonDevicesOf(devices []MemberDevice) []*DaemonDevice {
	replyDevices := make([]*DaemonDevice, 0, len(devices))
	for _, device := range devices {
		replyDevices = append(replyDevices, &DaemonDevice{
			SidecarId:    device.SidecarId,
			Name:         device.Name,
			This:         device.This,
			ReadOnly:     device.ReadOnly,
			Ephemeral:    device.Ephemeral,
			CanApprove:   device.CanApprove,
			State:        device.State,
			RevokeReason: device.RevokeReason,
			AdmittedAtMs: daemonDevicesMs(device.AdmittedAt),
			LastChangeMs: daemonDevicesMs(device.LastChange),
			LetIn:        device.LetIn,

			KeepsFilesFromMs: daemonDevicesMs(device.KeepsFilesFrom),
		})
	}
	return replyDevices
}

// Plan rows as a reply carries them.
func daemonDeviceRevokeItems(items []DeviceRevokeItem) []*DaemonDeviceRevokeItem {
	replyItems := make([]*DaemonDeviceRevokeItem, 0, len(items))
	for _, item := range items {
		replyItems = append(replyItems, &DaemonDeviceRevokeItem{
			Effect:   item.Effect,
			Kind:     item.Kind,
			Id:       hex.EncodeToString(item.Id),
			Name:     item.Name,
			Position: item.Position,
		})
	}
	return replyItems
}

// A plan as a reply carries it: what devices.preview answers, and what `ur approve <id> --revoke` shows of an alarm's
// revoke answer (PreviewApprovalRevoke).
func NewDaemonDeviceRevokePlan(plan *DeviceRevokePlan) *DaemonDeviceRevokePlan {
	return &DaemonDeviceRevokePlan{
		PlanId:      plan.PlanId,
		SidecarId:   plan.SidecarId,
		Name:        plan.Name,
		Reason:      plan.Reason,
		SinceN:      plan.SinceN,
		SinceTimeMs: daemonDevicesMs(plan.SinceTime),
		Items:       daemonDeviceRevokeItems(plan.Items),
		Signatures:  plan.Signatures,
		Presence:    plan.Presence,
		Loses:       daemonDeviceRevokeLoses(plan.Loses),
		SignOut:     plan.SignOut,
	}
}

// What a removal loses as a reply carries it, nil for nothing.
func daemonDeviceRevokeLoses(loses *DeviceRevokeLoses) *DaemonDeviceRevokeLoses {
	if loses == nil {
		return nil
	}
	return &DaemonDeviceRevokeLoses{
		Projects: loses.Projects, Vaults: loses.Vaults, Others: loses.Others,
		KeepsFromN: loses.KeepsFromN, KeepsFromMs: daemonDevicesMs(loses.KeepsFrom), Digest: hex.EncodeToString(loses.Digest[:]),
	}
}

// §5.6's refusal in err, nil for any other error.
func daemonDeviceRefusal(err error) *DaemonDeviceRefusal {
	var revokeError *DeviceRevokeError
	if errors.As(err, &revokeError) {
		return &DaemonDeviceRefusal{Code: revokeError.Code, Position: revokeError.Position}
	}
	return nil
}

// The device a call names: a sidecar_id as it is, whoever's it is, since the plan's derivation answers REVOKE_NOT_OWN
// for one that is no device of the member's; else the one device of the member's whose config device name it is. A
// name none or several carry is REVOKE_NOT_OWN.
func daemonDevicesTarget(running *Sidecar, device string) (Id, error) {
	if device == "" {
		return Id{}, errDaemonDevicesParams
	}
	if sidecarId, err := ParseId(device); err == nil {
		return sidecarId, nil
	}
	devices, err := running.Devices()
	if err != nil {
		return Id{}, err
	}
	var named []Id
	for _, each := range devices {
		if each.Name == device {
			named = append(named, each.SidecarId)
		}
	}
	if len(named) != 1 {
		return Id{}, &DeviceRevokeError{Code: DeviceRevokeCodeNotOwn}
	}
	return named[0], nil
}

// The plan that devices.preview's params ask for.
func daemonDevicesPreview(ctx context.Context, running *Sidecar, params *DaemonDevicesPreviewParams) (*DeviceRevokePlan, error) {
	if params.ApprovalId != nil {
		return running.PreviewApprovalRevoke(ctx, *params.ApprovalId)
	}
	sidecarId, err := daemonDevicesTarget(running, params.Device)
	if err != nil {
		return nil, err
	}
	lostAt := time.Time{}
	if params.LostAtMs != 0 {
		lostAt = time.UnixMilli(params.LostAtMs)
	}
	return running.PreviewDeviceRevoke(ctx, sidecarId, params.Reason, lostAt, params.SinceN)
}

// The plan that devices.revoke's params name and the person's choice, as devices.revoke and devices.revoke.begin take them.
func daemonDevicesRevokeArgs(call *DaemonCall) (*DaemonDevicesRevokeParams, *DeviceRevokeChoice, error) {
	params := &DaemonDevicesRevokeParams{}
	if err := decodeDaemonDevicesParams(call, params); err != nil {
		return nil, nil, err
	}
	if params.PlanId == (Id{}) {
		return nil, nil, errDaemonDevicesParams
	}
	loses, err := hex.DecodeString(params.Loses)
	if err != nil {
		return nil, nil, errDaemonDevicesParams
	}
	choice := &DeviceRevokeChoice{Keep: params.Keep, Loses: loses}
	for _, keyIdText := range params.RevokeKeyIds {
		keyId, err := hex.DecodeString(keyIdText)
		if err != nil || len(keyId) == 0 {
			return nil, nil, errDaemonDevicesParams
		}
		choice.RevokeKeyIds = append(choice.RevokeKeyIds, keyId)
	}
	return params, choice, nil
}

// What RevokeDevicePlan did as devices.revoke's reply carries it, and devices.revoke.finish's: §5.6's refusal and a
// lost post's pending are answers; any other error is the rpc's. What an app's local backend answers the same way.
func NewDaemonDevicesRevokeReply(revocation *DeviceRevocation, err error) (*DaemonDevicesRevokeReply, error) {
	reply := &DaemonDevicesRevokeReply{}
	if revocation != nil {
		reply.Position = revocation.Entry.GetVersion()
		reply.ProposalId = hex.EncodeToString(revocation.ProposalId)
		reply.Joined = daemonDeviceRevokeItems(revocation.Joined)
		for _, keyId := range revocation.RevokedKeyIds {
			reply.RevokedKeyIds = append(reply.RevokedKeyIds, hex.EncodeToString(keyId))
		}
		reply.Pending, reply.StillSignedIn = revocation.Pending, revocation.StillSignedIn
		reply.VaultRead = revocation.VaultRead
		if kept := revocation.Kept; kept != nil {
			reply.Kept = &DaemonDeviceRevokeKept{Memory: kept.Memory, Config: kept.Config, Saving: kept.Saving, SetAgain: slices.Clone(kept.SetAgain)}
		}
	}
	switch refusal := daemonDeviceRefusal(err); {
	case refusal != nil:
		reply.Refusal = refusal
	case errors.Is(err, ErrSidecarActPending):
		reply.Pending = true
	case err != nil:
		return nil, err
	}
	return reply, nil
}

// What CosignRevokeProposal did as devices.cosign's reply carries it, and devices.cosign.finish's.
func newDaemonDevicesCosignReply(entry *bridge.AuthPin, err error) (*DaemonDevicesCosignReply, error) {
	reply := &DaemonDevicesCosignReply{Position: entry.GetVersion()}
	switch refusal := daemonDeviceRefusal(err); {
	case refusal != nil:
		reply.Refusal = refusal
	case errors.Is(err, ErrSidecarRevokeProposalUnknown):
		reply.Unknown = true
	case errors.Is(err, ErrSidecarActPending):
		reply.Pending = true
	case err != nil:
		return nil, err
	}
	return reply, nil
}

// §7.9's proposal_id that a call names, and what the person was shown that it loses.
func daemonDevicesProposalId(call *DaemonCall) (proposalId []byte, loses []byte, err error) {
	params := &DaemonDevicesProposalParams{}
	if err := decodeDaemonDevicesParams(call, params); err != nil {
		return nil, nil, err
	}
	proposalId, idErr := hex.DecodeString(params.ProposalId)
	loses, losesErr := hex.DecodeString(params.Loses)
	if idErr != nil || losesErr != nil || len(proposalId) == 0 {
		return nil, nil, errDaemonDevicesParams
	}
	return proposalId, loses, nil
}

// The daemon's devices methods over daemon, whose presence prompt the signing ones run; the daemon's composition
// registers them with RegisterMethod.
func DaemonDevicesMethods(daemon *Daemon) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodDevicesList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonDevicesListParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				devices, err := call.Sidecar.Devices()
				if err != nil {
					return nil, err
				}
				reply := &DaemonDevicesListReply{Devices: daemonDevicesOf(devices)}
				// the list stands without it
				reply.Saving, _ = call.Sidecar.DeviceRevokesSaving()
				reply.NotKept, _ = call.Sidecar.DeviceRevokesNotKept()
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodDevicesWaiting,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonDevicesListParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				devices, err := call.Sidecar.WaitingDevices(ctx)
				if err != nil {
					return nil, err
				}
				return &DaemonDevicesWaitingReply{Devices: devices}, nil
			},
		},
		{
			Name:    DaemonMethodDevicesRefuse,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonDevicesRefuseParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				err := call.Sidecar.RefuseWaitingDevice(ctx, params.SidecarId, SidecarActConfirmed)
				var refusal *SidecarRefuseError
				if errors.As(err, &refusal) {
					return &DaemonDevicesRefuseReply{Refusal: &DaemonDeviceRefusal{Code: refusal.Code}}, nil
				}
				if err != nil {
					return nil, err
				}
				return &DaemonDevicesRefuseReply{}, nil
			},
		},
		{
			Name:    DaemonMethodDevicesPreview,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonDevicesPreviewParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				plan, err := daemonDevicesPreview(ctx, call.Sidecar, params)
				if refusal := daemonDeviceRefusal(err); refusal != nil {
					return &DaemonDevicesPreviewReply{Refusal: refusal}, nil
				}
				if err != nil {
					return nil, err
				}
				return &DaemonDevicesPreviewReply{Plan: NewDaemonDeviceRevokePlan(plan)}, nil
			},
		},
		{
			Name:    DaemonMethodDevicesKeep,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonDevicesKeepParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				keep, err := call.Sidecar.DeviceRevokeKeep(ctx, params.PlanId)
				if err != nil {
					return nil, err
				}
				reply := &DaemonDevicesKeepReply{}
				if keep != nil {
					reply.MemoryMs, reply.ConfigMs = keep.MemoryMillis, keep.ConfigMillis
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodDevicesRevoke,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, choice, err := daemonDevicesRevokeArgs(call)
				if err != nil {
					return nil, err
				}
				// Confirm let only a confirmed control call here; the origin says so to the act, which checks it again
				return NewDaemonDevicesRevokeReply(call.Sidecar.RevokeDeviceChosen(ctx, params.PlanId, choice, SidecarActConfirmed, daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodDevicesRevokeBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, choice, err := daemonDevicesRevokeArgs(call)
				if err != nil {
					return nil, err
				}
				running := call.Sidecar
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindDevicesRevoke, "plan/"+params.PlanId.String(),
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						// held before it signs: the app's evidence over the act's bytes is the second call's
						return running.RevokeDeviceChosen(ctx, params.PlanId, choice, SidecarActConfirmed, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodDevicesRevokeFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonPresenceFinishParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				step, err := daemon.heldActs().next(ctx, call, daemonPresenceKindDevicesRevoke, params.ActId, params.Evidence, false)
				if err != nil {
					return nil, err
				}
				if step.hold != nil {
					return nil, errDaemonPresenceHeldTwice
				}
				revocation, _ := step.result.(*DeviceRevocation)
				return NewDaemonDevicesRevokeReply(revocation, step.err)
			},
		},
		{
			Name:    DaemonMethodDevicesProposal,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				proposalId, _, err := daemonDevicesProposalId(call)
				if err != nil {
					return nil, err
				}
				proposal, err := call.Sidecar.PreviewRevokeProposal(proposalId)
				if errors.Is(err, ErrSidecarRevokeProposalUnknown) {
					return &DaemonDevicesProposalReply{Unknown: true}, nil
				}
				if err != nil {
					return nil, err
				}
				signers := make([]string, 0, len(proposal.Signers))
				for _, signer := range proposal.Signers {
					signers = append(signers, hex.EncodeToString(signer))
				}
				return &DaemonDevicesProposalReply{Proposal: &DaemonDeviceRevokeProposal{
					ProposalId:  hex.EncodeToString(proposal.ProposalId),
					SidecarId:   proposal.SidecarId,
					Name:        proposal.Name,
					MemberId:    proposal.MemberId,
					Reason:      proposal.Reason,
					SinceN:      proposal.SinceN,
					SinceTimeMs: daemonDevicesMs(proposal.SinceTime),
					Items:       daemonDeviceRevokeItems(proposal.Items),
					ProposedAt:  proposal.ProposedAt,
					NotAfterMs:  daemonDevicesMs(proposal.NotAfter),
					Signers:     signers,
					Signatures:  proposal.Signatures,
					Suspended:   proposal.Suspended,
					Presence:    proposal.Presence,
					Loses:       daemonDeviceRevokeLoses(proposal.Loses),
				}}, nil
			},
		},
		{
			Name:    DaemonMethodDevicesCosign,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				proposalId, loses, err := daemonDevicesProposalId(call)
				if err != nil {
					return nil, err
				}
				return newDaemonDevicesCosignReply(call.Sidecar.CosignRevokeProposalLosing(ctx, proposalId, loses, SidecarActConfirmed, daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodDevicesCosignBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				proposalId, loses, err := daemonDevicesProposalId(call)
				if err != nil {
					return nil, err
				}
				running := call.Sidecar
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindDevicesCosign, "proposal/"+hex.EncodeToString(proposalId),
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						return running.CosignRevokeProposalLosing(ctx, proposalId, loses, SidecarActConfirmed, act.check())
					})
				if err != nil {
					return nil, err
				}
				// a proposal that is not open refuses before anything is built: ErrSidecarRevokeProposalUnknown, the rpc's
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodDevicesCosignFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonPresenceFinishParams{}
				if err := decodeDaemonDevicesParams(call, params); err != nil {
					return nil, err
				}
				step, err := daemon.heldActs().next(ctx, call, daemonPresenceKindDevicesCosign, params.ActId, params.Evidence, false)
				if err != nil {
					return nil, err
				}
				if step.hold != nil {
					return nil, errDaemonPresenceHeldTwice
				}
				entry, _ := step.result.(*bridge.AuthPin)
				return newDaemonDevicesCosignReply(entry, step.err)
			},
		},
	}
}
