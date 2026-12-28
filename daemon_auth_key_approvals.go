//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The statement that lets an auth key's devices in without a question, for a remote-mode app and ur (identity_preapproval.go;
// DESIGN §7.8, §7.9). Whoever shows the key makes its two seeds and joins its bundle: what goes to the daemon is their
// public halves, and what comes back is ids, so neither way carries a secret.
//
//	admin.auth_keys.pre_approve.check             whether this device could sign one. Signs nothing
//	admin.auth_keys.pre_approve                   signs it, after the person's yes at the terminal: ur's
//	admin.auth_keys.pre_approve.begin, .finish    the same by §5.8's two calls (daemon_approvals.go), after the yes in the
//	                                              app
//
// After the yes the person's approval key signs too, or a computer without one is unlocked, before anything is signed
// (SignPreApproval; owner decision 1611). An unlock that wasn't given is a refusal of the reply, DaemonRecoveryUnlockPrefix
// and the reason.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"time"
)

const (
	DaemonMethodAuthKeyApproveCheck  = "admin.auth_keys.pre_approve.check"
	DaemonMethodAuthKeyApprove       = "admin.auth_keys.pre_approve"
	DaemonMethodAuthKeyApproveBegin  = "admin.auth_keys.pre_approve.begin"
	DaemonMethodAuthKeyApproveFinish = "admin.auth_keys.pre_approve.finish"

	daemonPresenceKindAuthKeyApprove = "admin.auth_keys.pre_approve"
)

// Why this device signs none now (DaemonAuthKeyApproveCheckReply.Reason).
const (
	// the network's storage is on this device alone, which no other device joins
	AuthKeyApproveNoStorage = "no_storage"
	// the person's role, or who owns the tags, doesn't let it
	AuthKeyApproveRole = "role"
	// no verified log runs here now
	AuthKeyApproveUnavailable = "unavailable"
)

// admin.auth_keys.pre_approve.check's params: no tags for the reasons that hold whatever the key's are.
type DaemonAuthKeyApproveCheckParams struct {
	Network string `json:"network,omitempty"`
	TagIds  []Id   `json:"tag_ids,omitempty"`
}

// admin.auth_keys.pre_approve.check's reply: nothing where this device could sign.
type DaemonAuthKeyApproveCheckReply struct {
	Reason string `json:"reason,omitempty"`
	// the core's words
	Message string `json:"message,omitempty"`
}

// A key's statement (PreApprovalStatement).
type DaemonAuthKeyApproveParams struct {
	Network          string `json:"network,omitempty"`
	SigningPublicKey []byte `json:"signing_public_key"`
	ReaderPublicKey  []byte `json:"reader_public_key"`
	TagIds           []Id   `json:"tag_ids"`
	MaxUses          int    `json:"max_uses"`
	NotAfterMs       int64  `json:"not_after_ms"`
}

// What the key's bundle takes from the statement that landed (PreApprovalSigned), its hashes in hex.
type DaemonAuthKeyApproveReply struct {
	DelegationId    string `json:"delegation_id,omitempty"`
	GenesisSha256   string `json:"genesis_sha256,omitempty"`
	HeadVersion     uint64 `json:"head_version,omitempty"`
	HeadChain       string `json:"head_chain,omitempty"`
	HolderSidecarId *Id    `json:"holder_sidecar_id,omitempty"`
	// The unlock wasn't given or the presence check failed: nothing was signed.
	Refusal *DaemonDeviceRefusal `json:"refusal,omitempty"`
}

// The pre-approval that these parameters ask for, which needs at least one tag and an end time.
func (self *DaemonAuthKeyApproveParams) statement() (*PreApprovalStatement, error) {
	if len(self.TagIds) == 0 || self.NotAfterMs <= 0 {
		return nil, errDaemonAuthKeyParams
	}
	return &PreApprovalStatement{
		SigningPublicKey: self.SigningPublicKey, ReaderPublicKey: self.ReaderPublicKey, TagIds: self.TagIds, MaxUses: self.MaxUses, NotAfter: time.UnixMilli(self.NotAfterMs),
	}, nil
}

// The daemon's answer for a signed pre-approval: a refusal where the person's presence was not given, else the statement's ids.
func newDaemonAuthKeyApproveReply(signed *PreApprovalSigned, err error) (*DaemonAuthKeyApproveReply, error) {
	if refusal := daemonPresenceRefusal(err); refusal != nil {
		return &DaemonAuthKeyApproveReply{Refusal: refusal}, nil
	}
	if err != nil {
		return nil, err
	}
	if signed == nil {
		return nil, ErrSidecarActState
	}
	reply := &DaemonAuthKeyApproveReply{
		DelegationId: hex.EncodeToString(signed.DelegationId), GenesisSha256: hex.EncodeToString(signed.GenesisSha256),
		HeadVersion: signed.HeadVersion, HeadChain: hex.EncodeToString(signed.HeadChain),
	}
	if len(signed.HolderSidecarId) != 0 {
		holderId, err := IdFromBytes(signed.HolderSidecarId)
		if err != nil {
			return nil, err
		}
		reply.HolderSidecarId = &holderId
	}
	return reply, nil
}

// What the reply says, for the key's bundle.
func (self *DaemonAuthKeyApproveReply) Signed() (*PreApprovalSigned, error) {
	signed := &PreApprovalSigned{HeadVersion: self.HeadVersion}
	for _, field := range []struct {
		text  string
		bytes *[]byte
	}{{text: self.DelegationId, bytes: &signed.DelegationId}, {text: self.GenesisSha256, bytes: &signed.GenesisSha256}, {text: self.HeadChain, bytes: &signed.HeadChain}} {
		decoded, err := hex.DecodeString(field.text)
		if err != nil || len(decoded) == 0 {
			return nil, ErrSidecarActState
		}
		*field.bytes = decoded
	}
	if self.HolderSidecarId != nil {
		signed.HolderSidecarId = self.HolderSidecarId.Bytes()
	}
	return signed, nil
}

// The methods, each on its call's network's Sidecar.
func DaemonAuthKeyApproveMethods(daemon *Daemon) []*DaemonMethod {
	statementOf := func(call *DaemonCall) (*PreApprovalStatement, error) {
		params := &DaemonAuthKeyApproveParams{}
		if err := decodeDaemonPresenceParams(call, params); err != nil {
			return nil, err
		}
		return params.statement()
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodAuthKeyApproveCheck,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAuthKeyApproveCheckParams{}
				if err := decodeDaemonPresenceParams(call, params); err != nil {
					return nil, err
				}
				reply := &DaemonAuthKeyApproveCheckReply{}
				err := call.Sidecar.PreApprovalRefusal(params.TagIds)
				switch {
				case err == nil:
					return reply, nil
				case errors.Is(err, ErrPreApprovalStorage):
					reply.Reason = AuthKeyApproveNoStorage
				case !errors.Is(err, ErrPreApprovalRefused):
					reply.Reason = AuthKeyApproveUnavailable
				case len(params.TagIds) == 0:
					// of a key without a tag alone
					return reply, nil
				default:
					reply.Reason = AuthKeyApproveRole
				}
				reply.Message = err.Error()
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodAuthKeyApprove,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				statement, err := statementOf(call)
				if err != nil {
					return nil, err
				}
				// it waits until this device read the statement back from the log
				defer pauseRequest(ctx)()
				return newDaemonAuthKeyApproveReply(call.Sidecar.SignPreApproval(call.WithDeviceUnlock(ctx, ctx), statement, SidecarActConfirmed, daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodAuthKeyApproveBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				statement, err := statementOf(call)
				if err != nil {
					return nil, err
				}
				// the run's own context outlives the call, and the unlock's prompt must not
				running, callCtx := call.Sidecar, ctx
				// a device without an approval key has the whole act in this call
				defer pauseRequest(ctx)()
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindAuthKeyApprove, "auth_key/"+hex.EncodeToString(statement.SigningPublicKey),
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						return running.SignPreApproval(call.WithDeviceUnlock(ctx, callCtx), statement, SidecarActConfirmed, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodAuthKeyApproveFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonPresenceFinishParams{}
				if err := decodeDaemonPresenceParams(call, params); err != nil {
					return nil, err
				}
				defer pauseRequest(ctx)()
				step, err := daemon.heldActs().next(ctx, call, daemonPresenceKindAuthKeyApprove, params.ActId, params.Evidence, false)
				if err != nil {
					return nil, err
				}
				if step.hold != nil {
					return nil, errDaemonPresenceHeldTwice
				}
				signed, _ := step.result.(*PreApprovalSigned)
				return newDaemonAuthKeyApproveReply(signed, step.err)
			},
		},
	}
}
