//go:build !ios_extension && !sidecar_http && !js

// The wire of a member's recovery code over ur daemon (daemon_recovery.go): ur's own commands and an app that has no
// core of its own send the same. A new code is drawn where it is shown, in ur or in the app: the daemon is asked for what
// the code's genesis_sig signs, and gets the two public keys and that signature, never a word or a private key (§5.9). A
// code that brings a device back is typed there and its words cross the socket once, as a pass does, since the daemon
// signs with the keys they give and keeps none of it (§5.6). No reply carries a secret.

package sidecar

import (
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// What a new code's genesis_sig signs, and whose sidecar this is.
	DaemonMethodRecoveryAnchor = "keychain.recovery_anchor"
	// Signs the binding of a code by its public half, under the daemon's own presence prompt: ur in a terminal.
	DaemonMethodRecoveryBind = "keychain.recovery_bind"
	// The same in two calls for an app, which may hold the presence key the log asks for (daemon_approvals.go): the
	// first, with keychain.recovery_bind's params, builds the binding and answers its countersigned bytes; the second
	// takes DaemonPresenceFinishParams and answers keychain.recovery_bind's reply.
	DaemonMethodRecoveryBindBegin  = "keychain.recovery_bind.begin"
	DaemonMethodRecoveryBindFinish = "keychain.recovery_bind.finish"
	// Admits this device by its member's code.
	DaemonMethodRecoveryRecover = "recovery.recover"
)

// Before a PersonUnlockReason in a binding's refusal code: the person did not unlock this computer for the new code, or
// it has nothing to ask with. Nothing was signed.
const DaemonRecoveryUnlockPrefix = "unlock_"

// What every recovery call names. An app says whom it is signed in as, and the daemon refuses another member's
// (ErrSidecarOtherMember) before anything is asked, signed or read. ur in a terminal names nobody: its person is the one
// whose computer it is.
type DaemonRecoveryScope struct {
	Network          string `json:"network,omitempty"`
	ExpectedMemberId string `json:"expected_member_id,omitempty"`
}

// keychain.recovery_anchor's reply: public values.
type DaemonRecoveryAnchorReply struct {
	NetworkId     Id     `json:"network_id"`
	GenesisSha256 []byte `json:"genesis_sha256"`
	// The member whose sidecar this is, "" where it names nobody. An older ur's reply has none: it can't hold a call to
	// the member an app names, so an app goes no further with it.
	MemberId string `json:"member_id,omitempty"`
	// D-CORE-25: this device is an island's first and its member has no binding in the island's log, so the member's
	// existing code is offered before a new one is drawn (Sidecar.IslandRecoveryBindOffer).
	OfferIslandBind bool `json:"offer_island_bind,omitempty"`
}

// keychain.recovery_bind's params: a binding's public half.
type DaemonRecoveryBindParams struct {
	DaemonRecoveryScope
	SigningPublicKey []byte `json:"signing_public_key"`
	XwingPublicKey   []byte `json:"xwing_public_key"`
	GenesisSig       []byte `json:"genesis_sig"`
	Compromise       bool   `json:"compromise,omitempty"`
}

// One of the member's devices, as keychain.recovery_bind's reply lists them.
type DaemonRecoveryDevice struct {
	SidecarId Id     `json:"sidecar_id"`
	This      bool   `json:"this,omitempty"`
	State     string `json:"state"`
}

// keychain.recovery_bind's reply: ids and positions, never a secret.
type DaemonRecoveryBindReply struct {
	KeySha256         []byte                  `json:"key_sha256"`
	PreviousKeySha256 []byte                  `json:"previous_key_sha256,omitempty"`
	Position          uint64                  `json:"position,omitempty"`
	ProposalId        []byte                  `json:"proposal_id,omitempty"`
	Pending           bool                    `json:"pending,omitempty"`
	RewrapPending     bool                    `json:"rewrap_pending,omitempty"`
	Devices           []*DaemonRecoveryDevice `json:"devices,omitempty"`
	// Why nothing was bound, in the first call's codes: the presence check failed or was refused, or api refused the
	// statement; or, for ur's one call, DaemonRecoveryUnlockPrefix's. The rest is empty then.
	RefusalCode string `json:"refusal_code,omitempty"`
}

// The wire form of a recovery key rotation and where each device stands in it.
func newDaemonRecoveryBindReply(rotation *RecoveryRotation) *DaemonRecoveryBindReply {
	reply := &DaemonRecoveryBindReply{
		KeySha256:         rotation.KeySha256,
		PreviousKeySha256: rotation.PreviousKeySha256,
		ProposalId:        rotation.ProposalId,
		Pending:           rotation.Pending,
		RewrapPending:     rotation.RewrapPending,
	}
	if rotation.Entry != nil {
		reply.Position = rotation.Entry.GetVersion()
	}
	for _, device := range rotation.Devices {
		reply.Devices = append(reply.Devices, &DaemonRecoveryDevice{SidecarId: device.SidecarId, This: device.This, State: device.State})
	}
	return reply
}

// The rotation a reply tells of, for an app that reads both alike: no words, which the daemon never had. Its entry holds
// the position alone.
func (self *DaemonRecoveryBindReply) Rotation(compromise bool) *RecoveryRotation {
	rotation := &RecoveryRotation{
		KeySha256:         self.KeySha256,
		PreviousKeySha256: self.PreviousKeySha256,
		Compromise:        compromise && len(self.PreviousKeySha256) != 0,
		ProposalId:        self.ProposalId,
		Pending:           self.Pending,
		RewrapPending:     self.RewrapPending,
	}
	if self.Position != 0 {
		rotation.Entry = &bridge.AuthPin{Version: self.Position}
	}
	for _, device := range self.Devices {
		if device != nil {
			rotation.Devices = append(rotation.Devices, MemberDevice{SidecarId: device.SidecarId, This: device.This, State: device.State})
		}
	}
	return rotation
}

// recovery.recover's params: the words as typed, which a request may carry once and a reply never.
type DaemonRecoverParams struct {
	DaemonRecoveryScope
	Words []byte `json:"words"`
}

// Marks params that carry a secret.
func (self *DaemonRecoverParams) daemonSecret() {}

// One repo of the recovery's pass, as the reply lists it.
type DaemonRecoverRepo struct {
	RepoId     Id     `json:"repo_id"`
	Generation uint64 `json:"generation,omitempty"`
	Leaf       bool   `json:"leaf,omitempty"`
	SelfJoined bool   `json:"self_joined,omitempty"`
	Waiting    string `json:"waiting,omitempty"`
}

// recovery.recover's reply: ids, positions and times, never a secret.
type DaemonRecoverReply struct {
	Phase            string               `json:"phase"`
	MemberId         Id                   `json:"member_id"`
	StatementId      []byte               `json:"statement_id,omitempty"`
	Proposal         bool                 `json:"proposal,omitempty"`
	Position         uint64               `json:"position,omitempty"`
	ActivatesAfterMs int64                `json:"activates_after_ms,omitempty"`
	Alone            bool                 `json:"alone,omitempty"`
	NeedsSignature   bool                 `json:"needs_signature,omitempty"`
	AgainMs          int64                `json:"again_ms,omitempty"`
	Waiting          string               `json:"waiting,omitempty"`
	Repos            []*DaemonRecoverRepo `json:"repos,omitempty"`
	OfferRotate      bool                 `json:"offer_rotate,omitempty"`
	// Why the call stopped short, where it did: an anchor or a pass that could not run, or the failed anchor.
	Error string `json:"error,omitempty"`
}

// The reply of a recovery that stands somewhere, with what stopped this call short, nil for nothing.
func newDaemonRecoverReply(recovery *SidecarRecovery, stopped error) *DaemonRecoverReply {
	reply := &DaemonRecoverReply{
		Phase:       string(recovery.Phase),
		MemberId:    recovery.MemberId,
		StatementId: recovery.StatementId,
		Proposal:    recovery.Proposal,
		Alone:       recovery.Alone,
		Waiting:     recovery.Waiting,
		OfferRotate: recovery.OfferRotate,

		NeedsSignature: recovery.NeedsSignature,
	}
	if recovery.Entry != nil {
		reply.Position = recovery.Entry.GetVersion()
	}
	if !recovery.ActivatesAfter.IsZero() {
		reply.ActivatesAfterMs = recovery.ActivatesAfter.UnixMilli()
	}
	if !recovery.Again.IsZero() {
		reply.AgainMs = recovery.Again.UnixMilli()
	}
	for _, repo := range recovery.Repos {
		replyRepo := &DaemonRecoverRepo{RepoId: repo.RepoId, Generation: repo.Generation, Leaf: repo.Leaf, SelfJoined: repo.SelfJoined}
		if repo.Waiting != nil {
			replyRepo.Waiting = repo.Waiting.Error()
		}
		reply.Repos = append(reply.Repos, replyRepo)
	}
	if stopped != nil {
		reply.Error = stopped.Error()
	}
	return reply
}

// The recovery a reply tells of, for an app that reads both alike, without its repos. Its entry holds the position alone.
func (self *DaemonRecoverReply) Recovery() *SidecarRecovery {
	recovery := &SidecarRecovery{
		Phase:       SidecarRecoveryPhase(self.Phase),
		MemberId:    self.MemberId,
		StatementId: self.StatementId,
		Proposal:    self.Proposal,
		Alone:       self.Alone,
		Waiting:     self.Waiting,
		OfferRotate: self.OfferRotate,

		NeedsSignature: self.NeedsSignature,
	}
	if self.Position != 0 {
		recovery.Entry = &bridge.AuthPin{Version: self.Position}
	}
	if self.ActivatesAfterMs != 0 {
		recovery.ActivatesAfter = time.UnixMilli(self.ActivatesAfterMs)
	}
	if self.AgainMs != 0 {
		recovery.Again = time.UnixMilli(self.AgainMs)
	}
	return recovery
}
