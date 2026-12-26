// Whether this sidecar reads a repo, judged at the time of each read on the client's own verified config state (§8.19;
// R-ACL-11, D-MCP-18). An EvsShare or a RepoGrant ends at its expires with no device online to file anything, and at
// the entry that takes it back, and what was fetched or receipted before stays on this device's disk. So a read is
// never taken from an earlier one:
//
//	owner-bound  a vault's, a mailbox's, a secret's or an agent repo's object asks the receipt gate before it is
//	             decrypted (evs_receipt_gate.go), and the gate asks here first, so a receipt that already stands for
//	             that object that day opens nothing once the right to read has ended
//	cached       a file or a listing this device's cache answers while the store's holder is away
//	             (evs_read_offline.go, evs_list_offline.go) asks here for a repo of any kind, since no gate of evs's
//	             stands before it
//
// A repo's own devices, and whoever still reads it by another right, read on: the rights are EvsAccess's, all of them
// together. An expiry is allowed the clocks' skew, as every check of an AclEngine allows it, and evs's own gate holds
// the scope to server time (D-ACL-21).
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// The installed state does not let this sidecar read the repo at the read's time: a share past its expires, a revoked
// or suspended reader, a repo deleted or held by no row. Nothing was deposited.
var ErrAclShareReadRefused = errors.New("acl: the read is refused")

// How long past an expiry a client still allows, its clock against the gates' server time (§8.6):
// AclEngineSettings.ClockSkew's default.
const aclClockSkew = 60 * time.Second

// One read's admission at the reader.
type AclShareRead struct {
	// Whether this sidecar reads the repo at the read's time.
	Allowed bool
	// Whether that read must land a read receipt before anything is decrypted: an owner-bound repo this sidecar reads
	// and does not write.
	RequiresReceipt bool
	// What gave the read, an EvsShare with the position of the entry that carried it among them, or why there is none.
	AclDecision
}

// A subject's read of a repo at a time that already allows for the clocks' skew: AclEngine.ReadRequiresReceipt's
// answer and the client's.
func (self *AclState) shareRead(subject AclSubject, repoId Id, at time.Time) AclShareRead {
	access := self.EvsAccess(subject, repoId, AclTokenAudienceEvs, at)
	if !access.Rights.Has(AclEvsRead) {
		// a deposit alone reads nothing; with no rights the access says why
		decision := access.AclDecision
		if access.Rights != 0 || decision.Reason == 0 {
			decision = aclDeny(AclReasonNoGrant)
		}
		return AclShareRead{AclDecision: decision}
	}
	repo := self.Repo(repoId)
	return AclShareRead{
		Allowed:         true,
		RequiresReceipt: repo != nil && aclRepoKindOwnerBound(repo.GetKind()) && !access.Rights.Has(AclEvsWrite),
		AclDecision:     access.AclDecision,
	}
}

// A sidecar's read of an owner-bound repo now, on the client's verified config state, and never at a time before that
// state's own, which api gave its newest entry: an admission that entry carried stands from then on, and a clock set
// back brings no ended share back. A view with no acl part, which only a stand-in for that state is, answers by its
// writers and by its readers at now.
func (self *EvsClient) shareRead(view GkmAuthView, repoId Id, sidecarId Id) (AclShareRead, error) {
	at := clockOrReal(self.clock).Now().Add(-aclClockSkew)
	if config, ok := view.(interface{ TimeMs() int64 }); ok {
		if stateTime := time.UnixMilli(config.TimeMs()); at.Before(stateTime) {
			at = stateTime
		}
	}
	if config, ok := view.(interface{ Acl() (*AclState, error) }); ok {
		state, err := config.Acl()
		if err != nil {
			return AclShareRead{}, fmt.Errorf("%w: %w", ErrEvsNoConfig, err)
		}
		return state.shareRead(AclSidecarSubject(sidecarId), repoId, at), nil
	}
	switch {
	case slices.Contains(view.RepoWriters(repoId), sidecarId):
		return AclShareRead{Allowed: true}, nil
	case slices.Contains(view.RepoReadersAt(repoId, at), sidecarId):
		return AclShareRead{Allowed: true, RequiresReceipt: true}, nil
	}
	return AclShareRead{AclDecision: aclDeny(AclReasonNoGrant)}, nil
}

// Refuses an answer from this device's cache, with ErrAclShareReadRefused, for a repo of any kind that this sidecar
// reads no more: see the file header's cached row. The holder judges every other read, so a view with no acl part,
// which holds no grant to judge by, adds nothing to what the holder allowed.
func (self *EvsRepo) checkCachedRead() error {
	view, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	if _, ok := view.(interface{ Acl() (*AclState, error) }); !ok {
		return nil
	}
	if view.Repo(self.repoId) == nil {
		return fmt.Errorf("%w: a repo the state does not hold", ErrEvsNoConfig)
	}
	identity := self.client.args.Identity()
	if identity == nil {
		return fmt.Errorf("%w: %w", ErrEvsNoConfig, ErrSidecarNoIdentity)
	}
	read, err := self.client.shareRead(view, self.repoId, identity.SidecarId)
	if err != nil {
		return err
	}
	if !read.Allowed {
		return fmt.Errorf("%w: %s", ErrAclShareReadRefused, read.Reason)
	}
	return nil
}
