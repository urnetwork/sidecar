//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
)

// The enrolled browser's own admission row on this network's verified rows: active, untagged, unparked, of the
// browser's kind and under its identity key, or nil. A durable browser needs consent. A burner proves its separate
// share elsewhere.
func PageDeviceAdmission(state *ConfigState, identity *SidecarIdentity, ephemeral bool) *AclSidecar {
	if state == nil || identity == nil || state.NetworkId() != identity.NetworkId {
		return nil
	}
	own := state.Sidecar(identity.SidecarId)
	if own == nil || own.Row == nil || own.MemberId == (Id{}) || len(own.TagIds) != 0 ||
		own.Ephemeral != ephemeral || own.Row.GetRevokedAt() != 0 || own.Row.GetParkedAt() != 0 ||
		state.Suspended(identity.SidecarId) || !bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) {
		return nil
	}
	if !ephemeral {
		acl, err := state.Acl()
		if err != nil || !acl.ConsentedFor(identity.SidecarId, own.MemberId) {
			return nil
		}
	}
	return own
}

// PageDeviceAdmission of a page that is a full device of its member, nil for every other: a page that only reads, a
// burner, and an admission with any bit but a browser's own mark. What a page does as its member's device asks this.
func pageMemberAdmission(state *ConfigState, identity *SidecarIdentity) *AclSidecar {
	own := PageDeviceAdmission(state, identity, false)
	if own == nil || !PageMemberCapabilities(own.Row.GetCapabilities()) {
		return nil
	}
	return own
}

// Opens the browser's replica with the same confirmed config writer as a native
// host. The staged page host selects this only on the full member leg.
func (self *Sidecar) OpenFullPageMemberReplica(ctx context.Context) (*MemberReplica, error) {
	return self.openMemberReplicaWithPageWriter(ctx, true, true)
}

// The config head a full member page signs ACL config through, nil unless the replica was opened for the page's
// config writes.
func (self *MemberReplica) ConfirmedAclConfigRef() ConfigHeadRef {
	if self.pageConfigWrites {
		return &pageMemberConfigRef{replica: self}
	}
	return nil
}

// Authority to write follows the current signed admission, even if a browser
// restarts on the newer leg with an older read-only admission.
func (self *MemberReplica) pageMemberStanding() error {
	if !self.pageConfigWrites {
		return ErrSidecarApprovalNotEligible
	}
	config := self.Config()
	if config == nil || !self.running.Admitted() {
		return ErrSidecarActNoAuthority
	}
	if stop := sidecarAuthorityStop(self.running.authority()); stop != nil {
		return stop
	}
	state := config.State()
	identity := self.activeIdentity()
	if state == nil || identity == nil {
		return ErrSidecarActNoAuthority
	}
	row := state.SidecarRow(identity.SidecarId)
	if row == nil || !PageMemberCapabilities(row.GetCapabilities()) {
		return ErrSidecarApprovalNotEligible
	}
	own := PageDeviceAdmission(state, identity, false)
	if own == nil {
		return ErrSidecarActNoAuthority
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	if !acl.ConfigSigner(identity.SidecarId, own.MemberId) || !acl.ApprovalCapable(identity.SidecarId) {
		return ErrSidecarApprovalNotEligible
	}
	return nil
}

// A config head reference that rechecks the page's standing as a full member device before every read and write.
type pageMemberConfigRef struct {
	replica *MemberReplica
}

// The replica's head reader, once the page's current admission still makes it a config signer.
func (self *pageMemberConfigRef) reader() (*EvsConfigHeadReader, error) {
	if err := self.replica.pageMemberStanding(); err != nil {
		return nil, err
	}
	return self.replica.headReader(nil)
}

// Reads the verified tip after the standing check.
func (self *pageMemberConfigRef) CurrentConfigHeadTip(ctx context.Context) (*ConfigHeadTip, error) {
	reader, err := self.reader()
	if err != nil {
		return nil, err
	}
	return reader.CurrentConfigHeadTip(ctx)
}

// The current head with its version and chain hash, after the standing check.
func (self *pageMemberConfigRef) CurrentConfigHead(ctx context.Context) (*ConfigHead, uint64, [sha256.Size]byte, error) {
	tip, err := self.CurrentConfigHeadTip(ctx)
	if err != nil {
		return nil, 0, [sha256.Size]byte{}, err
	}
	return tip.Head, tip.Version, tip.Chain, nil
}

// Prepares the signed push of head at version, after the standing check.
func (self *pageMemberConfigRef) PrepareConfigHead(ctx context.Context, head *ConfigHead, version uint64) (*ConfigHeadPush, error) {
	reader, err := self.reader()
	if err != nil {
		return nil, err
	}
	return reader.ConfirmedAclConfigRef().PrepareConfigHead(ctx, head, version)
}

// Commits a prepared push, after the standing check.
func (self *pageMemberConfigRef) CommitConfigHead(ctx context.Context, push *ConfigHeadPush) error {
	reader, err := self.reader()
	if err != nil {
		return err
	}
	return reader.ConfirmedAclConfigRef().CommitConfigHead(ctx, push)
}

// The signed pushes past version after up to version through, after the standing check.
func (self *pageMemberConfigRef) ConfigHeadPushes(ctx context.Context, after uint64, through uint64) ([][]byte, error) {
	reader, err := self.reader()
	if err != nil {
		return nil, err
	}
	return reader.ConfirmedAclConfigRef().ConfigHeadPushes(ctx, after, through)
}
