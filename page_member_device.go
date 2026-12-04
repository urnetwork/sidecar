//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
)

// PageDeviceAdmission checks the enrolled identity against this network's verified
// rows. A durable browser needs consent. A burner proves its separate share elsewhere.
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

// Opens the browser's replica with the same confirmed config writer as a native
// host. The staged page host selects this only on the full member leg.
func (self *Sidecar) OpenFullPageMemberReplica(ctx context.Context) (*MemberReplica, error) {
	return self.openMemberReplicaWithPageWriter(ctx, true, true)
}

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
	if err := sidecarAuthorityHold(self.running.authority()); err != nil {
		return err
	}
	state := config.State()
	identity := self.activeIdentity()
	if state == nil || identity == nil {
		return ErrSidecarActNoAuthority
	}
	row := state.SidecarRow(identity.SidecarId)
	if row == nil || row.GetCapabilities() != 0 {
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

type pageMemberConfigRef struct {
	replica *MemberReplica
}

func (self *pageMemberConfigRef) reader() (*EvsConfigHeadReader, error) {
	if err := self.replica.pageMemberStanding(); err != nil {
		return nil, err
	}
	return self.replica.headReader(nil)
}

func (self *pageMemberConfigRef) CurrentConfigHeadTip(ctx context.Context) (*ConfigHeadTip, error) {
	reader, err := self.reader()
	if err != nil {
		return nil, err
	}
	return reader.CurrentConfigHeadTip(ctx)
}

func (self *pageMemberConfigRef) CurrentConfigHead(ctx context.Context) (*ConfigHead, uint64, [sha256.Size]byte, error) {
	tip, err := self.CurrentConfigHeadTip(ctx)
	if err != nil {
		return nil, 0, [sha256.Size]byte{}, err
	}
	return tip.Head, tip.Version, tip.Chain, nil
}

func (self *pageMemberConfigRef) PrepareConfigHead(ctx context.Context, head *ConfigHead, version uint64) (*ConfigHeadPush, error) {
	reader, err := self.reader()
	if err != nil {
		return nil, err
	}
	return reader.ConfirmedAclConfigRef().PrepareConfigHead(ctx, head, version)
}

func (self *pageMemberConfigRef) CommitConfigHead(ctx context.Context, push *ConfigHeadPush) error {
	reader, err := self.reader()
	if err != nil {
		return err
	}
	return reader.ConfirmedAclConfigRef().CommitConfigHead(ctx, push)
}

func (self *pageMemberConfigRef) ConfigHeadPushes(ctx context.Context, after uint64, through uint64) ([][]byte, error) {
	reader, err := self.reader()
	if err != nil {
		return nil, err
	}
	return reader.ConfirmedAclConfigRef().ConfigHeadPushes(ctx, after, through)
}
