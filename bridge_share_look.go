//go:build !ios_extension

// A look at another network's invite before the yes (§17.9; decision 1438; I-2, I-8, I-13): what AcceptInvite will take,
// read with the code and claimed by nobody.
//
// The server answers the inviting network and the sealed targets for the code's hash. K is derived from the code and that
// network's id, so targets that open are that network's own: a server that names another network, or swaps the table,
// answers nothing that opens. The look's digest covers the network, the table's hash and its version, and AcceptInvite
// holds the invite, and then the claim, to the digest the person said yes to.
//
// The other network's name is the server's word and the other side's choice: a caller draws it as text beside the id.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The domain of a look's digest. A format value.
const bridgeShareLookDigestDomain = "urnetwork-sidecar-v1/bridge-share-look"

// An invite as its code shows it to the network it is for.
type BridgeShareLook struct {
	SharingNetworkId   Id
	SharingNetworkName string
	Targets            []*bridge.BridgeShareTarget
	// The sharing network's devices whose word on the share counts here, as its sealed table names them.
	Vouchers           []*bridge.BridgeShareVoucher
	TargetTableSha256  []byte
	TargetTableVersion uint64
	// When the code stops working.
	ExpireTime time.Time
	// Why this network has no room for the targets now, nil where it has. Nothing was told to the inviting network.
	Refusal *BridgeShareRefusal
	// What AcceptInvite takes back: the invite the person said yes to.
	Digest []byte
}

// The invite as its code shows it (the file's comment). A person's confirmed command by an admin's device, as the accept
// is.
func (self *BridgeFiler) LookInvite(ctx context.Context, origin *BridgeFileOrigin, code []byte) (*BridgeShareLook, error) {
	acts, err := self.shareActs(ctx, origin)
	if err != nil {
		return nil, err
	}
	look, _, err := self.lookInvite(ctx, acts, code)
	return look, err
}

// The look, and the seal that opened it.
func (self *BridgeFiler) lookInvite(ctx context.Context, acts *bridgeShareActs, code []byte) (*BridgeShareLook, *BridgeShareSeal, error) {
	if len(code) != bridgeShareCodeByteCount {
		return nil, nil, fmt.Errorf("%w: a code of %d bytes", ErrBridgeFileRefused, len(code))
	}
	codeHash := sha256.Sum256(code)
	invite, err := acts.api.LookBridgeShare(ctx, codeHash[:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: the invite was not read: %w", ErrBridgeFileRefused, err)
	}
	if invite == nil || invite.SharingNetworkId == (Id{}) {
		return nil, nil, fmt.Errorf("%w: the invite is no other network's", ErrBridgeFileRefused)
	}
	if invite.SharingNetworkId == acts.view.state.NetworkId() {
		return nil, nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, ErrBridgeShareOwnInvite)
	}
	seal, err := NewBridgeShareSeal(code, invite.SharingNetworkId, acts.settings.Seal)
	if err != nil {
		return nil, nil, err
	}
	targets := &bridge.BridgeShareTargets{}
	if err := openBridgeShareTargets(seal, invite.TargetTable, invite.TargetTableVersion, targets, self.settings.Ledger); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	if err := bridge.CheckShareVouchers(targets.GetVouchers(), nil); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	look := &BridgeShareLook{
		SharingNetworkId: invite.SharingNetworkId, SharingNetworkName: invite.SharingNetworkName, Targets: targets.GetTargets(), Vouchers: targets.GetVouchers(),
		TargetTableSha256: BridgeShareTableSha256(invite.TargetTable), TargetTableVersion: invite.TargetTableVersion, ExpireTime: invite.ExpireTime,
	}
	look.Digest = bridgeShareLookDigest(look)
	if _, err := BridgeSharePreflight(acts.view.ledger, targets); err != nil && !errors.As(err, &look.Refusal) {
		return nil, nil, fmt.Errorf("%w: %w", ErrBridgeFileRefused, err)
	}
	return look, seal, nil
}

// SHA-256 over the domain, a 0x00, the sharing network's id, the target table's hash and its version as a u64be: fields
// of one length each.
func bridgeShareLookDigest(look *BridgeShareLook) []byte {
	hash := sha256.New()
	hash.Write([]byte(bridgeShareLookDigestDomain))
	hash.Write([]byte{0x00})
	hash.Write(look.SharingNetworkId.Bytes())
	hash.Write(look.TargetTableSha256)
	var version [8]byte
	binary.BigEndian.PutUint64(version[:], look.TargetTableVersion)
	hash.Write(version[:])
	return hash.Sum(nil)
}
