//go:build !ios_extension

// A device's own half of a share another network gave (§8.11, §17.9; decision 1438; I-2, I-8): the grant that lets this
// device reach the sharing network, which its own network's admin approves. The accept makes no device of the network able
// to use the share; each asks for itself here. The grant reaches the sharing network alone, whose hosts serve only what
// that network's admin turned on, and it lets nobody of the other network in.
//
// The record share/use/<share_id hex> keeps the grant's action between the calls a waiting approval takes, as an
// activation's does.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	bridgeFileShareUsePrefix = "share/use/"
	// what the accepting device keeps of a share it took: its targets, as the look showed them
	bridgeFileShareTakenPrefix = "share/taken/"
)

// share/use/<share_id hex>.
type bridgeShareUseRecord struct {
	Version int `json:"version"`
	ShareId Id  `json:"share_id"`
	bridgeShareGrantAsk
}

// share/taken/<share_id hex>.
type bridgeShareTakenRecord struct {
	Version            int    `json:"version"`
	ShareId            Id     `json:"share_id"`
	SharingNetworkName string `json:"sharing_network_name,omitempty"`
	// deterministic BridgeShareTargets
	Targets []byte `json:"targets"`
	// The share as it was accepted, which a renewal holds the server's row to (bridge_share_renew.go).
	SharingNetworkId   Id     `json:"sharing_network_id"`
	TargetTableSha256  []byte `json:"target_table_sha256"`
	TargetTableVersion uint64 `json:"target_table_version"`
	AliasTableSha256   []byte `json:"alias_table_sha256"`
	AliasTableVersion  uint64 `json:"alias_table_version"`
}

// Where the record of one share this device uses is kept.
func bridgeShareUseRecordName(shareId Id) string {
	return bridgeFileShareUsePrefix + hex.EncodeToString(shareId.Bytes())
}

// Where the record of one share this device took is kept.
func bridgeShareTakenRecordName(shareId Id) string {
	return bridgeFileShareTakenPrefix + hex.EncodeToString(shareId.Bytes())
}

// Keeps what the look showed of a share this device takes, and the completion accept it answers with, of version.
func (self *BridgeFiler) saveTakenShare(shareId Id, look *BridgeShareLook, accept []byte, version uint64) error {
	targets, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.BridgeShareTargets{Targets: look.Targets})
	if err != nil {
		return err
	}
	return self.saveRecord(bridgeShareTakenRecordName(shareId), &bridgeShareTakenRecord{
		Version: bridgeFileRecordVersion, ShareId: shareId, SharingNetworkName: look.SharingNetworkName, Targets: targets,
		SharingNetworkId: look.SharingNetworkId, TargetTableSha256: look.TargetTableSha256, TargetTableVersion: look.TargetTableVersion,
		AliasTableSha256: BridgeShareTableSha256(accept), AliasTableVersion: version,
	})
}

// Asks that this device may use a share its network took (the file's comment): a person's confirmed command, whose grant an
// admin of this network approves. lifetime is the grant's, 0 for its rule's default. The zero filing where this device
// reaches the sharing network already.
func (self *BridgeFiler) UseShare(ctx context.Context, origin *BridgeFileOrigin, shareId Id, lifetime time.Duration) (*BridgeFiling, error) {
	if err := bridgeFileCheckOrigin(origin); err != nil {
		return nil, err
	}
	if origin.Act != SidecarActConfirmed {
		return nil, fmt.Errorf("%w: a share is a person's confirmed command", ErrBridgeFileRefused)
	}
	if err := self.shareStorageThere(ctx); err != nil {
		return nil, err
	}
	grants := self.args.Grants
	if grants == nil {
		return nil, fmt.Errorf("%w: this device files no grant", ErrBridgeFileRefused)
	}
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	held := bridgeShareAliasesHeld(view.ledger, shareId)
	if shareId == (Id{}) || len(held) == 0 {
		return nil, fmt.Errorf("%w: this network took no such share", ErrBridgeFileRefused)
	}
	sharingNetworkId := Id{}
	prefixes := []string{}
	for _, alias := range held {
		if _, gone := BridgeShareHolderRemoved(view.state, alias.Signer); gone {
			return nil, fmt.Errorf("%w: the device that took the share is no admin's any more: take it again", ErrBridgeFileRefused)
		}
		networkId, err := IdFromBytes(alias.Body.GetSharingNetworkId())
		if err != nil || sharingNetworkId != (Id{}) && sharingNetworkId != networkId {
			return nil, fmt.Errorf("%w: the share names no one network", ErrBridgeFileRefused)
		}
		sharingNetworkId = networkId
		if prefix, err := bridgePrefixOf(alias.Body.GetAliasPrefix()); err == nil {
			prefixes = append(prefixes, "ip:"+prefix.String())
		}
	}
	slices.Sort(prefixes)
	if state := grants.engine.State(); state != nil && state.Reach(AclSubject{Kind: AclSubjectSidecar, Id: view.self},
		AclSubject{Kind: AclSubjectRemote, Id: sharingNetworkId}, self.clock.Now()).Allowed {
		return &BridgeFiling{}, nil
	}
	record := &bridgeShareUseRecord{}
	if found, err := self.loadRecord(bridgeShareUseRecordName(shareId), record); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, err)
	} else if !found || record.ShareId != shareId {
		record = &bridgeShareUseRecord{Version: bridgeFileRecordVersion, ShareId: shareId}
	}
	grantId, approvalId, err := self.fileShareGrant(ctx, origin, &record.bridgeShareGrantAsk, &AclGrantRequest{
		Subject: view.self, GrantDst: []string{"network:" + hex.EncodeToString(sharingNetworkId.Bytes())}, GrantAllow: []string{"dial"},
		Detail:         &protocol.CanonicalActionDetail{GrantDst: slices.Compact(prefixes)},
		ShareNetworkId: sharingNetworkId,
	}, lifetime, func() error { return self.saveRecord(bridgeShareUseRecordName(shareId), record) })
	if err != nil {
		return nil, err
	}
	self.stateSharesNow(ctx)
	return &BridgeFiling{GrantId: bytes.Clone(grantId), ApprovalId: approvalId}, nil
}
