//go:build !ios_extension

// Ending a share from either side, an open invite's withdrawal among it (§17.9; decision 1434; I-2). One act for every
// state: whoever ends a share means that nothing of it goes on, whatever it had reached.
//
//	X, the sharing network     the GrantRevoke of the share's grant, after which X's own hosts and api's gate refuse it at
//	                           once; the pin file out of the config head; the share's row at api, with the invite's code;
//	                           and this device's record of the invite, which holds K
//	Y, the accepting network   the GrantRevoke of every grant that lets one of Y's devices reach X, unless another share of
//	                           X's stands; the share's signer out of the config head, so no device of Y signs for it again;
//	                           the row at api, without which X's hosts serve nothing of the share; the aliases' releases,
//	                           which drain and then free their blocks; and the ShareKey where this device holds it
//
// Neither side waits for the other: each step is this network's own, or api's. Every step is tried though one before it
// failed, the strongest first, and each is done again harmlessly, so a share whose end was cut off is ended by the same
// call. It answers the steps that failed, joined, and nothing for a share that is over. While the device that holds this
// network's storage is offline, the end is api's and each host's, and the log follows (bridge_share_ending.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// What an end ended.
type BridgeShareEnded struct {
	ShareId Id `json:"share_id"`
	// Whether this network shared, and not took, the targets.
	Given bool `json:"given"`
	// How many grants of this network's were revoked, and aliases released.
	GrantCount int `json:"grant_count"`
	AliasCount int `json:"alias_count"`
	// It is over, and is written into this network's log by itself once the device that holds its storage is online
	// (bridge_share_ending.go).
	Waiting bool `json:"waiting,omitempty"`
}

// Ends the share, or withdraws its open invite (the file's comment). A person's confirmed command by an admin's device.
// ErrBridgeFileRefused for a share this network has no part in; ErrBridgeFileUncertain joined with what failed.
func (self *BridgeFiler) EndShare(ctx context.Context, origin *BridgeFileOrigin, shareId Id) (*BridgeShareEnded, error) {
	acts, err := self.shareActs(ctx, origin)
	if err != nil {
		return nil, err
	}
	if shareId == (Id{}) {
		return nil, fmt.Errorf("%w: no share to end", ErrBridgeFileRefused)
	}
	given, taken, err := self.shareSides(ctx, acts, shareId)
	if err != nil {
		return nil, err
	}
	if self.shareStorageThere(ctx) != nil {
		return self.endShareAway(ctx, origin, acts, shareId, given, taken)
	}
	ended, err := self.endShareSteps(ctx, origin, acts, shareId, given, taken)
	if err != nil && bridgeShareStorageGone(err) {
		// it went away meanwhile
		return self.endShareAway(ctx, origin, acts, shareId, given, taken)
	}
	return ended, err
}

// What of a share this network's log and config still hold.
type bridgeShareLeft struct {
	grantIds [][]byte
	paths    []string
	held     map[uint32]*BridgeLedgerAlias
	files    bool
}

// Whether the log and the config hold nothing of it.
func (self *bridgeShareLeft) none() bool {
	return len(self.grantIds) == 0 && !self.files && len(self.held) == 0
}

// What of the share is left to end in the log and the config.
func (self *BridgeFiler) shareLeft(acts *bridgeShareActs, shareId Id, given bool, taken bool) *bridgeShareLeft {
	left := &bridgeShareLeft{}
	if given {
		left.grantIds = append(left.grantIds, self.givenGrants(acts, shareId)...)
		left.paths = append(left.paths, ConfigHeadBridgeShareGrantPath(shareId))
	}
	if taken {
		left.grantIds = append(left.grantIds, self.takenGrants(acts, shareId)...)
		left.paths = append(left.paths, ConfigHeadBridgeSharePath(shareId))
		left.held = bridgeShareAliasesHeld(acts.view.ledger, shareId)
	}
	for _, path := range left.paths {
		left.files = left.files || acts.view.head != nil && acts.view.head.File(path) != nil
	}
	return left
}

// The steps of an end, each tried though one before it failed (the file's comment).
func (self *BridgeFiler) endShareSteps(ctx context.Context, origin *BridgeFileOrigin, acts *bridgeShareActs, shareId Id, given bool, taken bool) (*BridgeShareEnded, error) {
	ended := &BridgeShareEnded{ShareId: shareId, Given: given}
	failures := []error{}
	step := func(what string, err error) {
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", what, err))
		}
	}
	left := self.shareLeft(acts, shareId, given, taken)
	for _, grantId := range left.grantIds {
		err := self.revokeShareGrant(ctx, origin, grantId)
		step("a grant of the share was not revoked", err)
		if err == nil {
			ended.GrantCount += 1
		}
	}
	step("the share's file was not taken out of the config", self.dropShareFiles(ctx, acts, left.paths))
	// the log's side went first: the hosts serve the share by its grant, which ends even where api cannot be asked
	testHookBarrier("bridge_share.end.before", shareId.String())
	rowErr := acts.api.DeleteBridgeShare(ctx, shareId)
	testHookBarrier("bridge_share.end.after", shareId.String())
	step("the share was not ended at the server", ignoreShareGone(rowErr))
	if 0 < len(left.held) {
		err := self.releaseAliases(ctx, origin, acts, left.held)
		step("the share's addresses were not released", err)
		if err == nil {
			ended.AliasCount = len(left.held)
		}
	}
	if 0 < len(failures) {
		// the records and the key stay, so the same call finds the share again
		return ended, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, errors.Join(failures...))
	}
	self.dropShareRecords(ctx, acts, shareId)
	return ended, nil
}

// Forgets what this device kept of a share that is over: its key and its records.
func (self *BridgeFiler) dropShareRecords(ctx context.Context, acts *bridgeShareActs, shareId Id) {
	if acts.keys != nil {
		if err := acts.keys.Delete(ctx, shareId); err != nil {
			self.log.Warningf("bridge share %s: its key was not dropped: %v", shareId, err)
		}
	}
	for _, name := range []string{bridgeShareInviteRecordName(shareId), bridgeShareAcceptRecordName(shareId), bridgeShareTakenRecordName(shareId),
		bridgeShareUseRecordName(shareId), bridgeShareEndingRecordName(shareId)} {
		if err := self.removeRecord(name); err != nil {
			self.log.Warningf("bridge share %s: its record was not dropped: %v", shareId, err)
		}
	}
}

// The share whose way in the grant is, by this network's config. False for any other grant.
func (self *BridgeFiler) shareOfGrant(ctx context.Context, grantId []byte) (Id, bool) {
	view, err := self.view(ctx)
	if err != nil || len(grantId) == 0 {
		return Id{}, false
	}
	for _, pin := range ReadBridgeShareGrants(view.head) {
		if bytes.Equal(pin.GetGrantId(), grantId) {
			shareId, err := IdFromBytes(pin.GetShareId())
			return shareId, err == nil
		}
	}
	return Id{}, false
}

// nil for an api answer that the share is not there: ended already, or by the other side.
func ignoreShareGone(err error) error {
	if bridgeShareGone(err) {
		return nil
	}
	return err
}

// Whether api says that no such share, or no such invite, stands for this network.
func bridgeShareGone(err error) bool {
	var apiErr *SidecarApiError
	return errors.As(err, &apiErr) && apiErr.Status == 404
}

// Which side of the share this network is, by its own config and this device's records; api is asked only where they say
// nothing, about an invite made on another device or an accept that got no further than its claim.
func (self *BridgeFiler) shareSides(ctx context.Context, acts *bridgeShareActs, shareId Id) (given bool, taken bool, err error) {
	for _, pin := range ReadBridgeShareGrants(acts.view.head) {
		given = given || bytes.Equal(pin.GetShareId(), shareId.Bytes())
	}
	if !given {
		record := &bridgeShareInviteRecord{}
		if given, err = self.loadRecord(bridgeShareInviteRecordName(shareId), record); err != nil {
			return false, false, fmt.Errorf("%w: %w", ErrBridgeFileUncertain, err)
		}
	}
	taken = 0 < len(bridgeShareAliasesHeld(acts.view.ledger, shareId)) ||
		acts.view.head != nil && acts.view.head.File(ConfigHeadBridgeSharePath(shareId)) != nil
	if !taken && acts.keys != nil {
		if _, err := acts.keys.PublicKey(ctx, shareId); err == nil {
			taken = true
		}
	}
	if given || taken {
		return given, taken, nil
	}
	row, err := acts.api.GetBridgeShare(ctx, shareId)
	if err != nil {
		return false, false, fmt.Errorf("%w: this network has no such share: %w", ErrBridgeFileRefused, err)
	}
	networkId := acts.view.state.NetworkId()
	given, taken = row.SharingNetworkId == networkId, row.AcceptingNetworkId == networkId
	if row.ShareId != shareId || given == taken {
		return false, false, fmt.Errorf("%w: this network has no such share", ErrBridgeFileRefused)
	}
	return given, taken, nil
}

// The grants that stand and let the other network in under this share: the pin file's, one whose pin file did not land
// yet, and where no other share with that network stands, any other that lets it in. A grant whose asker is no admin now
// stands too: it would let the other network in again with that person's role (AclState.judgeShareMakers).
func (self *BridgeFiler) givenGrants(acts *bridgeShareActs, shareId Id) [][]byte {
	if self.args.Grants == nil {
		return nil
	}
	state := self.args.Grants.engine.State()
	if state == nil {
		return nil
	}
	nowMs := self.clock.Now().UnixMilli()
	grantIds := [][]byte{}
	add := func(rule *aclRule) {
		if rule == nil || !rule.standsAt(nowMs) || slices.ContainsFunc(grantIds, func(held []byte) bool { return bytes.Equal(held, rule.row.GetRuleId()) }) {
			return
		}
		grantIds = append(grantIds, bytes.Clone(rule.row.GetRuleId()))
	}
	var acceptingNetworkId []byte
	others := map[string]bool{}
	for _, pin := range ReadBridgeShareGrants(acts.view.head) {
		if bytes.Equal(pin.GetShareId(), shareId.Bytes()) {
			acceptingNetworkId = pin.GetAcceptingNetworkId()
			add(state.grantRule(pin.GetGrantId()))
		} else {
			others[string(pin.GetAcceptingNetworkId())] = true
		}
	}
	record := &bridgeShareInviteRecord{}
	if found, err := self.loadRecord(bridgeShareInviteRecordName(shareId), record); err == nil && found && len(record.GrantId) != 0 {
		add(state.grantRule(record.GrantId))
	}
	if len(acceptingNetworkId) != 0 && !others[string(acceptingNetworkId)] {
		atom := AclDerivedAtom(AclDerivedAtomNetwork, acceptingNetworkId).Bytes()
		for i := range state.rules {
			rule := &state.rules[i]
			if rule.makerId != (Id{}) && len(rule.row.GetSrcAtoms()) == 1 && bytes.Equal(rule.row.GetSrcAtoms()[0], atom) {
				add(rule)
			}
		}
	}
	return grantIds
}

// The grants by which Y's devices reach X, while no other share of X's holds an alias here: one grant reaches
// all that X shares with this network.
func (self *BridgeFiler) takenGrants(acts *bridgeShareActs, shareId Id) [][]byte {
	if self.args.Grants == nil {
		return nil
	}
	state := self.args.Grants.engine.State()
	if state == nil {
		return nil
	}
	sharingNetworkId := Id{}
	for _, alias := range acts.view.ledger.Aliases() {
		if bytes.Equal(alias.Body.GetShareId(), shareId.Bytes()) {
			sharingNetworkId, _ = IdFromBytes(alias.Body.GetSharingNetworkId())
		}
	}
	if sharingNetworkId == (Id{}) {
		return nil
	}
	for _, alias := range acts.view.ledger.Aliases() {
		if bytes.Equal(alias.Body.GetSharingNetworkId(), sharingNetworkId.Bytes()) && !bytes.Equal(alias.Body.GetShareId(), shareId.Bytes()) {
			return nil
		}
	}
	nowMs := self.clock.Now().UnixMilli()
	grantIds := [][]byte{}
	for i := range state.rules {
		rule := &state.rules[i]
		if rule.standsAt(nowMs) && bridgeShareOutboundRule(rule, sharingNetworkId) {
			grantIds = append(grantIds, bytes.Clone(rule.row.GetRuleId()))
		}
	}
	return grantIds
}

// Whether the rule is a device's own half of a share with sharingNetworkId (§8.11): an activated grant that dials that
// network and nothing else. A document's own rule on another network is no share's to end.
func bridgeShareOutboundRule(rule *aclRule, sharingNetworkId Id) bool {
	return len(rule.row.GetSourceRuleId()) != 0 && len(rule.row.GetTargets()) == 1 && len(rule.networkTargets) == 1 &&
		rule.networkTargets[0] == sharingNetworkId && rule.allows(protocol.AclAction_ACL_ACTION_DIAL)
}

// The GrantRevoke of one grant.
func (self *BridgeFiler) revokeShareGrant(ctx context.Context, origin *BridgeFileOrigin, grantId []byte) error {
	if self.args.Grants == nil {
		return errors.New("this device files no grant")
	}
	return self.args.Grants.Revoke(ctx, grantId, origin.Act, origin.Check)
}

// Takes the share's files out of the config head, in one push; nothing is pushed where it holds none of them.
func (self *BridgeFiler) dropShareFiles(ctx context.Context, acts *bridgeShareActs, paths []string) error {
	if acts.view.head == nil {
		return nil
	}
	held := false
	for _, path := range paths {
		held = held || acts.view.head.File(path) != nil
	}
	if !held {
		return nil
	}
	writer := self.confirmedHeadWriter()
	if writer == nil {
		return errors.New("no config writer runs for this network on this device")
	}
	_, err := writer.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		for _, path := range paths {
			if head.File(path) == nil {
				continue
			}
			changed, err := head.WithFile(path, nil)
			if err != nil {
				return nil, err
			}
			head = changed
		}
		return head, nil
	})
	return err
}
