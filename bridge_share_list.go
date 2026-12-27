//go:build !ios_extension

// The shares a network gave to others and took from others, each with where it stands (§17.9; decision 1434; I-2, I-13):
// what a person sees before they turn one on, use it or end it.
//
// This network's own verified config says what stands: the pin files and their grants, the aliases, the signers and who
// holds them. Api's list adds what the config can't know: invites nobody took yet, the other side's end, what the other
// network lets this one reach, and why a share is paused. Where api can't be read the list says so (Unread), and nothing
// is called ended for want of an answer.
//
// The states, given (this network shares) and taken (it uses the other's):
//
//	invited            given: the code still works, and nobody used it
//	invited_elsewhere  given: another device of this network made the invite, and turns it on
//	accepted           given: the other network took it; an admin compares the key's number and turns it on
//	refused            given: the other network has no room for the targets
//	on                 given: turned on, until EndsMs. taken: this device may use it, until EndsMs
//	unfinished         taken: the accept was cut off; the code finishes it, or an end drops it
//	waiting            taken: the other network has not turned it on
//	ready              taken: turned on, and this device has not asked to use it
//	paused             nobody ended it, and it carries nothing: Reason says why. maker_left is a person who answers for it
//	                   and is no admin now; it goes on by itself once they are one again, and any admin can end it
//	ended              over: Reason says why

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where a share stands (the file's comment). Wire values of `ur` and the apps.
type BridgeShareState string

const (
	BridgeShareStateInvited          BridgeShareState = "invited"
	BridgeShareStateInvitedElsewhere BridgeShareState = "invited_elsewhere"
	BridgeShareStateAccepted         BridgeShareState = "accepted"
	BridgeShareStateRefused          BridgeShareState = "refused"
	BridgeShareStateOn               BridgeShareState = "on"
	BridgeShareStateUnfinished       BridgeShareState = "unfinished"
	BridgeShareStateWaiting          BridgeShareState = "waiting"
	BridgeShareStateReady            BridgeShareState = "ready"
	BridgeShareStatePaused           BridgeShareState = "paused"
	BridgeShareStateEnded            BridgeShareState = "ended"
)

// Why a share is refused, paused or ended. Wire values; a pause of api's is its BridgeSharePause.
const (
	BridgeShareReasonNoRoom           = "no_room"
	BridgeShareReasonTooLarge         = "too_large"
	BridgeShareReasonRenewal          = "renewal"
	BridgeShareReasonTime             = "time"
	BridgeShareReasonEndedThere       = "ended_there"
	BridgeShareReasonEndedHere        = "ended_here"
	BridgeShareReasonMakerLeft        = "maker_left"
	BridgeShareReasonAddressesChanged = "addresses_changed"
	BridgeShareReasonTargetsGone      = "targets_gone"
)

// One target of a share as this network can say it.
type BridgeShareListTarget struct {
	Index uint32 `json:"index"`
	// The host that serves it, a sidecar of the sharing network, and its name where that is this network.
	Host     Id     `json:"host"`
	HostName string `json:"host_name,omitempty"`
	// What the host reaches, and by which protocol and ports: known to the sharing network, and to the device that took
	// the share. The zero prefix elsewhere.
	Prefix netip.Prefix `json:"prefix"`
	// "" for every protocol, or tcp or udp with its port ranges, each "<port>" or "<first>-<last>".
	Protocol string   `json:"protocol,omitempty"`
	Ports    []string `json:"ports,omitempty"`
	// Where this network's devices reach it, for a share taken; the zero prefix for one given.
	Here netip.Prefix `json:"here"`
	// It is served no more, though the share stands.
	Gone bool `json:"gone,omitempty"`
}

// One share.
type BridgeShareStanding struct {
	ShareId Id               `json:"share_id"`
	Given   bool             `json:"given"`
	State   BridgeShareState `json:"state"`
	Reason  string           `json:"reason,omitempty"`
	// The other network, the zero id while nobody took the invite, and its name as api has it: the other side's own words.
	NetworkId   Id                       `json:"network_id"`
	NetworkName string                   `json:"network_name,omitempty"`
	Targets     []*BridgeShareListTarget `json:"targets"`
	// When it ends by itself, in ms since the epoch: 0 while it isn't on, or for no end.
	EndsMs int64 `json:"ends_ms,omitempty"`
	// When an open invite's code stops working, 0 for none.
	InviteEndsMs int64 `json:"invite_ends_ms,omitempty"`
	// The ShareKey's fingerprint (FormatBridgeShareKeyFingerprint), for the two admins to compare; "" while unknown.
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	// The device that answers for the share: for one given, the one its grant was asked on; for one taken, the one that
	// holds its key and renews it. The zero id for none.
	Device     Id     `json:"device"`
	DeviceName string `json:"device_name,omitempty"`
	// For a share taken, when it pauses unless Device comes online: 0 while that is far enough ahead.
	DueMs int64 `json:"due_ms,omitempty"`
	// For a share ended here while the device that holds this network's storage was offline: that device's name, "" where
	// it isn't known, and whether the person has to end it once more when it is back.
	StorageDeviceName string `json:"storage_device_name,omitempty"`
	NeedsPerson       bool   `json:"needs_person,omitempty"`
}

// The list.
type BridgeShareList struct {
	// The given first, each side in share id order.
	Shares []*BridgeShareStanding `json:"shares"`
	// Api's own list could not be read: open invites and the other side's ends are missing.
	Unread bool `json:"unread,omitempty"`
	// More stand than api listed.
	Cut bool `json:"cut,omitempty"`
	// Why this device's person can't share now, a BridgeSharesBlocked* value, "" where they can.
	Blocked string `json:"blocked,omitempty"`
}

// How soon before its signer's end a share taken says that it needs its device: three days, below which the renewer has
// tried for days (BridgeShareSignerRenewerSettings.RenewBelow).
const bridgeShareDueWithin = 72 * time.Hour

// This network's shares (the file's comment). Reads alone, for any of its devices.
func (self *BridgeFiler) ListShares(ctx context.Context) (*BridgeShareList, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	reader := &bridgeShareListReader{
		filer: self, view: view, networkId: view.state.NetworkId(), now: self.clock.Now(), listed: map[Id]*BridgeShareListed{},
		list: &BridgeShareList{Blocked: self.shareBlocked(view)}, ending: self.shareEndings(),
	}
	if args := self.args.Share; args != nil {
		reader.keys = args.Keys
	}
	reader.api, _ = self.shareApi()
	if self.args.Grants != nil {
		reader.acl = self.args.Grants.engine.State()
	}
	reader.list.Unread = true
	if reader.api != nil {
		if listing, err := reader.api.ListBridgeShares(ctx); err != nil {
			self.log.Infof("bridge shares: the server's list was not read: %v", err)
		} else {
			reader.list.Unread, reader.list.Cut = false, listing.Cut
			for _, listed := range listing.Shares {
				reader.listed[listed.ShareId] = listed
			}
		}
	}
	reader.readGiven(ctx)
	reader.readTaken(ctx)
	names := self.args.Sidecar.deviceNames()
	for _, standing := range reader.list.Shares {
		standing.DeviceName = names[standing.Device]
		if standing.Given {
			for _, target := range standing.Targets {
				target.HostName = names[target.Host]
			}
		}
	}
	return reader.list, nil
}

// One read of the list.
type bridgeShareListReader struct {
	filer     *BridgeFiler
	view      *bridgeFileView
	networkId Id
	now       time.Time
	api       BridgeShareApi
	keys      *BridgeShareKeyring
	acl       *AclState
	listed    map[Id]*BridgeShareListed
	// what this device ended while the storage's device was offline
	ending map[Id]*bridgeShareEndingRecord
	list   *BridgeShareList
}

// Says of a share that it was ended here and waits for the log, true where it was.
func (self *bridgeShareListReader) endedHere(standing *BridgeShareStanding) bool {
	record := self.ending[standing.ShareId]
	if record == nil {
		return false
	}
	standing.State, standing.Reason = BridgeShareStateEnded, BridgeShareReasonEndedHere
	standing.StorageDeviceName, standing.NeedsPerson = self.filer.shareStorageName(), record.NeedsPerson
	return true
}

// Whether api was read whole and has no such share: the other side ended it.
func (self *bridgeShareListReader) endedThere(shareId Id) bool {
	return !self.list.Unread && !self.list.Cut && self.listed[shareId] == nil
}

// The shares this network gives: those its config pins, then the invites api lists, or this device alone knows.
func (self *bridgeShareListReader) readGiven(ctx context.Context) {
	given := []*BridgeShareStanding{}
	seen := map[Id]bool{}
	for _, pin := range ReadBridgeShareGrants(self.view.head) {
		shareId, _ := IdFromBytes(pin.GetShareId())
		seen[shareId] = true
		given = append(given, self.pinned(ctx, shareId, pin))
	}
	for shareId, listed := range self.listed {
		if listed.SharingNetworkId != self.networkId || seen[shareId] {
			continue
		}
		seen[shareId] = true
		given = append(given, self.invited(shareId, listed))
	}
	slices.SortFunc(given, func(a *BridgeShareStanding, b *BridgeShareStanding) int { return a.ShareId.Cmp(b.ShareId) })
	self.list.Shares = append(self.list.Shares, given...)
}

// A share its pin file holds: on, paused or ended.
func (self *bridgeShareListReader) pinned(ctx context.Context, shareId Id, pin *bridge.BridgeShareGrant) *BridgeShareStanding {
	standing := &BridgeShareStanding{ShareId: shareId, Given: true, State: BridgeShareStateOn}
	standing.NetworkId, _ = IdFromBytes(pin.GetAcceptingNetworkId())
	if opened := self.filer.openPinnedShare(ctx, self.api, self.networkId, shareId, pin); opened != nil {
		standing.Targets = bridgeShareListTargets(opened.Targets)
		standing.KeyFingerprint = FormatBridgeShareKeyFingerprint(opened.SharePublicKey)
	}
	moved, goneCount := false, 0
	for _, target := range standing.Targets {
		row := self.view.state.SidecarRow(target.Host)
		if row == nil || row.GetRevokedAt() != 0 {
			target.Gone = true
		} else if self.targetMoved(pin, target.Prefix) {
			target.Gone, moved = true, true
		}
		if target.Gone {
			goneCount += 1
		}
	}
	ended := func(reason string) *BridgeShareStanding {
		standing.State, standing.Reason = BridgeShareStateEnded, reason
		return standing
	}
	if self.endedHere(standing) {
		return standing
	}
	if listed := self.listed[shareId]; listed != nil {
		standing.NetworkName = listed.AcceptingNetworkName
		if listed.Paused != BridgeSharePauseNone {
			standing.State, standing.Reason = BridgeShareStatePaused, string(listed.Paused)
		}
	}
	if self.acl == nil {
		// no policy is in force on this device, so nothing says that the share is over
		return standing
	}
	rule := self.acl.grantRule(pin.GetGrantId())
	if rule != nil {
		standing.Device = rule.makerId
	}
	switch {
	case rule == nil || !rule.standsAt(self.now.UnixMilli()):
		return ended(BridgeShareReasonTime)
	case self.endedThere(shareId):
		return ended(BridgeShareReasonEndedThere)
	case rule.makerGone && !self.memberStands(rule.makerId):
		return ended(BridgeShareReasonMakerLeft)
	case 0 < goneCount && goneCount == len(standing.Targets):
		if moved {
			return ended(BridgeShareReasonAddressesChanged)
		}
		return ended(BridgeShareReasonTargetsGone)
	}
	standing.EndsMs = rule.expiresMs
	if rule.makerGone {
		// the share goes on if that person is made an admin again (AclState.judgeShareMakers)
		standing.State, standing.Reason = BridgeShareStatePaused, BridgeShareReasonMakerLeft
	}
	return standing
}

// Whether the member of a device is still one of this network's.
func (self *bridgeShareListReader) memberStands(sidecarId Id) bool {
	memberId, found := configRowMember(self.view.state.SidecarRow(sidecarId))
	return found && self.view.state.Member(memberId) != nil
}

// As the compile judges it (bridgeCompiler.shareTargetMoved), by the block this view reads.
func (self *bridgeShareListReader) targetMoved(pin *bridge.BridgeShareGrant, target netip.Prefix) bool {
	pinned, err := bridgePrefixOf(pin.GetBlock())
	if pin.GetBlock() == nil || err != nil || self.view.block == nil {
		return false
	}
	wire, err := bridgePrefixWire(target)
	if err != nil {
		return true
	}
	prefix, err := bridgePrefixOf(wire)
	if err != nil {
		return true
	}
	if !pinned.contains(prefix) {
		return false
	}
	current, err := bridgePrefixOf(self.view.block.GetIpv4Prefix())
	if err == nil && current == pinned {
		return false
	}
	previous, err := bridgePrefixOf(self.view.block.GetPreviousPrefix())
	return self.view.block.GetPreviousPrefix() == nil || err != nil || previous != pinned || self.view.block.GetDrainUntil() <= self.now.UnixMilli()
}

// A share no pin file holds: an invite, and what became of it.
func (self *bridgeShareListReader) invited(shareId Id, listed *BridgeShareListed) *BridgeShareStanding {
	standing := &BridgeShareStanding{
		ShareId: shareId, Given: true, State: BridgeShareStateInvited, NetworkId: listed.AcceptingNetworkId, NetworkName: listed.AcceptingNetworkName,
	}
	record := &bridgeShareInviteRecord{}
	found, err := self.filer.loadRecord(bridgeShareInviteRecordName(shareId), record)
	here := err == nil && found && record.ShareId == shareId
	if here {
		targets := &bridge.BridgeShareTargets{}
		if proto.Unmarshal(record.Targets, targets) == nil {
			standing.Targets = bridgeShareListTargets(targets)
		}
	}
	if !listed.InviteExpireTime.IsZero() {
		standing.InviteEndsMs = listed.InviteExpireTime.UnixMilli()
	}
	switch listed.AcceptStatus {
	case BridgeShareAcceptStatusRefusedNoSpace:
		standing.State, standing.Reason = BridgeShareStateRefused, BridgeShareReasonNoRoom
	case BridgeShareAcceptStatusRefusedTooLarge:
		standing.State, standing.Reason = BridgeShareStateRefused, BridgeShareReasonTooLarge
	case BridgeShareAcceptStatusActive:
		standing.State, standing.InviteEndsMs = BridgeShareStateAccepted, 0
	default:
		if listed.AcceptingNetworkId == (Id{}) && standing.InviteEndsMs <= self.now.UnixMilli() {
			standing.State, standing.Reason, standing.InviteEndsMs = BridgeShareStateEnded, BridgeShareReasonTime, 0
		}
	}
	if !here && (standing.State == BridgeShareStateInvited || standing.State == BridgeShareStateAccepted) {
		standing.State = BridgeShareStateInvitedElsewhere
	}
	return standing
}

// The shares this network takes: those its ledger holds aliases of, then the claims api lists that got no further.
func (self *bridgeShareListReader) readTaken(ctx context.Context) {
	taken := []*BridgeShareStanding{}
	shareAliases := map[Id][]*BridgeLedgerAlias{}
	for _, alias := range self.view.ledger.Aliases() {
		if shareId, err := IdFromBytes(alias.Body.GetShareId()); err == nil {
			shareAliases[shareId] = append(shareAliases[shareId], alias)
		}
	}
	for shareId, aliases := range shareAliases {
		taken = append(taken, self.held(ctx, shareId, aliases))
	}
	for shareId, listed := range self.listed {
		if listed.AcceptingNetworkId != self.networkId || listed.SharingNetworkId == self.networkId || shareAliases[shareId] != nil {
			continue
		}
		standing := &BridgeShareStanding{
			ShareId: shareId, State: BridgeShareStateUnfinished, NetworkId: listed.SharingNetworkId, NetworkName: listed.SharingNetworkName,
		}
		if listed.AcceptStatus != "" {
			// it was refused here, or this network released its addresses
			standing.State, standing.Reason = BridgeShareStateEnded, BridgeShareReasonTargetsGone
		}
		taken = append(taken, standing)
	}
	slices.SortFunc(taken, func(a *BridgeShareStanding, b *BridgeShareStanding) int { return a.ShareId.Cmp(b.ShareId) })
	self.list.Shares = append(self.list.Shares, taken...)
}

// A share whose aliases this network's ledger holds.
func (self *bridgeShareListReader) held(ctx context.Context, shareId Id, aliases []*BridgeLedgerAlias) *BridgeShareStanding {
	standing := &BridgeShareStanding{ShareId: shareId, State: BridgeShareStateWaiting, Device: aliases[0].Signer}
	standing.NetworkId, _ = IdFromBytes(aliases[0].Body.GetSharingNetworkId())
	block, blockErr := bridgePrefixOf(self.view.block.GetIpv4Prefix())
	for _, alias := range aliases {
		target := &BridgeShareListTarget{Index: alias.Body.GetTargetIndex()}
		target.Host, _ = IdFromBytes(alias.Body.GetHost())
		if first, _, err := bridgeUpperRangeOf(alias.Body.GetAliasPrefix()); err == nil && self.view.block != nil && blockErr == nil {
			target.Here = netip.PrefixFrom(bridgeAddressOf(block.address|first), int(alias.Body.GetAliasPrefix().GetLength()))
		}
		standing.Targets = append(standing.Targets, target)
	}
	slices.SortFunc(standing.Targets, func(a *BridgeShareListTarget, b *BridgeShareListTarget) int { return int(a.Index) - int(b.Index) })
	record := &bridgeShareTakenRecord{}
	if found, err := self.filer.loadRecord(bridgeShareTakenRecordName(shareId), record); err == nil && found && record.ShareId == shareId {
		standing.NetworkName = record.SharingNetworkName
		targets := &bridge.BridgeShareTargets{}
		if proto.Unmarshal(record.Targets, targets) == nil {
			for _, known := range bridgeShareListTargets(targets) {
				for _, target := range standing.Targets {
					if target.Index == known.Index && target.Host == known.Host {
						target.Prefix, target.Protocol, target.Ports = known.Prefix, known.Protocol, known.Ports
					}
				}
			}
		}
	}
	if self.keys != nil {
		if sharePublicKey, err := self.keys.PublicKey(ctx, shareId); err == nil {
			standing.KeyFingerprint = FormatBridgeShareKeyFingerprint(sharePublicKey)
		}
	}
	listed := self.listed[shareId]
	if listed != nil && listed.SharingNetworkName != "" {
		standing.NetworkName = listed.SharingNetworkName
	}
	if self.endedHere(standing) {
		return standing
	}
	if self.endedThere(shareId) {
		standing.State, standing.Reason = BridgeShareStateEnded, BridgeShareReasonEndedThere
		return standing
	}
	if _, gone := BridgeShareHolderRemoved(self.view.state, aliases[0].Signer); gone {
		standing.State, standing.Reason = BridgeShareStateEnded, BridgeShareReasonMakerLeft
		if row := self.view.state.SidecarRow(aliases[0].Signer); row != nil && row.GetRevokedAt() == 0 && self.memberStands(aliases[0].Signer) {
			// the device still holds the share's key, and its person may be made an admin again
			standing.State = BridgeShareStatePaused
		}
		return standing
	}
	// what the other network lets this one reach now: one of the share's hosts at least
	granted, grantedEndsMs := false, int64(0)
	if listed != nil {
		hosts, err := bridgeShareGiven(self.view, listed, standing.NetworkId, self.now)
		if err != nil && self.filer.log.V(1).Enabled() {
			self.filer.log.Infof("bridge share %s: %v", shareId, err)
		}
		for _, target := range standing.Targets {
			endsMs, found := hosts[target.Host]
			if !found {
				continue
			}
			grantedEndsMs, granted = max(grantedEndsMs, endsMs), true
		}
		if listed.Paused != BridgeSharePauseNone {
			standing.State, standing.Reason = BridgeShareStatePaused, string(listed.Paused)
			return standing
		}
	}
	if !granted {
		// its signer is renewed once the other network turned it on (BridgeFiler.shareRenewable)
		return standing
	}
	notAfterMs := int64(0)
	if use, err := ReadBridgeShareSigner(self.view.head, shareId); err == nil && use != nil {
		notAfterMs = use.NotAfterMs
	}
	if notAfterMs <= self.now.UnixMilli() {
		standing.State, standing.Reason = BridgeShareStatePaused, BridgeShareReasonRenewal
		return standing
	}
	// a signer that runs as long as the share does needs no renewal
	if notAfterMs <= self.now.Add(bridgeShareDueWithin).UnixMilli() && notAfterMs < grantedEndsMs {
		standing.DueMs = notAfterMs
	}
	standing.State = BridgeShareStateReady
	if self.acl == nil {
		return standing
	}
	reaches, ownEndsMs := bridgeShareReach(self.acl, self.view.self, standing.NetworkId, self.now)
	if !reaches {
		return standing
	}
	standing.State, standing.EndsMs = BridgeShareStateOn, grantedEndsMs
	if ownEndsMs != 0 && ownEndsMs < standing.EndsMs {
		standing.EndsMs = ownEndsMs
	}
	return standing
}

// Whether a device of this network may reach the sharing network now, and the latest end of the rules that say so, 0 for
// none.
func bridgeShareReach(acl *AclState, sidecarId Id, sharingNetworkId Id, now time.Time) (bool, int64) {
	subject := AclSubject{Kind: AclSubjectSidecar, Id: sidecarId}
	if !acl.Reach(subject, AclSubject{Kind: AclSubjectRemote, Id: sharingNetworkId}, now).Allowed {
		return false, 0
	}
	resolved := acl.resolve(&subject, now.UnixMilli())
	endsMs, found := int64(0), false
	for i := range acl.rules {
		rule := &acl.rules[i]
		if !rule.activeAt(now.UnixMilli()) || !slices.Contains(rule.networkTargets, sharingNetworkId) || !acl.inSrc(&resolved, rule) {
			continue
		}
		if rule.expiresMs == 0 {
			return true, 0
		}
		endsMs, found = max(endsMs, rule.expiresMs), true
	}
	if !found {
		return true, 0
	}
	return true, endsMs
}

// The targets as the list holds them.
func bridgeShareListTargets(targets *bridge.BridgeShareTargets) []*BridgeShareListTarget {
	listed := make([]*BridgeShareListTarget, 0, len(targets.GetTargets()))
	for _, target := range targets.GetTargets() {
		entry := &BridgeShareListTarget{Index: target.GetIndex()}
		switch target.GetProtocol() {
		case aclIpProtocolTcp:
			entry.Protocol = "tcp"
		case aclIpProtocolUdp:
			entry.Protocol = "udp"
		}
		for _, ports := range target.GetPorts() {
			entry.Ports = append(entry.Ports, bridgeSharePortsText(ports))
		}
		entry.Host, _ = IdFromBytes(target.GetHostSidecarId())
		if prefix, err := bridgePrefixOf(target.GetPrefix()); err == nil {
			entry.Prefix = netip.PrefixFrom(bridgeAddressOf(prefix.address), int(prefix.length))
		}
		listed = append(listed, entry)
	}
	return listed
}

// The share a pin file holds, opened with the K it carries. Its tables never change under one pin, so each is fetched
// once; nil where it can't be read now.
func (self *BridgeFiler) openPinnedShare(ctx context.Context, api BridgeShareApi, networkId Id, shareId Id, pin *bridge.BridgeShareGrant) *BridgeShareOpened {
	key := hex.EncodeToString(pin.GetGrantId())
	self.shareLock.Lock()
	kept := self.openedShares[shareId]
	self.shareLock.Unlock()
	if kept != nil && kept.pin == key {
		return kept.opened
	}
	if api == nil {
		return nil
	}
	row, err := api.GetBridgeShare(ctx, shareId)
	if err != nil {
		return nil
	}
	opened, err := OpenBridgeShareTables(pin, networkId, row, nil, self.settings.Ledger)
	if err != nil || !bytes.Equal(opened.TargetTableSha256, pin.GetTargetTableSha256()) {
		return nil
	}
	self.shareLock.Lock()
	defer self.shareLock.Unlock()
	if self.openedShares == nil || bridgeShareOpenedMaxCount <= len(self.openedShares) {
		self.openedShares = map[Id]*bridgeOpenedShare{}
	}
	self.openedShares[shareId] = &bridgeOpenedShare{pin: key, opened: opened}
	return opened
}

// The most opened shares a filer keeps, all dropped once it is full.
const bridgeShareOpenedMaxCount = 1024

// A pinned share as it was opened, for the pin of one grant.
type bridgeOpenedShare struct {
	pin    string
	opened *BridgeShareOpened
}
