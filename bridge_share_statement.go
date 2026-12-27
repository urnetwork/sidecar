//go:build !ios_extension

// What this network says of the shares it gives and takes, and what the sharing network says to this one (§8.10, §8.11,
// §17.9; owner decision 1593; protocol/bridge's share_statement.go; I-2). A network's own devices may hold its log, which
// our servers can't read. So a device of one of its admins signs, for each share, an extract of the log it verified: which
// of its devices the share's grants name now, and until when. It is filed at api for every network, wherever its log is.
//
//	written   from this device's own verified state alone: a grant that a person approved puts a device on it, and the
//	          grant's end, its revocation or the device's removal takes it off. Nobody is asked, since nothing is decided
//	when      as this device turns a share on or uses one, at each entry of the log, at each start and each hour, and only
//	          where what api holds says something else. Any admin's device does it; the newest position of the log wins
//	at api    the contract gate admits a share's connection by it where it can't read the network's policy; api takes one
//	          only from a device of an Owner or Admin, never one older than it holds, and drops both with the share
//	taken     a device of the accepting network believes the sharing one's statement, not api's word: signed by a device the
//	          invite's sealed table named, which the code opened, or by one that such a statement names since
//
// api learns by it that the two networks share, which of their devices do, until when, and which admin's device said so.
// Not what is shared, nor its name, address or ports: those are sealed under a key that api never has.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// How far ahead a device's end is put where its grant has none, or one further off: a statement always ends.
	bridgeShareStatementEnds = 31 * 24 * time.Hour
	// How much of that may pass before such a statement is made again: a week, so a network whose admins' devices are all
	// away for three weeks keeps its shares.
	bridgeShareStatementAgain = 24 * 24 * time.Hour
)

// The sharing network's statement does not say what this device was told: it is missing, signed by nobody the invite named,
// or about another share.
var ErrBridgeShareUnvouched = errors.New("the sharing network has not said that the share stands")

// What the log says of this network's side of one share now.
type bridgeShareSide struct {
	shareId        Id
	side           bridge.BridgeShareSide
	networkId      Id
	otherNetworkId Id
	// each device, and when its grant ends in ms since the epoch, 0 for no end
	devices           map[Id]int64
	targetTableSha256 []byte
	aliasTableSha256  []byte
	// the side given alone
	vouchers []*bridge.BridgeShareVoucher
}

// What a statement of this side must be about.
func (self *bridgeShareSide) about() *bridge.ShareStatementAbout {
	return &bridge.ShareStatementAbout{
		ShareId: self.shareId.Bytes(), Side: self.side, NetworkId: self.networkId.Bytes(), OtherNetworkId: self.otherNetworkId.Bytes(),
	}
}

// The devices of this network's admins now, whose word on a share the other network takes: this one first where there are
// more than a statement holds, then ascending.
func (self *bridgeFileView) shareVouchers() []*bridge.BridgeShareVoucher {
	limit := bridge.DefaultShareStatementSettings().VoucherMaxCount
	vouchers := []*bridge.BridgeShareVoucher{}
	add := func(sidecarId Id) {
		if limit <= len(vouchers) || !self.shareSignerStands(sidecarId) {
			return
		}
		keyHash := bridge.SigningKeyHash(self.state.IdentityKey(sidecarId))
		vouchers = append(vouchers, &bridge.BridgeShareVoucher{SidecarId: sidecarId.Bytes(), IdentityKeySha256: keyHash[:]})
	}
	add(self.self)
	sidecarIds := slices.Clone(self.state.SidecarIds())
	slices.SortFunc(sidecarIds, Id.Cmp)
	for _, sidecarId := range sidecarIds {
		if sidecarId != self.self {
			add(sidecarId)
		}
	}
	slices.SortFunc(vouchers, func(a *bridge.BridgeShareVoucher, b *bridge.BridgeShareVoucher) int {
		return bytes.Compare(a.GetSidecarId(), b.GetSidecarId())
	})
	return vouchers
}

// Whether the sidecar is a device of an admin of this network now, with a key the log knows.
func (self *bridgeFileView) shareSignerStands(sidecarId Id) bool {
	row := self.state.SidecarRow(sidecarId)
	if row == nil || row.GetRevokedAt() != 0 || len(self.state.IdentityKey(sidecarId)) == 0 {
		return false
	}
	return bridgeSignerAdmin(self.state, &configStatement{
		signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}}, timeMs: self.state.TimeMs(), n: self.state.Pin().GetVersion() + 1,
	})
}

// This network's sides of its shares as the log has them now: those its config pins a grant of, and those it holds aliases
// for. One whose tables can't be read now is left out.
func (self *BridgeFiler) shareSidesNow(ctx context.Context, api BridgeShareApi, view *bridgeFileView, acl *AclState, now time.Time) []*bridgeShareSide {
	networkId, nowMs := view.state.NetworkId(), now.UnixMilli()
	sides := []*bridgeShareSide{}
	vouchers := []*bridge.BridgeShareVoucher(nil)
	for _, pin := range ReadBridgeShareGrants(view.head) {
		shareId, shareErr := IdFromBytes(pin.GetShareId())
		acceptingNetworkId, networkErr := IdFromBytes(pin.GetAcceptingNetworkId())
		if shareErr != nil || networkErr != nil {
			continue
		}
		if vouchers == nil {
			vouchers = view.shareVouchers()
		}
		side := &bridgeShareSide{
			shareId: shareId, side: bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN, networkId: networkId, otherNetworkId: acceptingNetworkId,
			devices: map[Id]int64{}, targetTableSha256: pin.GetTargetTableSha256(), aliasTableSha256: pin.GetAliasTableSha256(), vouchers: vouchers,
		}
		if rule := acl.grantRule(pin.GetGrantId()); rule != nil && rule.activeAt(nowMs) {
			for _, host := range rule.sidecarTargets {
				row := view.state.SidecarRow(host)
				if row != nil && row.GetRevokedAt() == 0 &&
					acl.Reach(AclSubject{Kind: AclSubjectRemote, Id: acceptingNetworkId}, AclSubject{Kind: AclSubjectSidecar, Id: host}, now).Allowed {
					side.devices[host] = rule.expiresMs
				}
			}
		}
		sides = append(sides, side)
	}
	taken := map[Id]Id{}
	for _, alias := range view.ledger.Aliases() {
		shareId, shareErr := IdFromBytes(alias.Body.GetShareId())
		sharingNetworkId, networkErr := IdFromBytes(alias.Body.GetSharingNetworkId())
		if shareErr == nil && networkErr == nil {
			taken[shareId] = sharingNetworkId
		}
	}
	for shareId, sharingNetworkId := range taken {
		targetTableSha256, aliasTableSha256, ok := self.takenTables(ctx, api, shareId)
		if !ok {
			continue
		}
		side := &bridgeShareSide{
			shareId: shareId, side: bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_TAKEN, networkId: networkId, otherNetworkId: sharingNetworkId,
			devices: map[Id]int64{}, targetTableSha256: targetTableSha256, aliasTableSha256: aliasTableSha256,
		}
		for _, sidecarId := range view.state.SidecarIds() {
			if row := view.state.SidecarRow(sidecarId); row == nil || row.GetRevokedAt() != 0 {
				continue
			}
			if reaches, endsMs := bridgeShareReach(acl, sidecarId, sharingNetworkId, now); reaches {
				side.devices[sidecarId] = endsMs
			}
		}
		sides = append(sides, side)
	}
	return sides
}

// The hashes of a taken share's two tables as api holds them, each read once: a table under another hash is refused by api
// and read again then.
func (self *BridgeFiler) takenTables(ctx context.Context, api BridgeShareApi, shareId Id) (targetTableSha256 []byte, aliasTableSha256 []byte, ok bool) {
	self.shareLock.Lock()
	kept, found := self.takenShares[shareId]
	self.shareLock.Unlock()
	if found {
		return kept[0], kept[1], true
	}
	row, err := api.GetBridgeShare(ctx, shareId)
	if err != nil || row == nil || row.ShareId != shareId || len(row.AliasTable) == 0 {
		return nil, nil, false
	}
	tables := [2][]byte{BridgeShareTableSha256(row.TargetTable), BridgeShareTableSha256(row.AliasTable)}
	self.shareLock.Lock()
	defer self.shareLock.Unlock()
	if self.takenShares == nil || bridgeShareOpenedMaxCount <= len(self.takenShares) {
		self.takenShares = map[Id][2][]byte{}
	}
	self.takenShares[shareId] = tables
	return tables[0], tables[1], true
}

// Whether what api holds, signedBytes, still says what the log says of the side, signed by a device that may.
func (self *bridgeShareSide) stated(view *bridgeFileView, signedBytes []byte, now time.Time) bool {
	signed, statement, err := bridge.ReadShareStatement(signedBytes, nil)
	if err != nil {
		return false
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil || !view.shareSignerStands(signerId) {
		return false
	}
	keyHash := bridge.SigningKeyHash(view.state.IdentityKey(signerId))
	if _, err := bridge.VerifyShareStatement(signedBytes, signerId.Bytes(), keyHash[:], self.about(), nil); err != nil {
		return false
	}
	if !bytes.Equal(statement.GetTargetTableSha256(), self.targetTableSha256) || !bytes.Equal(statement.GetAliasTableSha256(), self.aliasTableSha256) ||
		!slices.EqualFunc(statement.GetVouchers(), self.vouchers, func(a *bridge.BridgeShareVoucher, b *bridge.BridgeShareVoucher) bool { return proto.Equal(a, b) }) {
		return false
	}
	nowMs, standing := now.UnixMilli(), 0
	for _, device := range statement.GetDevices() {
		if device.GetEndsMs() <= nowMs {
			continue
		}
		sidecarId, err := IdFromBytes(device.GetSidecarId())
		if err != nil {
			return false
		}
		endsMs, found := self.devices[sidecarId]
		if !found {
			return false
		}
		if endsMs == 0 || statement.GetIssuedMs()+bridgeShareStatementEnds.Milliseconds() < endsMs {
			if device.GetEndsMs() < nowMs+bridgeShareStatementAgain.Milliseconds() {
				return false
			}
		} else if device.GetEndsMs() != endsMs {
			return false
		}
		standing += 1
	}
	wanted := 0
	for _, endsMs := range self.devices {
		if endsMs == 0 || nowMs < endsMs {
			wanted += 1
		}
	}
	return standing == wanted
}

// The side as a statement read at version of the log.
func (self *bridgeShareSide) statement(version uint64, now time.Time, vouchedBy []byte) (*bridge.BridgeShareStatement, error) {
	issuedMs := now.UnixMilli()
	lastMs := issuedMs + bridgeShareStatementEnds.Milliseconds()
	statement := &bridge.BridgeShareStatement{
		ShareId: self.shareId.Bytes(), Side: self.side, NetworkId: self.networkId.Bytes(), OtherNetworkId: self.otherNetworkId.Bytes(),
		TargetTableSha256: self.targetTableSha256, AliasTableSha256: self.aliasTableSha256, LogVersion: version, IssuedMs: issuedMs,
		Vouchers: self.vouchers, VouchedBy: vouchedBy,
	}
	for sidecarId, endsMs := range self.devices {
		if endsMs != 0 && endsMs <= issuedMs {
			continue
		}
		if endsMs == 0 || lastMs < endsMs {
			endsMs = lastMs
		}
		statement.Devices = append(statement.Devices, &bridge.BridgeShareDevice{SidecarId: sidecarId.Bytes(), EndsMs: endsMs})
	}
	if limit := bridge.DefaultShareStatementSettings().DeviceMaxCount; limit < len(statement.Devices) {
		return nil, fmt.Errorf("%w: %d devices use the share, and it carries %d", ErrBridgeFileRefused, len(statement.Devices), limit)
	}
	slices.SortFunc(statement.Devices, func(a *bridge.BridgeShareDevice, b *bridge.BridgeShareDevice) int {
		return bytes.Compare(a.GetSidecarId(), b.GetSidecarId())
	})
	return statement, nil
}

// The earliest statement, among the one api holds and those it is vouched by, that names this device to the other network.
// False where none does: a device that already vouches must say something first.
func bridgeShareVouchedBy(signedBytes []byte, sidecarId Id, identityKey []byte, vouchers []*bridge.BridgeShareVoucher, about *bridge.ShareStatementAbout) ([]byte, bool) {
	if _, err := bridge.VerifyGivenShareStatement(signedBytes, vouchers, about, nil); err != nil {
		return nil, false
	}
	keyHash := bridge.SigningKeyHash(identityKey)
	var earliest []byte
	for 0 < len(signedBytes) {
		_, statement, err := bridge.ReadShareStatement(signedBytes, nil)
		if err != nil {
			break
		}
		if bytes.Equal(bridge.ShareVoucherKey(statement.GetVouchers(), sidecarId.Bytes()), keyHash[:]) {
			earliest = signedBytes
		}
		signedBytes = statement.GetVouchedBy()
	}
	return earliest, earliest != nil
}

// Files what the log says of this network's shares where api holds something else (the file's comment). Nothing for a
// device of no admin, or before a policy stands here. whole asks api though nothing changed here since the last pass.
func (self *BridgeFiler) stateShares(ctx context.Context, whole bool) error {
	view, err := self.view(ctx)
	if err != nil {
		return err
	}
	if !view.signerAdmin() || self.args.Grants == nil {
		return nil
	}
	acl := self.args.Grants.engine.State()
	api, err := self.shareApi()
	if acl == nil || err != nil {
		return err
	}
	now := self.clock.Now()
	sides := self.shareSidesNow(ctx, api, view, acl, now)
	if len(sides) == 0 {
		return nil
	}
	contents := map[Id]string{}
	changed := whole
	for _, side := range sides {
		contents[side.shareId] = side.content()
	}
	self.shareLock.Lock()
	for shareId, content := range contents {
		changed = changed || self.statedShares[shareId] != content
	}
	self.shareLock.Unlock()
	if !changed {
		return nil
	}
	listing, err := api.ListBridgeShares(ctx)
	if err != nil {
		return err
	}
	listed := map[Id]*BridgeShareListed{}
	for _, share := range listing.Shares {
		listed[share.ShareId] = share
	}
	// the older of the two reads: the policy follows the log
	version := min(view.state.Pin().GetVersion(), acl.Pin().GetVersion())
	var failed error
	stated := map[Id]string{}
	for _, side := range sides {
		share := listed[side.shareId]
		if share == nil {
			// over, or past what one answer lists
			continue
		}
		held := share.TakenStatement
		if side.side == bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN {
			held = share.GivenStatement
		}
		if !side.stated(view, held, now) {
			if err := self.stateShare(ctx, api, view, side, held, version, now); err != nil {
				failed = errors.Join(failed, err)
				continue
			}
		}
		stated[side.shareId] = contents[side.shareId]
	}
	self.shareLock.Lock()
	defer self.shareLock.Unlock()
	self.statedShares = stated
	return failed
}

// stateShares as an act that changed a share ends, so nobody waits for the next pass over the log. What fails here is that
// pass's to do.
func (self *BridgeFiler) stateSharesNow(ctx context.Context) {
	if err := self.stateShares(ctx, false); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("bridge shares: what this network says of them is not filed now: %v", err)
	}
}

// The side's own words, to tell whether it changed since the last pass.
func (self *bridgeShareSide) content() string {
	encoded := &bytes.Buffer{}
	encoded.Write(self.targetTableSha256)
	encoded.Write(self.aliasTableSha256)
	sidecarIds := []Id{}
	for sidecarId := range self.devices {
		sidecarIds = append(sidecarIds, sidecarId)
	}
	slices.SortFunc(sidecarIds, Id.Cmp)
	for _, sidecarId := range sidecarIds {
		fmt.Fprintf(encoded, "|%s %d", sidecarId, self.devices[sidecarId])
	}
	for _, voucher := range self.vouchers {
		encoded.Write(voucher.GetSidecarId())
		encoded.Write(voucher.GetIdentityKeySha256())
	}
	return encoded.String()
}

// Signs and files one side. nil where another device has to, or did.
func (self *BridgeFiler) stateShare(ctx context.Context, api BridgeShareApi, view *bridgeFileView, side *bridgeShareSide, held []byte, version uint64, now time.Time) error {
	var vouchedBy []byte
	if side.side == bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN {
		vouchers, err := self.sharePinVouchers(ctx, api, view, side.shareId)
		if err != nil {
			return err
		}
		identityKey := view.state.IdentityKey(view.self)
		keyHash := bridge.SigningKeyHash(identityKey)
		if !bytes.Equal(bridge.ShareVoucherKey(vouchers, view.self.Bytes()), keyHash[:]) {
			var named bool
			if vouchedBy, named = bridgeShareVouchedBy(held, view.self, identityKey, vouchers, side.about()); !named {
				if self.log.V(1).Enabled() {
					self.log.Infof("bridge share %s: a device the other network knows has to name this one first", side.shareId)
				}
				return nil
			}
		}
	}
	statement, err := side.statement(version, now, vouchedBy)
	if err != nil {
		return err
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		return err
	}
	signed, err := self.args.Sidecar.Sign(bridge.SignedPurposeBridge, bridge.SignedType_SIGNED_SHARE_STATEMENT, body, nil)
	if err != nil {
		return err
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	testHookBarrier("bridge_share.statement.before", side.shareId.String())
	err = api.StateBridgeShare(ctx, side.shareId, signedBytes)
	testHookBarrier("bridge_share.statement.after", side.shareId.String())
	var refused *SidecarApiError
	switch {
	case err == nil, bridgeShareGone(err):
		return nil
	case errors.As(err, &refused) && refused.Status == http.StatusConflict:
		// another device said something newer, or the tables were read before the share's last change
		self.shareLock.Lock()
		delete(self.takenShares, side.shareId)
		self.shareLock.Unlock()
	}
	return fmt.Errorf("%w: what this network says of share %s was not filed: %w", ErrBridgeFileUncertain, side.shareId, err)
}

// The devices the invite of a share this network gives named.
func (self *BridgeFiler) sharePinVouchers(ctx context.Context, api BridgeShareApi, view *bridgeFileView, shareId Id) ([]*bridge.BridgeShareVoucher, error) {
	for _, pin := range ReadBridgeShareGrants(view.head) {
		if !bytes.Equal(pin.GetShareId(), shareId.Bytes()) {
			continue
		}
		if opened := self.openPinnedShare(ctx, api, view.state.NetworkId(), shareId, pin); opened != nil {
			return opened.Targets.GetVouchers(), nil
		}
	}
	return nil, fmt.Errorf("%w: the tables of share %s were not read", ErrBridgeFileUncertain, shareId)
}

// The hosts the sharing network says this one may reach under the share now, each with its end, by its own signed word
// (the file's comment). ErrBridgeShareUnvouched where it says nothing this network can believe; an empty answer where it
// says that nothing stands.
func bridgeShareGiven(view *bridgeFileView, listed *BridgeShareListed, sharingNetworkId Id, now time.Time) (map[Id]int64, error) {
	if listed == nil || len(listed.GivenStatement) == 0 {
		return nil, ErrBridgeShareUnvouched
	}
	use, err := ReadBridgeShareSigner(view.head, listed.ShareId)
	if err != nil {
		return nil, err
	}
	if use == nil {
		return nil, fmt.Errorf("%w: this network's config holds nothing of the share", ErrBridgeShareUnvouched)
	}
	statement, err := bridge.VerifyGivenShareStatement(listed.GivenStatement, use.Vouchers, &bridge.ShareStatementAbout{
		ShareId: listed.ShareId.Bytes(), Side: bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN,
		NetworkId: sharingNetworkId.Bytes(), OtherNetworkId: view.state.NetworkId().Bytes(),
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBridgeShareUnvouched, err)
	}
	hosts := map[Id]int64{}
	for _, device := range statement.GetDevices() {
		if host, err := IdFromBytes(device.GetSidecarId()); err == nil && now.UnixMilli() < device.GetEndsMs() {
			hosts[host] = device.GetEndsMs()
		}
	}
	return hosts, nil
}
