//go:build !ios_extension

// Whether a filing's finished use still answers for it (owner decision 1461; SidecarEffectStanding), for the filings
// that set a state another filing takes back:
//
//	egress    SetEgress's BridgeEgress: its subject's spec in force is the one the use asked for
//	rule      Expose's route and ExposeMap's map: its rule is held, not void and not withdrawn
//	forward   Forward's grant: it is in force
//
// Each is answered by the newest of three (BridgeFiler.stands), so neither a waiter that comes a moment after the use nor
// this device's own way back is overlooked while the log shows neither:
//
//	pending   one of this device's own statements on the same thing whose post got no answer may still land: not standing
//	landed    the newest of its own statements on it past the state's entry, by its post's answer (unshownStatements)
//	shown     the newest verified state, read once to the log's end since this process started (ConfigClient.Followed),
//	          since what an earlier process posted is in no memory

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Nobody knows whether what a use filed still stands.
var errBridgeStandingUnknown = errors.New("whether the filing stands is not known")

// A config kept over a restart, whose state may then be behind what this device posted before: ConfigClient is one.
type bridgeFilerFollowed interface {
	Followed(ctx context.Context) error
}

var (
	_ bridgeFilerFollowed   = (*ConfigClient)(nil)
	_ SidecarEffectStanding = (*bridgeEgressEffect)(nil)
	_ SidecarEffectStanding = (*bridgeRuleEffect)(nil)
	_ SidecarEffectStanding = (*bridgeForwardEffect)(nil)
)

// What one of this device's statements says of the thing asked about: whether it is on it, and whether it sets it.
type bridgeStandingOwn func(statementId [sha256.Size]byte, signedType bridge.SignedType, body []byte) (touches bool, sets bool, err error)

// The file header's three, the newest first: own judges this device's own statements, shown the state.
func (self *BridgeFiler) stands(ctx context.Context, own bridgeStandingOwn, shown func(view *bridgeFileView) (bool, error)) (bool, error) {
	judge := func(signedBytes []byte) ([sha256.Size]byte, bool, bool, error) {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(signedBytes, signed); err != nil {
			return [sha256.Size]byte{}, false, false, fmt.Errorf("%w: an own statement that is no Signed", errBridgeStandingUnknown)
		}
		statementId, err := bridgeSignedStatementId(signedBytes)
		if err != nil {
			return statementId, false, false, fmt.Errorf("%w: %w", errBridgeStandingUnknown, err)
		}
		touches, sets, err := own(statementId, bridge.SignedType(signed.GetType()), signed.GetBody())
		return statementId, touches, sets, err
	}
	for followed := false; ; followed = true {
		view, err := self.view(ctx)
		if err != nil {
			return false, err
		}
		n := view.state.Pin().GetVersion()
		landed, pending, err := self.args.Sidecar.unshownStatements(view.state.NetworkId(), n)
		if err != nil {
			return false, fmt.Errorf("%w: %w", errBridgeStandingUnknown, err)
		}
		for _, signedBytes := range pending {
			statementId, touches, _, err := judge(signedBytes)
			if err != nil {
				return false, err
			}
			if touches && !view.state.ringHolds(n+1, statementId) {
				return false, nil
			}
		}
		for _, signedBytes := range slices.Backward(landed) {
			_, touches, sets, err := judge(signedBytes)
			if err != nil {
				return false, err
			}
			if touches {
				return sets, nil
			}
		}
		config, ok := self.args.Config.(bridgeFilerFollowed)
		if !ok || followed {
			return shown(view)
		}
		// a config that was read to its end before answers at once, and one that was not is read now, then all is judged
		// again over the state it reached
		if err := config.Followed(ctx); err != nil {
			return false, fmt.Errorf("%w: %w", errBridgeStandingUnknown, err)
		}
	}
}

// See SidecarEffectStanding: the subject's spec in force, whoever filed it, is the one asked for.
func (self *bridgeEgressEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	request := self.request
	return self.filer.stands(ctx, func(statementId [sha256.Size]byte, signedType bridge.SignedType, body []byte) (bool, bool, error) {
		if signedType != bridge.SignedType_SIGNED_BRIDGE_EGRESS {
			return false, false, nil
		}
		statement := &bridge.BridgeEgress{}
		if err := proto.Unmarshal(body, statement); err != nil {
			return false, false, fmt.Errorf("%w: an own egress change that does not read", errBridgeStandingUnknown)
		}
		return bytes.Equal(statement.GetSubject(), request.Subject.Bytes()), bytes.Equal(statementId[:], effectRef), nil
	}, func(view *bridgeFileView) (bool, error) {
		for _, spec := range view.ledger.Egress() {
			if spec.Subject != request.Subject {
				continue
			}
			if spec.Mode != request.Mode {
				return false, nil
			}
			if spec.Mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
				return true, nil
			}
			if len(spec.ExitSidecarIds) == 0 && len(spec.ExitTagId) == 0 {
				return false, fmt.Errorf("%w: the exits do not open here yet", errBridgeStandingUnknown)
			}
			tagId := []byte(nil)
			if request.ExitTagId != (Id{}) {
				tagId = request.ExitTagId.Bytes()
			}
			held, asked := slices.Clone(spec.ExitSidecarIds), slices.Clone(request.ExitSidecarIds)
			slices.SortFunc(held, Id.Cmp)
			slices.SortFunc(asked, Id.Cmp)
			return spec.RequireDefaultEgress == request.RequireDefaultEgress && bytes.Equal(spec.ExitTagId, tagId) && slices.Equal(held, asked), nil
		}
		// auto takes its subject's spec away
		return request.Mode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil
	})
}

// See SidecarEffectStanding: the rule the use filed, which effectRef names, is held and nobody withdrew it.
func (self *bridgeRuleEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	return self.filer.stands(ctx, func(statementId [sha256.Size]byte, signedType bridge.SignedType, body []byte) (bool, bool, error) {
		var statement proto.Message
		var ruleId func() []byte
		sets := true
		switch signedType {
		case bridge.SignedType_SIGNED_BRIDGE_ROUTE:
			route := &bridge.BridgeRoute{}
			statement, ruleId = route, route.GetRouteId
		case bridge.SignedType_SIGNED_BRIDGE_MAP:
			bridgeMap := &bridge.BridgeMap{}
			statement, ruleId = bridgeMap, bridgeMap.GetMapId
		case bridge.SignedType_SIGNED_BRIDGE_WITHDRAW:
			withdraw := &bridge.BridgeWithdraw{}
			statement, ruleId, sets = withdraw, withdraw.GetRuleId, false
		default:
			return false, false, nil
		}
		if err := proto.Unmarshal(body, statement); err != nil {
			return false, false, fmt.Errorf("%w: an own rule that does not read", errBridgeStandingUnknown)
		}
		return bytes.Equal(ruleId(), effectRef), sets, nil
	}, func(view *bridgeFileView) (bool, error) {
		rule, err := view.ownRule(effectRef)
		if err != nil {
			return false, err
		}
		return rule != nil && !rule.Void && rule.Withdrawn == nil, nil
	})
}

// See SidecarEffectStanding: the grant the use activated, which effectRef names, is in force.
func (self *bridgeForwardEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	return self.filer.stands(ctx, func(statementId [sha256.Size]byte, signedType bridge.SignedType, body []byte) (bool, bool, error) {
		switch signedType {
		case bridge.SignedType_SIGNED_GRANT_ACTIVATE:
			activate := &protocol.GrantActivate{}
			if err := proto.Unmarshal(body, activate); err != nil {
				return false, false, fmt.Errorf("%w: an own grant that does not read", errBridgeStandingUnknown)
			}
			return bytes.Equal(activate.GetGrantId(), effectRef), true, nil
		case bridge.SignedType_SIGNED_GRANT_REVOKE:
			revoke := &bridge.GrantRevoke{}
			if err := proto.Unmarshal(body, revoke); err != nil {
				return false, false, fmt.Errorf("%w: an own revocation that does not read", errBridgeStandingUnknown)
			}
			return bytes.Equal(revoke.GetGrantId(), effectRef), false, nil
		}
		return false, false, nil
	}, func(view *bridgeFileView) (bool, error) {
		acl, err := view.state.Acl()
		if err != nil {
			return false, err
		}
		rule := acl.grantRule(effectRef)
		return rule != nil && rule.activeAt(self.filer.clock.Now().UnixMilli()), nil
	})
}
