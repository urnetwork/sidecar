//go:build !sidecar_http && !ios_extension

// A rotation of a category's address on a paired device (mail_burner_rotate.go; mail_burner.go's remote row): this
// device's gate holds and reserves the act as it would the local one, and burner_rotate carries the use's effect key
// to the receiver, whose mailcfg draws the new label by it. An address that was rotated already answers here as it
// does there, from the receiver's categories, before the gate is asked.
//
// Nothing here logs an address or a label (I-13).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// burner_rotate's request: MailBurnerRotateArgs' address and mode, and the effect key the paired device's gate reserved.
type mailRemoteBurnerRotateRequest struct {
	Address   string `json:"address"`
	StopNow   bool   `json:"stop_now,omitempty"`
	EffectKey []byte `json:"effect_key"`
}

// burner_rotate's reply: the rotation, and the effect reference of the use; none where a rotation of the same address
// stood already, which this use did not make.
type mailRemoteBurnerRotated struct {
	Rotated   *MailBurnerRotated `json:"rotated"`
	EffectRef []byte             `json:"effect_ref,omitempty"`
}

// The effect of a rotation on a paired device's gate.
type mailRemoteBurnerRotateEffect struct {
	call    *mailRemoteCall
	request *mailRemoteBurnerRotateRequest
	// the receiver's answer, nil where it was not asked
	rotated *MailBurnerRotated
}

// See SidecarEffect. A refusal that proves nothing was made answers ErrSidecarEffectNotDone, wrapped, and so does a
// rotation that stood already. The receiver away leaves the use uncertain, and a retry under the same key draws the
// same label.
func (self *mailRemoteBurnerRotateEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	request := *self.request
	request.EffectKey = effectKey
	reply, err := self.call.act(ctx, MailRemoteCallBurnerRotate, &request)
	if err != nil {
		switch {
		case errors.Is(err, errMailRemoteBurnerLimit):
			return nil, fmt.Errorf("%w: %w: %w", ErrSidecarEffectNotDone, ErrMailBurnerLimit, err)
		case errors.Is(err, ErrMailClientInvalid), errors.Is(err, ErrMailConfigRotated), errors.Is(err, ErrMailConfigBurned),
			errors.Is(err, ErrMailConfigNoGrant), errors.Is(err, ErrMailOnReceiver):
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		return nil, err
	}
	wire := &mailRemoteBurnerRotated{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return nil, err
	}
	if wire.Rotated == nil || wire.Rotated.Label == "" || wire.Rotated.Current == nil || wire.Rotated.Previous == nil {
		return nil, fmt.Errorf("%w: a rotation with no label", ErrMailRemoteRefused)
	}
	self.rotated = wire.Rotated
	if len(wire.EffectRef) == 0 {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, ErrMailBurnerRotated)
	}
	return wire.EffectRef, nil
}

var _ SidecarEffectStanding = (*mailRemoteBurnerRotateEffect)(nil)

// See SidecarEffectStanding: the receiver still lists the label the use made, not burned.
func (self *mailRemoteBurnerRotateEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	_, label, ok := parseMailConfigEffectRef(effectRef)
	if !ok || label == "" {
		return false, nil
	}
	burners, err := self.call.burnersNow(ctx)
	if err != nil {
		return false, err
	}
	burner := mailBurnerLabeled(burners, label)
	return burner != nil && burner.State != protocol.MailBurnerState_MAIL_BURNER_BURNED, nil
}

// RotateBurner on a paired device, for label's address, whose name before the @ is name, "" for the one its record keeps.
func (self *mailRemoteCall) rotateBurner(ctx context.Context, label string, name string, args *MailBurnerRotateArgs) (*MailBurnerRotated, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	burners, err := self.burnersNow(ctx)
	if err != nil {
		return nil, err
	}
	rotated := mailBurnerLabeled(burners, label)
	if rotated == nil {
		return nil, fmt.Errorf("%w: no burner of this member's", ErrMailBurnerInvalid)
	}
	if name == "" {
		name = rotated.Name
	}
	if !ValidMailLocalPart(name) {
		return nil, fmt.Errorf("%w: no name to keep", ErrMailBurnerInvalid)
	}
	zone, err := self.client.burnerZone()
	if err != nil {
		return nil, err
	}
	if rotated.Successor != "" {
		return mailBurnerRotationStanding(zone, name, mailBurnerLabeled(burners, rotated.Successor), rotated, args.StopNow)
	}
	if rotated.State == protocol.MailBurnerState_MAIL_BURNER_BURNED {
		return nil, ErrMailConfigBurned
	}
	effect := &mailRemoteBurnerRotateEffect{call: self, request: &mailRemoteBurnerRotateRequest{Address: name + "@" + label + "." + zone.Domain(), StopNow: args.StopNow}}
	canonical := &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: name, FollowsLabel: label}
	outcome, err := self.gatedAct(ctx, canonical, &args.Action, effect)
	if effect.rotated != nil {
		// this use's, or the same rotation another device asked for meanwhile
		return effect.rotated, nil
	}
	if errors.Is(err, ErrMailConfigRotated) {
		return nil, ErrMailBurnerRotated
	}
	if err != nil {
		return nil, err
	}
	// a recorded outcome, its effect not run again: the receiver's categories say what the use made
	_, made, ok := parseMailConfigEffectRef(outcome.EffectRef)
	if !ok || made == "" {
		return nil, ErrMailConfigNotMade
	}
	if burners, err = self.burnersNow(ctx); err != nil {
		return nil, err
	}
	rotated, current := mailBurnerLabeled(burners, label), mailBurnerLabeled(burners, made)
	if rotated == nil || current == nil || rotated.Successor != made {
		return nil, ErrMailConfigNotMade
	}
	return mailBurnerRotationOf(zone, name, current, rotated), nil
}

// burners, asked of the receiver now and never of what an earlier read kept.
func (self *mailRemoteCall) burnersNow(ctx context.Context) ([]*MailBurnerInfo, error) {
	request, err := mailRemoteJson(struct{}{})
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallBurners, request)
	if err != nil {
		return nil, err
	}
	burners := []*MailBurnerInfo{}
	if err := mailRemoteReplyInto(reply, &burners); err != nil {
		return nil, err
	}
	return burners, nil
}

// burner_rotate at the receiver.
func (self *MailClient) serveRemoteRotate(ctx context.Context, request *mailRemoteBurnerRotateRequest) (*mailRemoteBurnerRotated, error) {
	if !self.remoteEffectKeyValid(request.EffectKey) {
		return nil, ErrMailClientInvalid
	}
	act := &mailRemoteAct{kind: SidecarActionAliasCreate, effectKey: request.EffectKey}
	rotated, err := self.RotateBurner(withMailRemoteAct(ctx, act), &MailBurnerRotateArgs{Address: request.Address, StopNow: request.StopNow})
	self.noteRemoteServed()
	if err != nil {
		return nil, err
	}
	return &mailRemoteBurnerRotated{Rotated: rotated, EffectRef: act.effectRef()}, nil
}

// The burner of burners with label, nil for none.
func mailBurnerLabeled(burners []*MailBurnerInfo, label string) *MailBurnerInfo {
	for _, burner := range burners {
		if burner != nil && burner.Label == label {
			return burner
		}
	}
	return nil
}

// The zone this network's categories are under.
func (self *MailClient) burnerZone() (MailZone, error) {
	row := self.networkRow()
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		row = binding.Network()
	}
	if row.Root == "" || row.Label == "" {
		return MailZone{}, ErrMailConfigNoZone
	}
	return MailZone{Root: strings.TrimSuffix(dnsAsciiLower(row.Root), "."), Net: dnsAsciiLower(row.Label)}, nil
}

// The rotation of previous, whose name before the @ is name, to current.
func mailBurnerRotationOf(zone MailZone, name string, current *MailBurnerInfo, previous *MailBurnerInfo) *MailBurnerRotated {
	return &MailBurnerRotated{
		Address:         name + "@" + current.Label + "." + zone.Domain(),
		Label:           current.Label,
		PreviousAddress: name + "@" + previous.Label + "." + zone.Domain(),
		PreviousLabel:   previous.Label,
		EndsMillis:      previous.EndsMillis,
		Current:         current,
		Previous:        previous,
	}
}

// What a rotation of an address that was rotated already answers. The same rotation asked again, a lost answer's retry
// among them, answers the one that stands while its label is still the category's current one; anything else is a
// second rotation of an old address. current is nil where no record holds the successor.
func mailBurnerRotationStanding(zone MailZone, name string, current *MailBurnerInfo, rotated *MailBurnerInfo, stopNow bool) (*MailBurnerRotated, error) {
	stoppedNow := rotated.EndsMillis == rotated.RotatedMillis
	if current != nil && current.Predecessor == rotated.Label && current.Successor == "" &&
		current.State != protocol.MailBurnerState_MAIL_BURNER_BURNED && stoppedNow == stopNow {
		return mailBurnerRotationOf(zone, name, current, rotated), nil
	}
	return nil, ErrMailBurnerRotated
}
