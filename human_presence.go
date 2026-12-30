//go:build !ios_extension && !sidecar_http

// A local, single-use authorization for exactly one private prompt
// (QD-2000). The ordinary approval log and gate never see this statement.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The signed input format has its own purpose and version. Neither a
// clear value nor a digest of a value is part of the authorization. The
// version says what confirmed it: a presence key's countersignature stands
// beside the first, and the computer's own unlock stands behind the second.
const (
	humanInputVersion       = 1
	humanInputUnlockVersion = 2
)

// The secure app returns the selected uses and the entered buffers. The
// core obtains device identity and verified user presence independently.
// An app that can't ask any more returns ErrHumanInputUnavailable, or
// ErrHumanInputNotHere where another device may: any other error is the
// person's Cancel.
type HumanInputDialog func(context.Context, *HumanInputRequest) (*HumanInputAnswer, error)

// One live issuance, indexed by the signed bytes. Cancellation or the
// first verification attempt retires it.
type humanInputIssued struct {
	generation int64
	untilMs    int64
	ctx        context.Context
	release    func() bool
	// the computer's own unlock confirmed it, so no countersignature stands beside the device's signature
	unlocked bool
}

// The computer's own unlock, where it has one (human_unlock.go).
type humanInputUnlock interface {
	// Whether the person can be asked here now: the computer has an unlock, and the network's policy takes one.
	ready() bool
	// Asks the person to unlock for the one value of request: nil once they did, just now and for this asking.
	ask(ctx context.Context, request *HumanInputRequest) error
}

// This host is local to a Sidecar. No exported signing endpoint accepts
// arbitrary challenges. No lock spans application or key-store calls.
type humanInputDevice struct {
	owner  *Sidecar
	dialog HumanInputDialog
	check  SidecarPresenceCheck
	// nil for a device that confirms with a presence key alone
	unlock    humanInputUnlock
	stateLock sync.Mutex
	issued    map[[sha256.Size]byte]*humanInputIssued
}

// The person answered and their presence did not verify: nothing was sent, and they declined nothing (§37.15). The
// device's own host asks again. A caller that doesn't know the difference reads that nothing was given.
var errHumanInputUnverified = fmt.Errorf("%w: presence did not verify", ErrHumanInputDeclined)

// An app's host: the device's checks around its dialog, for as many tries as the person needs. Only their Cancel, the
// request's end or a verified answer returns.
type humanInputAppDevice struct {
	*humanInputDevice
}

// See HumanInputHost.
func (self *humanInputAppDevice) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	if request == nil {
		return nil, ErrHumanInputUnavailable
	}
	asked := *request
	for {
		answer, err := self.humanInputDevice.Prompt(ctx, &asked)
		if !errors.Is(err, errHumanInputUnverified) {
			return answer, err
		}
		asked.Unverified = true
	}
}

// Bind the device's secure UI to the same owner as its vault. dialog is shown again, its request's Unverified set, each
// time check fails.
func (self *Sidecar) NewHumanInputDevice(dialog HumanInputDialog, check SidecarPresenceCheck) (*HumanInput, error) {
	if self == nil || dialog == nil || check == nil {
		return nil, ErrHumanInputUnavailable
	}
	return self.NewHumanInput(&humanInputAppDevice{humanInputDevice: &humanInputDevice{owner: self, dialog: dialog, check: check}})
}

// One version byte, two raw ids, and the digest of the exact ordered
// request and choices under HumanInputRequest.Approval.
func humanInputAuthorization(version byte, networkId, memberId Id, transcript []byte) []byte {
	digest := sha256.Sum256(transcript)
	body := []byte{version}
	body = append(body, networkId.Bytes()...)
	body = append(body, memberId.Bytes()...)
	return append(body, digest[:]...)
}

// Apply the same admission, consent, authority hold and current-device
// checks as ordinary approvals. No approval is created or filed.
func (self *humanInputDevice) standing(deviceId Id) (SidecarAuthority, *SidecarIdentity, *AclSidecar, error) {
	authority, identity, own, err := (&ApprovalApprover{sidecar: self.owner}).standing()
	if err != nil || identity.SidecarId != deviceId || identity.NetworkId == (Id{}) || own.MemberId == (Id{}) {
		return nil, nil, nil, ErrHumanInputUnavailable
	}
	return authority, identity, own, nil
}

// Check the full set before asking the user to authenticate.
func humanInputDialogAnswer(request *HumanInputRequest, answer *HumanInputAnswer) bool {
	if answer == nil || len(answer.Proof) != 0 || answer.DeviceId != (Id{}) && answer.DeviceId != request.DeviceId ||
		len(answer.Values) != len(request.Fields) || len(answer.Uses) != len(request.Fields) {
		return false
	}
	for i, field := range request.Fields {
		value, use := answer.Values[i], answer.Uses[i]
		if field.Saved {
			if len(value) != 0 || use != "" {
				return false
			}
			continue
		}
		if len(value) == 0 || len(value) > DefaultHumanInputSettings().ValueByteCount || !utf8.Valid(value) ||
			(use != "" && use != HumanInputUseRun && use != HumanInputSave) || (field.Kind == "code" && use != "") ||
			(use == HumanInputUseRun && !request.CanUseForRun(field)) || (use == HumanInputSave && !request.CanSave(field)) {
			return false
		}
	}
	return true
}

// The newest of keys that is a presence key of the member's own, nil for none.
func humanInputPresenceKey(keys []*bridge.KeyRow, memberId Id) *bridge.KeyRow {
	var newest *bridge.KeyRow
	for _, key := range keys {
		if _, err := PresenceKeyAlg(key); err != nil || !bytes.Equal(key.GetMemberId(), memberId.Bytes()) {
			continue
		}
		if newest == nil || newest.GetAt() < key.GetAt() {
			newest = key
		}
	}
	return newest
}

// Whether the computer's own unlock confirms here, which the person has no presence key on (§37.15): key is the one the
// log holds of theirs for this device, nil for none. A key that is only out of reach now is not passed by.
func (self *humanInputDevice) unlocks(key *bridge.KeyRow) bool {
	return key == nil && self.unlock != nil && self.unlock.ready()
}

// Whether the computer's own unlock may confirm an answer here now.
func (self *humanInputDevice) unlockReady() bool {
	identity := self.owner.currentIdentity()
	if identity == nil {
		return false
	}
	authority, _, own, err := self.standing(identity.SidecarId)
	return err == nil && self.unlocks(humanInputPresenceKey(authority.LiveKeys(identity.SidecarId), own.MemberId))
}

// See HumanInputReadiness. The check may still fail at the sensor; this
// says only that the log holds a key it can answer for, or that the
// computer's own unlock may be asked.
func (self *humanInputDevice) HumanInputReady() bool {
	identity := self.owner.currentIdentity()
	if identity == nil {
		return false
	}
	authority, _, own, err := self.standing(identity.SidecarId)
	if err != nil {
		return false
	}
	key := humanInputPresenceKey(authority.LiveKeys(identity.SidecarId), own.MemberId)
	return key != nil || self.unlocks(key)
}

// What an agent reads where this device cannot ask the person (§37.15): the
// refusal, naming the member's own device that can where one is known.
func (self *Sidecar) humanInputRefusal(ctx context.Context) error {
	authority, identity := self.authority(), self.currentIdentity()
	if authority == nil || identity == nil {
		return ErrHumanInputUnavailable
	}
	own := authority.Admission(identity.SidecarId)
	if own == nil {
		return ErrHumanInputUnavailable
	}
	names, err := self.computeConfigSidecarNames(ctx)
	if err != nil {
		loggerOrDefault(self.log).Warningf("[human]the devices' names do not read, so a refusal names none: %v", err)
		return ErrHumanInputUnavailable
	}
	devices := self.otherDevices()
	if capable, ok := authority.(SidecarRevokeAuthority); ok {
		// one that may approve nothing, such as a read-only or a suspended device, answers no private dialog either
		devices = slices.DeleteFunc(devices, func(deviceId Id) bool { return !capable.ApprovalCapable(deviceId) })
	}
	name := humanInputDeviceName(devices, names, authority.LiveKeys, own.MemberId)
	if name == "" {
		return ErrHumanInputUnavailable
	}
	return fmt.Errorf("%w, such as %s", ErrHumanInputUnavailable, name)
}

// What the person calls this device, as the config names it. Empty while the
// names are not held or do not read, where a record has the id alone.
func (self *Sidecar) humanInputOwnName(ctx context.Context) string {
	identity := self.currentIdentity()
	if identity == nil {
		return ""
	}
	names, err := self.computeConfigSidecarNames(ctx)
	if err != nil {
		loggerOrDefault(self.log).Warningf("[human]the devices' names do not read, so a private input's record names none: %v", err)
		return ""
	}
	return names[identity.SidecarId]
}

// The named device whose presence key the member registered last, empty for
// none. A key alone does not show the device has ur's dialog open, so the
// refusal offers it as an example and routes nothing there (QD-2000).
func humanInputDeviceName(devices []Id, names map[Id]string, keysOf func(Id) []*bridge.KeyRow, memberId Id) string {
	name, at := "", uint64(0)
	for _, deviceId := range devices {
		key := humanInputPresenceKey(keysOf(deviceId), memberId)
		if key == nil || names[deviceId] == "" {
			continue
		}
		if name == "" || at < key.GetAt() {
			name, at = names[deviceId], key.GetAt()
		}
	}
	return name
}

// Read authority after the dialog and verify again at use.
func (self *humanInputDevice) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	if request == nil || request.RequestId == (Id{}) || request.RunId == (Id{}) || len(request.Fields) == 0 ||
		ctx.Err() != nil || self.owner.clock.Now().UnixMilli() >= request.NotAfterMs {
		return nil, ErrHumanInputUnavailable
	}
	if self.dialog == nil || self.check == nil {
		return nil, ErrHumanInputNotHere
	}
	authority, identity, own, err := self.standing(request.DeviceId)
	if err != nil {
		return nil, ErrHumanInputNotHere
	}
	key := humanInputPresenceKey(authority.LiveKeys(identity.SidecarId), own.MemberId)
	// one unlock is one value for one call: a request for more takes a presence key
	byUnlock := self.unlocks(key) && len(request.Fields) == 1
	usable := key != nil || byUnlock
	if !usable && request.seen {
		return nil, ErrHumanInputNotHere
	}
	asked := *request
	asked.Once = byUnlock
	shown := asked
	shown.Fields = slices.Clone(request.Fields)
	shown.NoPresence = !usable
	answer, err := self.dialog(ctx, &shown)
	ok := false
	defer func() {
		if !ok {
			answer.clear()
		}
	}()
	// Before anything the dialog says: closing one that could not be answered declines nothing, and as a decline it
	// would count against the field on a device that can (HumanInputSettings.DeclineCount)
	if !usable {
		return nil, ErrHumanInputNotHere
	}
	if err != nil && ctx.Err() == nil && errors.Is(err, ErrHumanInputUnavailable) {
		// the app or its key went with the dialog open: the person declined nothing (§37.17)
		return nil, err
	}
	if err != nil || ctx.Err() != nil {
		return nil, ErrHumanInputDeclined
	}
	if !humanInputDialogAnswer(&asked, answer) {
		return nil, ErrHumanInputField
	}
	transcript, err := request.Approval(answer.Uses)
	if err != nil {
		return nil, ErrHumanInputField
	}
	displayed, err := shown.Approval(answer.Uses)
	if err != nil || !bytes.Equal(displayed, transcript) {
		return nil, ErrHumanInputDeclined
	}
	stands := func() (SidecarAuthority, *SidecarIdentity, *AclSidecar, bool) {
		authority, now, member, err := self.standing(request.DeviceId)
		return authority, now, member, err == nil && member.MemberId == own.MemberId && identity.NetworkId == now.NetworkId &&
			identity.Generation == now.Generation && self.owner.clock.Now().UnixMilli() < request.NotAfterMs
	}
	authority, now, member, standing := stands()
	if !standing {
		return nil, ErrHumanInputUnavailable
	}
	var signed *bridge.Signed
	if byUnlock {
		if self.unlock.ask(ctx, &asked) != nil {
			if ctx.Err() != nil || self.owner.clock.Now().UnixMilli() >= request.NotAfterMs {
				return nil, ErrHumanInputDeclined
			}
			return nil, errHumanInputUnverified
		}
		// the prompt may have stood for minutes
		if _, _, _, standing = stands(); !standing || !self.unlock.ready() {
			return nil, ErrHumanInputUnavailable
		}
		signed, err = self.owner.signIdentityStatement(humanInputPurpose, bridge.SignedType_SIGNED_HUMAN_INPUT,
			humanInputAuthorization(humanInputUnlockVersion, identity.NetworkId, own.MemberId, transcript), nil, true)
	} else {
		signed, err = self.owner.signPresenceCountersigned(humanInputPurpose, bridge.SignedType_SIGNED_HUMAN_INPUT,
			humanInputAuthorization(humanInputVersion, identity.NetworkId, own.MemberId, transcript),
			self.check, approverPresenceKey(authority, now, member), nil)
	}
	if ctx.Err() != nil || self.owner.clock.Now().UnixMilli() >= request.NotAfterMs {
		return nil, ErrHumanInputDeclined
	}
	if err != nil {
		return nil, errHumanInputUnverified
	}
	answer.DeviceId, answer.once = request.DeviceId, byUnlock
	answer.Proof, err = proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, ErrHumanInputUnavailable
	}
	digest := sha256.Sum256(answer.Proof)
	issued := &humanInputIssued{ctx: ctx, generation: identity.Generation, untilMs: request.NotAfterMs, unlocked: byUnlock}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.issued == nil {
		self.issued = map[[sha256.Size]byte]*humanInputIssued{}
	}
	if _, exists := self.issued[digest]; exists || ctx.Err() != nil {
		return nil, ErrHumanInputDeclined
	}
	issued.release = context.AfterFunc(ctx, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.issued[digest] == issued {
			delete(self.issued, digest)
		}
	})
	self.issued[digest] = issued
	ok = true
	return answer, nil
}

// A forged, altered or previously used proof has no outstanding request.
// Consume before validation, so concurrent verifiers cannot both succeed.
func (self *humanInputDevice) Verify(ctx context.Context, deviceId Id, transcript, proof []byte) error {
	digest := sha256.Sum256(proof)
	self.stateLock.Lock()
	issued := self.issued[digest]
	delete(self.issued, digest)
	self.stateLock.Unlock()
	if issued == nil {
		return ErrHumanInputUnavailable
	}
	issued.release()
	if ctx.Err() != nil || issued.ctx.Err() != nil || self.owner.clock.Now().UnixMilli() >= issued.untilMs {
		return ErrHumanInputDeclined
	}
	authority, identity, own, err := self.standing(deviceId)
	if err != nil || identity.Generation != issued.generation {
		return ErrHumanInputUnavailable
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(proof, signed) != nil || !bytes.Equal(signed.GetSignerId(), deviceId.Bytes()) {
		return ErrHumanInputUnavailable
	}
	if issued.unlocked {
		if !bytes.Equal(signed.GetBody(), humanInputAuthorization(humanInputUnlockVersion, identity.NetworkId, own.MemberId, transcript)) ||
			signed.GetWebauthn() != nil || len(signed.GetKeyId()) != 0 || self.unlock == nil || !self.unlock.ready() ||
			bridge.VerifySigned(signed, humanInputPurpose, bridge.SignedType_SIGNED_HUMAN_INPUT, bridge.SignedKeyAlgSigning, identity.IdentityPublicKey) != nil ||
			ctx.Err() != nil || issued.ctx.Err() != nil || self.owner.clock.Now().UnixMilli() >= issued.untilMs {
			return ErrHumanInputUnavailable
		}
		return nil
	}
	if !bytes.Equal(signed.GetBody(), humanInputAuthorization(humanInputVersion, identity.NetworkId, own.MemberId, transcript)) ||
		signed.GetWebauthn().GetActSize() != 1 || signed.GetWebauthn().GetActIndex() != 0 || len(signed.GetWebauthn().GetActPath()) != 0 {
		return ErrHumanInputUnavailable
	}
	key := approverPresenceKey(authority, identity, own)(signed.GetWebauthn().GetKeyId())
	if VerifyPresenceSigned(signed, humanInputPurpose, bridge.SignedType_SIGNED_HUMAN_INPUT, identity.IdentityPublicKey, key) != nil ||
		authorityBrowser(authority, identity.SidecarId) && VerifyBrowserPresenceCountersignature(signed, humanInputPurpose, key) != nil ||
		ctx.Err() != nil || issued.ctx.Err() != nil || self.owner.clock.Now().UnixMilli() >= issued.untilMs {
		return ErrHumanInputUnavailable
	}
	return nil
}

// Clear all host-owned material on transfer, rejection or cancellation.
func (self *HumanInputAnswer) clear() {
	if self != nil {
		for _, value := range self.Values {
			clear(value)
		}
		clear(self.Proof)
	}
}
