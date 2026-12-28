// PreviewDeviceRevoke (CORE-M3-02, D-CORE-20, I-4, I-15, FS-98; DESIGN-DETAILS 5.7): the plan of §5.6's revocation of
// another of this member's devices, derived at the tip from §7.9's verified state alone, which a person reads before
// confirming and RevokeDevice re-derives before it signs (identity_revoke_device.go).
//
//	caller   this sidecar, approval-capable for its member M and not suspended, as the log says
//	         (SidecarRevokeAuthority.ApprovalCapable): else REVOKE_NOT_CAPABLE, a read_only page Worker, a quick burner,
//	         a tagged sidecar and an unconsented device included
//	scope    a sidecar whose untagged admission names M, parked, stale, revoked and admin-admitted ones included: never
//	         this sidecar (REVOKE_SELF), nor another member's, a tagged one M sponsors or an unknown id (REVOKE_NOT_OWN)
//	reasons  lost: no cascade, and lostAt and sinceN are ignored; compromise: since_n is the first entry timed at or
//	         after the loss time (SidecarAuthority.ProposedSince), which a person may move earlier, never later, never
//	         past the tip, and never from a loss time in the future (REVOKE_SINCE)
//	plan     §7.9's cascade from since_n as the authority derives it (SidecarAuthority.Cascade): what P parks and
//	         voids, what stands, and who sealed keychain.wrap to a binding it voids; each confirmation a sidecar of P
//	         gave from the position P held it, with its position (rows keep every one, DESIGN-DETAILS 5.2.2); each
//	         presence or SSH key the target registered that the cascade does not void, offered for KeyRevoke; the counted
//	         signatures, 1 or k for an AdminSet member's device; and Presence, set from the log
//	         (SidecarAuthority.PresenceRequired), never by the caller. REVOKE_PARKS_SELF names the entry that puts this
//	         sidecar in P.
//
// A target already revoked answers that entry as a stands row, with its key items still registered, and signs no
// second SidecarRevoke, except a compromise revocation after a lost or removed one, or from an earlier since_n than
// its standing compromise one, which signs anew.
//
// PlanId is fixed here, with vectors in testdata/revoke_plan/: the first 16 bytes of
//
//	SHA-256("urnetwork-sidecar-v1/revoke-plan" || 0x00 || sidecar_id, 16 B || u64be(revoked_at) ||
//	        u64be(standing_since_n) || u8(reason) || u64be(since_n) || u32be(signatures) || u8(presence) ||
//	        u32be(key count) || each key item's u16be(length) || key_id, in key_id byte order ||
//	        the digest of what the removal loses, where it loses anything (identity_revoke_loses.go))
//
// where revoked_at is the entry that revoked the target, 0 while it stands; standing_since_n the since_n of its
// standing compromise revocation, 0 for none; and reason SidecarRevokeReason's value, 1 lost or 4 compromise. It names
// no statement header, so it survives a header signed again, and no cascade item, so park and void items that entered
// after a preview are no reason for REVOKE_STALE (§5.6's sign row).
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DeviceRevokePlan.Reason's values, SidecarRevoke's reasons a member gives (§7.9).
const (
	DeviceRevokeLost       = "lost"
	DeviceRevokeCompromise = "compromise"
)

// §5.6's REVOKE_ codes, DeviceRevokeError.Code's values.
const (
	DeviceRevokeCodeSelf       = "REVOKE_SELF"
	DeviceRevokeCodeNotOwn     = "REVOKE_NOT_OWN"
	DeviceRevokeCodeNotCapable = "REVOKE_NOT_CAPABLE"
	DeviceRevokeCodeCancelled  = "REVOKE_CANCELLED"
	DeviceRevokeCodeSince      = "REVOKE_SINCE"
	DeviceRevokeCodeParksSelf  = "REVOKE_PARKS_SELF"
	DeviceRevokeCodeStale      = "REVOKE_STALE"
	DeviceRevokeCodeMoving     = "REVOKE_MOVING"
	DeviceRevokeCodeRefused    = "REVOKE_REFUSED"
	// the person wasn't shown that files would open on no device any more (identity_revoke_loses.go)
	DeviceRevokeCodeLosesFiles = "REVOKE_LOSES_FILES"
)

// DeviceRevokeItem's effects and the kinds this file adds to the cascade's.
const (
	DeviceRevokeEffectPark   = "park"
	DeviceRevokeEffectVoid   = "void"
	DeviceRevokeEffectStands = "stands"
	DeviceRevokeEffectReseal = "reseal"
	DeviceRevokeEffectKey    = "key"
	// A shared inbox whose keys may go with the device (config_inbox_keys.go); its Name says where they stand.
	DeviceRevokeEffectLose = "lose"

	DeviceRevokeKindDevice       = "device"
	DeviceRevokeKindKey          = "key"
	DeviceRevokeKindConfirmation = "confirmation"
	DeviceRevokeKindRevocation   = "revocation"
	DeviceRevokeKindCloudAccess  = "cloud_access"
	DeviceRevokeKindCloudSignIn  = "cloud_sign_in"
	DeviceRevokeKindInbox        = "inbox"
	// A repo that loses what the device moved into it, the same effect (config_inbox_keys.go's moved rows).
	DeviceRevokeKindMoved = "moved"
)

const deviceRevokePlanIdLabel = "urnetwork-sidecar-v1/revoke-plan"

// A reason that is neither lost nor compromise.
var ErrSidecarRevokeReason = errors.New("a device revocation's reason is lost or compromise")

// What a PlanId covers.
type deviceRevokePlanIdFields struct {
	sidecarId Id
	// the entry that revoked the target, 0 while it stands
	revokedAt uint64
	// the since_n of its standing compromise revocation, 0 for none
	standingSinceN uint64
	reason         bridge.SidecarRevokeReason
	sinceN         uint64
	signatures     int
	presence       bool
	keyIds         [][]byte
	// DeviceRevokeLoses.Digest, empty for nothing
	loses []byte
}

// The PlanId of fields, in the encoding this file's head fixes.
func deviceRevokePlanId(fields *deviceRevokePlanIdFields) Id {
	keyIds := slices.Clone(fields.keyIds)
	slices.SortFunc(keyIds, bytes.Compare)
	encoded := make([]byte, 0, 128)
	encoded = append(encoded, deviceRevokePlanIdLabel...)
	encoded = append(encoded, 0)
	encoded = append(encoded, fields.sidecarId[:]...)
	encoded = binary.BigEndian.AppendUint64(encoded, fields.revokedAt)
	encoded = binary.BigEndian.AppendUint64(encoded, fields.standingSinceN)
	encoded = append(encoded, byte(fields.reason))
	encoded = binary.BigEndian.AppendUint64(encoded, fields.sinceN)
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(fields.signatures))
	if fields.presence {
		encoded = append(encoded, 1)
	} else {
		encoded = append(encoded, 0)
	}
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(keyIds)))
	for _, keyId := range keyIds {
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(keyId)))
		encoded = append(encoded, keyId...)
	}
	encoded = append(encoded, fields.loses...)
	digest := sha256.Sum256(encoded)
	return Id(digest[:len(Id{})])
}

// A plan as derived at one state, with what RevokeDevice signs from it.
type deviceRevokeDerivation struct {
	plan   *DeviceRevokePlan
	reason bridge.SidecarRevokeReason
	// whether a SidecarRevoke is signed: false for a target whose standing revocation already covers the plan
	signsRevoke bool
	// the target lives on a person's sign-in, which its removal may end (identity_revoke_sign_out.go)
	onSignIn bool
	// the entry that revoked the target, 0 while it stands
	revokedAt uint64
	// since_n is the position after the tip, which a Suspend signed ahead of the revocation takes
	holdsFirst bool
	// the alarm whose revoke answer this is, nil for none: signing it decides that alarm
	approvalId *Id
	// the pin the plan was derived at
	at             *bridge.AuthPin
	targetMemberId Id
	cloudScope     deviceCloudRevokeScope
	// what the person was shown of the target's notes and settings, nil before they are asked; under the plans' lock
	shown *deviceRevokeFiles
}

// The plan's key item ids.
func (self *deviceRevokeDerivation) keyIds() [][]byte {
	keyIds := [][]byte{}
	for _, item := range self.plan.Items {
		if item.Effect == DeviceRevokeEffectKey {
			keyIds = append(keyIds, item.Id)
		}
	}
	return keyIds
}

// One previewed plan, kept for RevokeDevice.
type sidecarRevokePreview struct {
	derivation *deviceRevokeDerivation
}

// The limits of a Sidecar's in-memory revoke previews.
type sidecarRevokePlanSettings struct {
	// The number of previews kept for this Sidecar, with the oldest dropped first.
	previewMaxCount int
	// How long a removal waits for the member's vault to be read first (identity_revoke_read.go).
	vaultReadTimeout time.Duration
	// How long a member's removal waits for a shared inbox's keys on their way to this device, and how often it looks
	// (config_inbox_keys.go).
	inboxKeyWait time.Duration
	inboxKeyPoll time.Duration
	// How long one look for the keys of all the inboxes of a plan, or of the list of open changes, may take
	// (config_inbox_keys.go, config_member_cosign.go).
	inboxKeyLook time.Duration
	// How long a role's plan, a role change or a cosign waits for api's count of the Team's paid seats
	// (config_member_seats.go).
	teamSeatsLook time.Duration
}

// The preview limits a Sidecar starts with.
func defaultSidecarRevokePlanSettings() *sidecarRevokePlanSettings {
	return &sidecarRevokePlanSettings{previewMaxCount: 32, vaultReadTimeout: 5 * time.Second,
		inboxKeyWait: 10 * time.Second, inboxKeyPoll: time.Second, inboxKeyLook: 5 * time.Second, teamSeatsLook: 5 * time.Second}
}

// The previews a Sidecar holds, in memory only, under their own lock.
type sidecarRevokePlans struct {
	stateLock sync.Mutex
	settings  *sidecarRevokePlanSettings
	// oldest first
	previews []*sidecarRevokePreview
	// Whether this device holds a repo's key, in place of its key client's answer; nil asks that client.
	inboxKeyHeld func(ctx context.Context, repoId Id) error
	// Hands a repo's key on in place of the key client, and says whether another device holds it; nil asks that client.
	inboxKeyHandOn func(ctx context.Context, repoId Id) (bool, error)
	// what a landed revocation hands on (identity_revoke_device.go)
	effects           SidecarRevokeEffects
	effectsVersion    uint64
	localInstallation uint64
	// The enrolled host supplies only cloud effects, independently of an installed local handler.
	cloudHost             deviceCloudRevokeEffects
	hostEnrollment        deviceCloudEnrollment
	cloudEffectEnrollment deviceCloudEnrollment
	// Removing an effect leaves cloud access unconfirmed in the same enrollment.
	cloudKnownEnrollment deviceCloudEnrollment
	cloudAttempts        map[CloudRevokeAttempt]struct{}
	keeping              sidecarRevokeKeeping
}

// Keeps a derived plan for RevokeDevice, replacing one of the same PlanId.
func (self *Sidecar) keepRevokePreview(derivation *deviceRevokeDerivation) {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	if self.revokePlans.settings == nil {
		self.revokePlans.settings = defaultSidecarRevokePlanSettings()
	}
	self.revokePlans.previews = slices.DeleteFunc(self.revokePlans.previews, func(preview *sidecarRevokePreview) bool {
		if preview.derivation.plan.PlanId != derivation.plan.PlanId {
			return false
		}
		if derivation.approvalId == nil {
			derivation.approvalId = preview.derivation.approvalId
		}
		return true
	})
	self.revokePlans.previews = append(self.revokePlans.previews, &sidecarRevokePreview{derivation: derivation})
	if previewMaxCount := self.revokePlans.settings.previewMaxCount; previewMaxCount < len(self.revokePlans.previews) {
		self.revokePlans.previews = self.revokePlans.previews[len(self.revokePlans.previews)-previewMaxCount:]
	}
}

// The preview of planId, nil for one never previewed here or since dropped.
func (self *Sidecar) revokePreview(planId Id) *deviceRevokeDerivation {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	for _, preview := range self.revokePlans.previews {
		if preview.derivation.plan.PlanId == planId {
			return preview.derivation
		}
	}
	return nil
}

// Drops the preview of planId, once it is signed.
func (self *Sidecar) dropRevokePreview(planId Id) {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	self.revokePlans.previews = slices.DeleteFunc(self.revokePlans.previews, func(preview *sidecarRevokePreview) bool {
		return preview.derivation.plan.PlanId == planId
	})
}

// A SidecarRevoke's bytes with no header, as PresenceRequired and ProposalRequired read a statement to be signed.
func deviceRevokeStatement(signerId Id, signedType bridge.SignedType, statement proto.Message) *SidecarStatement {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		body = nil
	}
	return &SidecarStatement{SignerId: signerId, Type: signedType, Body: body}
}

// The since_n of the target's standing compromise revocation, 0 for none: its cascade span that ends at the entry
// that revoked it (SidecarRow.cascades). A later compromise revocation of a device already revoked leaves a span rows
// cannot tell from another cascade's hold, so it is not read here, and a plan from no earlier a since_n then signs
// again, which is idempotent.
func deviceRevokeStandingSince(row *bridge.SidecarRow) uint64 {
	standing := uint64(0)
	for _, span := range row.GetCascades() {
		if span.GetUntil() == row.GetRevokedAt() && (standing == 0 || span.GetFrom() < standing) {
			standing = span.GetFrom()
		}
	}
	return standing
}

// Derives the plan of revoking sidecarId at authority's newest state. sinceFixed is a since_n already settled, by an
// earlier preview or an alarm; else lostAt and sinceN are the person's, as PreviewDeviceRevoke takes them.
func (self *Sidecar) deriveDeviceRevoke(authority SidecarAuthority, identity *SidecarIdentity, sidecarId Id, reason string, lostAt time.Time, sinceN uint64, sinceFixed bool) (*deviceRevokeDerivation, error) {
	refuse := func(code string) (*deviceRevokeDerivation, error) {
		return nil, &DeviceRevokeError{Code: code}
	}
	revokes, ok := authority.(SidecarRevokeAuthority)
	if !ok {
		// whether this device is approval-capable and unsuspended is unknown: it revokes nothing
		return refuse(DeviceRevokeCodeNotCapable)
	}
	own, capable := self.approvalCapableAdmission(authority)
	if !capable || !revokes.ApprovalCapable(identity.SidecarId) || revokes.Suspended(identity.SidecarId) {
		return refuse(DeviceRevokeCodeNotCapable)
	}
	var revokeReason bridge.SidecarRevokeReason
	switch reason {
	case DeviceRevokeLost:
		revokeReason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
	case DeviceRevokeCompromise:
		revokeReason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE
	default:
		return nil, ErrSidecarRevokeReason
	}
	if sidecarId == identity.SidecarId {
		return refuse(DeviceRevokeCodeSelf)
	}
	target := authority.Admission(sidecarId)
	if refuses, ok := authority.(SidecarRefusalAuthority); ok && target == nil {
		// a device of a recovery this one refuses is judged where the log admitted it: only its revocation reverses that
		if past := refuses.PastRefusal(); past != nil {
			if pastRevokes, ok := past.(SidecarRevokeAuthority); ok {
				authority, revokes, target = past, pastRevokes, past.Admission(sidecarId)
			}
		}
	}
	if target == nil || target.Row == nil || 0 < len(target.TagIds) ||
		target.MemberId != own.MemberId && !(reason == DeviceRevokeCompromise && sinceFixed && self.offersRecoveredRevoke(authority, own.MemberId, sidecarId)) {
		return refuse(DeviceRevokeCodeNotOwn)
	}
	pin := authority.Pin()
	if pin == nil {
		return nil, ErrSidecarActNoAuthority
	}
	tip := pin.GetVersion()

	plan := &DeviceRevokePlan{SidecarId: sidecarId, Reason: reason, Items: []DeviceRevokeItem{}}
	derivation := &deviceRevokeDerivation{
		plan:           plan,
		reason:         revokeReason,
		signsRevoke:    true,
		revokedAt:      target.Row.GetRevokedAt(),
		at:             pin,
		targetMemberId: target.MemberId,
		onSignIn:       configRowSignsOut(target.Row),
	}
	standingSinceN := uint64(0)
	if derivation.revokedAt != 0 {
		standingSinceN = deviceRevokeStandingSince(target.Row)
	}

	voidedKeyIds := [][]byte{}
	if revokeReason == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
		// the last position it can start from: after a merge entry of the device's at the tip it is the next one, since nothing
		// else keeps what that entry brought
		last := tip
		if deviceKeepsFrom(authority, sidecarId) == tip+1 {
			last = tip + 1
		}
		if sinceFixed {
			if sinceN == 0 || last < sinceN {
				return refuse(DeviceRevokeCodeSince)
			}
		} else {
			proposed := uint64(0)
			if !lostAt.IsZero() {
				if self.clock.Now().Before(lostAt) {
					return refuse(DeviceRevokeCodeSince)
				}
				proposed = last
				if n, _, found := authority.ProposedSince(lostAt); found {
					proposed = min(n, tip)
				}
			}
			switch {
			case sinceN == 0 && proposed == 0:
				// no loss time and no position: nothing says where P starts
				return refuse(DeviceRevokeCodeSince)
			case sinceN == 0:
				sinceN = proposed
			case last < sinceN || (proposed != 0 && proposed < sinceN):
				return refuse(DeviceRevokeCodeSince)
			}
		}
		plan.SinceN = sinceN
		plan.Loses = deviceRevokeLosesOf(authority, target, sidecarId, sinceN)
		derivation.holdsFirst = tip < sinceN
		if sinceTime, found := revokes.EntryTime(sinceN); found {
			plan.SinceTime = sinceTime
		} else if derivation.holdsFirst {
			plan.SinceTime = deviceKeepsFromTime(authority, sidecarId)
		}
		items, err := sidecarAuthorityCascadeBy(authority, []Id{identity.SidecarId}, sidecarId, sinceN)
		if err != nil {
			return nil, err
		}
		held := map[Id]uint64{sidecarId: sinceN}
		for _, item := range items {
			if item.Effect == DeviceRevokeEffectPark && item.Kind == DeviceRevokeKindDevice {
				if parkedId, err := IdFromBytes(item.Id); err == nil {
					if parkedId == identity.SidecarId {
						return nil, &DeviceRevokeError{Code: DeviceRevokeCodeParksSelf, Position: item.Position}
					}
					held[parkedId] = item.Position
				}
			}
			if item.Effect == DeviceRevokeEffectVoid && item.Kind == DeviceRevokeKindKey {
				voidedKeyIds = append(voidedKeyIds, item.Id)
			}
		}
		plan.Items = append(plan.Items, items...)
		plan.Items = append(plan.Items, deviceRevokeConfirmationItems(authority, own.MemberId, held)...)
		// a standing compromise revocation from no later a since_n already covers this one
		if derivation.revokedAt != 0 && standingSinceN != 0 && standingSinceN <= sinceN {
			derivation.signsRevoke = false
		}
	} else if derivation.revokedAt != 0 {
		// lost adds nothing to a revocation that stands
		derivation.signsRevoke = false
	}
	if derivation.revokedAt != 0 {
		plan.Items = append(plan.Items, DeviceRevokeItem{
			Effect: DeviceRevokeEffectStands, Kind: DeviceRevokeKindRevocation, Id: sidecarId.Bytes(), Position: derivation.revokedAt,
		})
	}

	// each presence or SSH key the target registered that the cascade does not void, offered for KeyRevoke
	for _, key := range revokes.RegisteredKeys(sidecarId) {
		if key.GetRevokedAt() != 0 || slices.ContainsFunc(voidedKeyIds, func(voided []byte) bool { return bytes.Equal(voided, key.GetKeyId()) }) {
			continue
		}
		name := ""
		switch key.GetPurpose() {
		case bridge.KeyPurpose_KEY_PURPOSE_PRESENCE:
			name = "presence"
		case bridge.KeyPurpose_KEY_PURPOSE_SSHSIG:
			name = "ssh"
		}
		plan.Items = append(plan.Items, DeviceRevokeItem{
			Effect: DeviceRevokeEffectKey, Kind: DeviceRevokeKindKey, Id: bytes.Clone(key.GetKeyId()), Name: name, Position: key.GetAt(),
		})
	}

	plan.Signatures = 1
	if derivation.signsRevoke {
		plan.Signatures = max(1, revokes.RevokeSignatures(sidecarId))
	}
	// Presence comes from the log's rule over what the act would sign, never from the caller
	revoke := &bridge.SidecarRevoke{SidecarId: sidecarId.Bytes(), Reason: revokeReason, SinceN: plan.SinceN}
	switch {
	case derivation.signsRevoke:
		plan.Presence = authority.PresenceRequired(deviceRevokeStatement(identity.SidecarId, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke))
		if (1 < plan.Signatures || derivation.holdsFirst) && !plan.Presence {
			plan.Presence = authority.PresenceRequired(deviceRevokeStatement(identity.SidecarId, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: sidecarId.Bytes()}))
		}
	default:
		plan.Presence = authority.PresenceRequired(deviceRevokeStatement(identity.SidecarId, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{}))
	}
	// what is lost is said by the key origin's sheet, which stands in front of the passkey alone
	plan.Presence = plan.Presence || plan.Loses != nil && self.asksInBrowser()
	names := self.deviceNames()
	plan.Name = names[sidecarId]
	nameDeviceRevokeItems(plan.Items, names)
	plan.PlanId = deviceRevokePlanId(&deviceRevokePlanIdFields{
		sidecarId:      sidecarId,
		revokedAt:      derivation.revokedAt,
		standingSinceN: standingSinceN,
		reason:         revokeReason,
		sinceN:         plan.SinceN,
		signatures:     plan.Signatures,
		presence:       plan.Presence,
		keyIds:         derivation.keyIds(),
		loses:          plan.Loses.digest(),
	})
	return derivation, nil
}

// Gives each device row the name its device has, for a person to read. A plan is known by its ids: no name is in PlanId,
// and one that changes after the preview changes nothing that is signed.
func nameDeviceRevokeItems(items []DeviceRevokeItem, names map[Id]string) {
	for i := range items {
		if items[i].Kind != DeviceRevokeKindDevice || items[i].Name != "" {
			continue
		}
		if sidecarId, err := IdFromBytes(items[i].Id); err == nil {
			items[i].Name = names[sidecarId]
		}
	}
}

// The confirmations a sidecar of P gave from the position P held it, on the member's devices and the devices P parks,
// each as a void row naming the confirmed device and the confirmation's entry, in position order: what DESIGN-DETAILS
// 5.2.2's confirmation history shows a person of who lifted or confirmed what.
func deviceRevokeConfirmationItems(authority SidecarAuthority, memberId Id, held map[Id]uint64) []DeviceRevokeItem {
	admissions := map[Id]*AclSidecar{}
	for _, admission := range authority.MemberDevices(memberId) {
		if admission != nil && admission.Row != nil {
			if sidecarId, err := IdFromBytes(admission.Row.GetSidecarId()); err == nil {
				admissions[sidecarId] = admission
			}
		}
	}
	for sidecarId := range held {
		if admissions[sidecarId] == nil {
			if admission := authority.Admission(sidecarId); admission != nil && admission.Row != nil {
				admissions[sidecarId] = admission
			}
		}
	}
	items := []DeviceRevokeItem{}
	for sidecarId, admission := range admissions {
		for _, confirmation := range admission.Row.GetConfirmations() {
			if kind := confirmation.GetKind(); kind == configRecordAdmitted || kind == configRecordLeft {
				// where the device was admitted before, no confirmation
				continue
			}
			signerId, err := IdFromBytes(confirmation.GetSigner())
			if err != nil {
				continue
			}
			if from, inP := held[signerId]; inP && from <= confirmation.GetAt() {
				name := "admission_confirm"
				if confirmation.GetKind() == 2 {
					name = "owner_confirm"
				}
				items = append(items, DeviceRevokeItem{
					Effect: DeviceRevokeEffectVoid, Kind: DeviceRevokeKindConfirmation, Id: sidecarId.Bytes(), Name: name, Position: confirmation.GetAt(),
				})
			}
		}
	}
	slices.SortFunc(items, func(a DeviceRevokeItem, b DeviceRevokeItem) int {
		if a.Position != b.Position {
			if a.Position < b.Position {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.Id, b.Id)
	})
	return items
}

// The shared inboxes whose keys may go with the devices plan revokes or parks, looked at once: the person reads them
// before confirming, and a lost or stolen device is not kept a member while its keys are looked for. None where this
// device reads no verified config.
func (self *Sidecar) previewInboxKeys(ctx context.Context, plan *DeviceRevokePlan) []DeviceRevokeItem {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil
	}
	leavingIds := []Id{plan.SidecarId}
	for _, item := range plan.Items {
		if item.Effect == DeviceRevokeEffectPark && item.Kind == DeviceRevokeKindDevice {
			if parkedId, err := IdFromBytes(item.Id); err == nil {
				leavingIds = append(leavingIds, parkedId)
			}
		}
	}
	// where the caller's time is over, as after a slow look at the cloud, the plan still names what may be lost
	inboxes, _ := self.inboxKeysAfter(ctx, state, leavingIds, nil, 0)
	items := []DeviceRevokeItem{}
	for _, inbox := range inboxes {
		if inbox.Moved {
			items = append(items, DeviceRevokeItem{
				Effect: DeviceRevokeEffectLose, Kind: DeviceRevokeKindMoved, Id: inbox.RepoId.Bytes(), Name: strings.TrimSpace(inbox.Keys + " " + inbox.Name),
			})
			continue
		}
		items = append(items, DeviceRevokeItem{
			Effect: DeviceRevokeEffectLose, Kind: DeviceRevokeKindInbox, Id: inbox.RepoId.Bytes(), Name: inbox.Kind() + " " + inbox.Keys,
		})
	}
	return items
}

// The plan of revoking sidecarId, another of this member's devices, as reason, "lost" or "compromise". For
// compromise, lostAt is the loss time the person gives, whose first entry at or after it is the proposed since_n, and
// sinceN a position the person moved it to, 0 for the proposed one; lost ignores both. Answers a *DeviceRevokeError
// with §5.6's code for every refusal, ErrSidecarDevicesPrecondition while Locked or Unenrolled, and
// ErrSidecarActNoAuthority while no verified state is installed. Signs nothing; the plan is kept for RevokeDevice.
func (self *Sidecar) PreviewDeviceRevoke(ctx context.Context, sidecarId Id, reason string, lostAt time.Time, sinceN uint64) (*DeviceRevokePlan, error) {
	derivation, err := self.previewDeviceRevoke(sidecarId, reason, lostAt, sinceN)
	if err != nil {
		return nil, err
	}
	plan := self.previewCloudRevoke(ctx, derivation)
	plan.Items = append(plan.Items, self.previewInboxKeys(ctx, plan)...)
	plan.SignOut = self.planSignOut(ctx, derivation)
	return plan, nil
}

// PreviewDeviceRevoke's plan as the log gives it, kept for RevokeDevice.
func (self *Sidecar) previewDeviceRevoke(sidecarId Id, reason string, lostAt time.Time, sinceN uint64) (*deviceRevokeDerivation, error) {
	identity, authority, cloudScope, err := self.deviceRevokeState()
	if err != nil {
		return nil, err
	}
	if err := self.checkRevokeMoving(sidecarId, reason); err != nil {
		return nil, err
	}
	derivation, err := self.deriveDeviceRevoke(authority, identity, sidecarId, reason, lostAt, sinceN, false)
	if err != nil {
		return nil, err
	}
	derivation.cloudScope = cloudScope
	self.keepRevokePreview(derivation)
	return derivation, nil
}
