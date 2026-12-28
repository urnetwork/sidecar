// §10.4's admission and §10.9's verdicts, the part of the member checks every other part rests on (KEYS-M2-19,
// DESIGN-DETAILS 6.2.3 and 6.7): a signer is admitted only through the log, its identity key is the one the log admits
// for its sidecar_id, and each check of a rotation or a delivery answers one GkmVerdict, judged at the object's own
// pin, never at this device's tip (R1).
//
//	pin        the identity key the log admits for a sidecar is its pin, which a revoked sidecar keeps for what it
//	           signed before
//	judged     a pin above the state waits (ErrGkmAuthAhead, an error and never a refusal); one before what this
//	           reader retains is not judged and counts against no one, so its verdict passes with NotJudged set;
//	           one off the chain is invalid and a fork
//
// A reading: §7.9 keeps A_k only for a day or two of entries while a generation lives up to 30 days, so a device meets
// objects whose pins it no longer retains as a matter of course, a late joiner's first generation among them. Such an
// object passes, as gkm_gate.go reads the same pin for coverage: the members that held the log then judged it when it
// was new, and this device's own rotations and deliveries are still fenced at its own pin (R4 to R6), where nothing
// unjudged can carry a non-holder forward.
//
// They are pure functions over GkmAuthView, on every leg. Nothing here creates, derives or unwraps a key but
// GkmUseDelivery's delivery, which the ladder's own functions hook.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The skew a member allows a statement's time past its own clock (§10.9's time rows): 60 s, a value every member
// holds alike, since a looser member would adopt what a stricter one still waits for.
const GkmMemberClockSkew = 60 * time.Second

var (
	// A statement's time is past this device's clock and skew: it waits and is judged again, and never poisons,
	// since a skewed rotator can pass gkm's 10 minutes (§10.9's time row).
	ErrGkmTimeAhead = errors.New("gkm: a statement's time is ahead of this clock")
)

// Why a check refused, as an alarm names it. Opaque words only (I-13).
type GkmRefusalReason string

const (
	GkmRefusalNone GkmRefusalReason = ""
	// The pin lies off this device's chain: invalid, and a fork alarm.
	GkmRefusalFork GkmRefusalReason = "auth_off_chain"
	// A pin below a floor, the parent's (R2).
	GkmRefusalPinFloor GkmRefusalReason = "pin_below_floor"
	// The statement or body is not what its object says.
	GkmRefusalMalformed GkmRefusalReason = "malformed"
	// The rotation's signer may not rotate.
	GkmRefusalSigner GkmRefusalReason = "signer"
	// parent_commitment, the generation number or the ids do not chain.
	GkmRefusalChain GkmRefusalReason = "chain"
	// holders_sha256 differs from this device's recomputation.
	GkmRefusalHolders GkmRefusalReason = "holders"
	// The cause is not the one the state requires.
	GkmRefusalCause GkmRefusalReason = "cause"
	// A time below the parent's or the generation's, or a drop key's life out of bounds.
	GkmRefusalTime GkmRefusalReason = "time"
	// A delivery to a recipient outside the holders it is judged against, or by a signer that may not deliver.
	GkmRefusalDelivery GkmRefusalReason = "delivery"
	// This device's records of the repo are of another log than its state (gkm_log.go).
	GkmRefusalLog GkmRefusalReason = "other_log"
)

// What a member check answers of one rotation or delivery. The zero value passes.
type GkmVerdict struct {
	// A check failed: never adopt the object, never encrypt to its generation, and alarm refused.
	Refused bool
	// The generation a refusal poisons (§10.9's poisoned row): never seal to it again, and rotate at once with
	// cause REMOVE. 0 for none.
	Poisoned uint64
	// The object's pin lies before what this reader retains: not judged and held against no one. It passes.
	NotJudged bool
	// The pin is off this device's chain: head_alarm (fork), with Refused.
	Fork   bool
	Reason GkmRefusalReason
	// What failed, for the alarm's text: ids and positions only.
	Detail string
}

// Whether the object may be adopted or used: not refused. One this reader could not judge passes.
func (self GkmVerdict) Passed() bool {
	return !self.Refused
}

// A refusal for reason.
func gkmRefuse(reason GkmRefusalReason, format string, args ...any) GkmVerdict {
	return GkmVerdict{Refused: true, Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// §10.9's judged row for one pin: the state at it, or why nothing is judged there. A pin above the tip is an error
// to wait on; one off the chain a refusal and a fork; one not retained a verdict that judges nothing.
func gkmJudgedView(view GkmAuthView, pin *bridge.AuthPin) (GkmAuthView, GkmVerdict, error) {
	if view == nil {
		return nil, GkmVerdict{}, fmt.Errorf("%w: no verified state", ErrGkmUnavailable)
	}
	if pin == nil || pin.GetVersion() == 0 || len(pin.GetChain()) != gkmAuthChainByteCount {
		return nil, gkmRefuse(GkmRefusalMalformed, "no auth pin"), nil
	}
	at, err := view.At(pin)
	switch {
	case err == nil:
		return at, GkmVerdict{}, nil
	case errors.Is(err, ErrGkmAuthAhead):
		return nil, GkmVerdict{}, gkmPinAhead(pin.GetVersion(), "pin %d above the state's %d", pin.GetVersion(), view.Pin().GetVersion())
	case errors.Is(err, ErrGkmAuthNotRetained):
		return nil, GkmVerdict{NotJudged: true, Detail: fmt.Sprintf("pin %d before what is retained", pin.GetVersion())}, nil
	}
	verdict := gkmRefuse(GkmRefusalFork, "pin %d off the chain", pin.GetVersion())
	verdict.Fork = true
	return nil, verdict, nil
}

// §10.9's time rows: a statement's time against this clock. Ahead of it by more than the skew waits.
func gkmCheckNotAhead(timeMs int64, now time.Time) error {
	if now.Add(GkmMemberClockSkew).UnixMilli() < timeMs {
		return fmt.Errorf("%w: %d ms", ErrGkmTimeAhead, timeMs-now.UnixMilli())
	}
	return nil
}

// Whether a row is a member device: untagged, naming a member, and not ephemeral.
func gkmRowMemberDevice(row *bridge.SidecarRow) bool {
	return row != nil && len(row.GetTagIds()) == 0 && len(row.GetMemberId()) == len(Id{}) && !row.GetEphemeral()
}

// Whether a row is a device of the member.
func gkmRowDeviceOf(row *bridge.SidecarRow, memberId Id) bool {
	return gkmRowMemberDevice(row) && bytes.Equal(row.GetMemberId(), memberId.Bytes())
}

// Whether a row is a read_only device's (D-TEAM-24): it signs no rotation and no delivery.
func gkmRowReadOnly(row *bridge.SidecarRow) bool {
	return row != nil && row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0
}

// Whether a row stands at its state: admitted, and neither revoked nor parked.
func gkmRowStanding(row *bridge.SidecarRow) bool {
	return row != nil && row.GetRevokedAt() == 0 && row.GetParkedAt() == 0
}

// The identity keys a state admits, as ParseGenRotate and ParseGkmDelivery ask for them: a signer the state never
// admitted fails authentication.
func GkmIdentityKeys(view GkmAuthView) GkmIdentityKeyFunction {
	return func(signerId Id) ([]byte, error) {
		if view != nil {
			if key := view.IdentityKey(signerId); 0 < len(key) {
				return key, nil
			}
		}
		return nil, fmt.Errorf("%w: signer %s is not admitted", ErrGkmAuthentication, signerId)
	}
}

// A ReaderKey gkm serves for sidecarId, held to the identity key the state admits for it and to §10.5's readerkey
// row at timeMs, so a key a server or another sidecar forged seals nothing (S3).
func GkmAdmittedReaderKey(view GkmAuthView, signed *bridge.Signed, sidecarId Id, timeMs int64) (*GkmReaderKey, error) {
	identityKey, err := GkmIdentityKeys(view)(sidecarId)
	if err != nil {
		return nil, err
	}
	return CheckGkmReaderKey(signed, sidecarId, identityKey, timeMs)
}

// Whether the sidecar holds the repo's key at the state and time as a member device or an uncovered agent, or reads it
// through a Delegation among the holders that covers it (§10.9's signer rows: "in it or covered by a Delegation in
// it").
func gkmHolderOrCovered(view GkmAuthView, holders GkmHolders, repoId Id, sidecarId Id, at time.Time) bool {
	if holders.Contains(GkmHolderLeaf, sidecarId.Bytes()) || holders.Contains(GkmHolderAgent, sidecarId.Bytes()) {
		return true
	}
	row := view.SidecarRow(sidecarId)
	if row == nil || len(row.GetDelegationId()) == 0 || !holders.Contains(GkmHolderDelegation, row.GetDelegationId()) {
		return false
	}
	// the Delegation is a holder, and the sidecar still reads the repo under it
	_, reads := gkmFindId(view.RepoReadersAt(repoId, at), sidecarId)
	return reads
}

// Whether ids, in any order, holds id.
func gkmFindId(ids []Id, id Id) (int, bool) {
	for index, candidate := range ids {
		if candidate == id {
			return index, true
		}
	}
	return -1, false
}

// Whether the sidecar writes the repo at the state.
func gkmWrites(view GkmAuthView, repoId Id, sidecarId Id) bool {
	_, writes := gkmFindId(view.RepoWriters(repoId), sidecarId)
	return writes
}

// Whether a repo's group follows §7.9's leaves rule rather than data seats: the config's and a team directory's.
func gkmGroupLeafRanked(repo *protocol.AclRepo) bool {
	return repo != nil && aclRepoKindLeafRanked(repo.GetKind())
}
