//go:build !ios_extension && !sidecar_http

// The proof that a person turned automatic approvals on in a browser (DESIGN-COMPUTE §27.10; owner decision 1432).
//
// An app and ur ask the person themselves, so what they write counts. A browser runs a page's program, and a script on
// that page could ask it to write. So a browser's version that turns them on carries the countersignature of the
// person's passkey over exactly this change, and every device that reads the setting checks it:
//
//	names    the network, the member, their vault, the browser, the version of the explanation that was shown, the version
//	         of the settings this one replaces, the time, and random bytes
//	where    approvals_proof in the member's harness config, beside the setting, sealed like all of it
//	key      a WebAuthn presence key that this browser registered for its member, live when it wrote (§7.9)
//	once     it counts for the one version that directly follows the one it names, written within five minutes. It stays
//	         good there: a later version of a browser that leaves the setting alone is held against the versions below it,
//	         down to one that a proof or an app's own write stands behind
//	else     the setting reads as ask and the explanation as not acknowledged, until the person says so in an app or with
//	         the passkey. Nothing else in the file is held back, and no later write of another setting makes it count
//
// Turning them off, or to ask, takes no proof. A Team that forbids them stays above all of this.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The file's key that holds the proof of the version it stands in.
	safetyApprovalProofKey = "approvals_proof"
	// What the presence key signs, and its body's version.
	safetyApprovalProofPurpose = "approvals-auto"
	safetyApprovalProofVersion = 1
	// How far the version that carries a proof may stand from the question the person answered.
	safetyApprovalProofAge = 5 * time.Minute
	// How many versions below one of a browser a read goes through for the one that turned the setting on, and how many
	// it asks for at a time.
	safetyApprovalProofMaxCount  = 256
	safetyApprovalProofPageCount = 16
)

// One proof, as the file holds it: what the reader can't know, and the passkey's assertion.
type safetyApprovalProof struct {
	Version           int    `json:"version"`
	Base              uint64 `json:"base"`
	Disclosure        uint32 `json:"disclosure"`
	TimeMillis        int64  `json:"time_ms"`
	Nonce             []byte `json:"nonce"`
	KeyId             []byte `json:"key_id"`
	AuthenticatorData []byte `json:"authenticator_data"`
	ClientDataJson    []byte `json:"client_data_json"`
	Signature         []byte `json:"signature"`
}

// What the passkey confirms, each part fixed in size: the format's version, the random bytes, the network, the member,
// the vault, the browser, the version of the settings that this one replaces, 0 for none, the explanation's version and
// the time.
func (self *safetyApprovalProof) body(networkId, memberId, vaultId, sidecarId Id) []byte {
	body := append([]byte{safetyApprovalProofVersion}, self.Nonce...)
	for _, id := range []Id{networkId, memberId, vaultId, sidecarId} {
		body = append(body, id.Bytes()...)
	}
	body = binary.BigEndian.AppendUint64(body, self.Base)
	body = binary.BigEndian.AppendUint32(body, self.Disclosure)
	return binary.BigEndian.AppendUint64(body, uint64(self.TimeMillis))
}

// Has the person's passkey confirm that automatic approvals turn on in the version that follows base, with the
// explanation's version disclosure, and gives the edit that carries the proof.
func (self *Sidecar) proveSafetyApprovals(ctx context.Context, vaultId Id, base uint64, disclosure uint32) (*MemberHarnessConfigEdit, error) {
	if self == nil {
		return nil, fmt.Errorf("%w: nobody to ask", ErrSidecarActPresence)
	}
	proof := &safetyApprovalProof{
		Version: safetyApprovalProofVersion, Base: base, Disclosure: disclosure, TimeMillis: self.clock.Now().UnixMilli(),
	}
	evidence, err := self.askHarnessSavePresence(ctx, &HarnessSaveStep{Save: HarnessSaveApprovals, Facts: approvalsOnFacts()}, safetyApprovalProofPurpose,
		func(nonce harnessSaveNonce, networkId, memberId, sidecarId Id) []byte {
			proof.Nonce = nonce[:]
			return proof.body(networkId, memberId, vaultId, sidecarId)
		})
	if err != nil {
		return nil, err
	}
	if len(evidence.GetClientDataJson()) == 0 {
		// a reader takes a passkey's assertion alone
		return nil, fmt.Errorf("%w: no passkey", ErrSidecarActPresence)
	}
	proof.KeyId, proof.Signature = evidence.GetKeyId(), evidence.GetSignature()
	proof.AuthenticatorData, proof.ClientDataJson = evidence.GetAuthenticatorData(), evidence.GetClientDataJson()
	value, err := json.Marshal(proof)
	if err != nil {
		return nil, err
	}
	return &MemberHarnessConfigEdit{Path: []string{safetyApprovalProofKey}, Value: value}, nil
}

// One version of the settings file as the check of a later one sees it.
type safetyApprovalStep struct {
	version *EvsHistoryVersion
	// the file as it was written, nil for one that is removed, gone or doesn't read
	read  *MemberHarnessConfigRead
	proof *safetyApprovalProof
}

// The step of a version whose file reads as read.
func newSafetyApprovalStep(version *EvsHistoryVersion, read *MemberHarnessConfigRead) *safetyApprovalStep {
	step := &safetyApprovalStep{version: version}
	if read == nil || read.Source != MemberHarnessConfigSourceFile {
		return step
	}
	step.read = read
	if raw, held := read.Key(safetyApprovalProofKey); held {
		proof := &safetyApprovalProof{}
		if json.Unmarshal(raw, proof) == nil {
			step.proof = proof
		}
	}
	return step
}

// Whether the step's own proof stands behind it. replaced gives the number of the version directly below it, 0 for none,
// and is asked only where the proof doesn't name the number right below, as after a removal.
func (self *safetyApprovalStep) isProven(place *memberHarnessConfigPlace, replaced func() (uint64, error)) (bool, error) {
	proof := self.proof
	if proof == nil || proof.Version != safetyApprovalProofVersion || len(proof.Nonce) != len(harnessSaveNonce{}) || len(proof.ClientDataJson) == 0 ||
		proof.Disclosure == 0 || proof.Disclosure != safetyApprovalAcknowledgedVersion(self.read) {
		return false, nil
	}
	if age := self.version.Time.Sub(time.UnixMilli(proof.TimeMillis)); age < -safetyApprovalProofAge || safetyApprovalProofAge < age {
		return false, nil
	}
	sidecarId := self.version.SignerSidecarId
	key := place.authority.PresenceKey(proof.KeyId, sidecarId, place.memberId, self.version.Time)
	if key == nil {
		return false, nil
	}
	if VerifyBrowserPresenceCountersignature(&bridge.Signed{
		Body:     proof.body(place.authority.NetworkId(), place.memberId, place.vaultId, sidecarId),
		SignerId: sidecarId.Bytes(),
		Type:     uint32(bridge.SignedType_SIGNED_HUMAN_INPUT),
		Webauthn: &bridge.WebAuthnEvidence{
			KeyId: proof.KeyId, AuthenticatorData: proof.AuthenticatorData, ClientDataJson: proof.ClientDataJson, Signature: proof.Signature, ActSize: 1,
		},
	}, safetyApprovalProofPurpose, key) != nil {
		return false, nil
	}
	if proof.Base+1 == self.version.Version {
		return true, nil
	}
	base, err := replaced()
	return err == nil && base == proof.Base, err
}

// The versions below one of a browser, newest first and starting with that one, as far as reads went down them. One that
// was kept never changes.
type safetyApprovalTrail struct {
	steps []*safetyApprovalStep
	last  *EvsHistory
	// nothing more stands below, or nobody says what does
	isEnd bool
}

// The trails of a store's vaults, each of the version read last.
type safetyApprovalTrails struct {
	stateLock sync.Mutex
	trails    map[Id]*safetyApprovalTrail
}

// The trail that starts at version, which reads as read, and the steps of the vault's trail before, by push, since a
// version's bytes never change.
func (self *safetyApprovalTrails) from(vaultId Id, version *EvsHistoryVersion, read *MemberHarnessConfigRead) (*safetyApprovalTrail, map[Id]*safetyApprovalStep) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	known := map[Id]*safetyApprovalStep{}
	if held := self.trails[vaultId]; held != nil {
		if top := held.steps[0].version; top.Version == version.Version && top.PushId == version.PushId {
			return held, known
		}
		for _, step := range held.steps {
			known[step.version.PushId] = step
		}
	}
	return &safetyApprovalTrail{steps: []*safetyApprovalStep{newSafetyApprovalStep(version, read)}}, known
}

// Keeps the vault's trail.
func (self *safetyApprovalTrails) keep(vaultId Id, trail *safetyApprovalTrail) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.trails == nil {
		self.trails = map[Id]*safetyApprovalTrail{}
	}
	self.trails[vaultId] = trail
}

// Whether a person stands behind what version, a browser's that reads as read, says of automatic approvals: its own
// proof, or a version below it that already said as much and is proven or an app's own, with none between them that took
// it back. See the file header.
func (self *MemberHarnessConfig) isApprovalsProven(ctx context.Context, place *memberHarnessConfigPlace, version *EvsHistoryVersion, read *MemberHarnessConfigRead) (bool, error) {
	trail, known := self.approvalTrails.from(place.vaultId, version, read)
	defer func() { self.approvalTrails.keep(place.vaultId, trail) }()
	step := func(i int) (*safetyApprovalStep, error) {
		for len(trail.steps) <= i && !trail.isEnd {
			longer, err := self.lengthenApprovalTrail(ctx, place, trail, known)
			if err != nil {
				return nil, err
			}
			trail = longer
		}
		if len(trail.steps) <= i {
			return nil, nil
		}
		return trail.steps[i], nil
	}
	for i := range safetyApprovalProofMaxCount {
		current, err := step(i)
		if err != nil || current == nil {
			return false, err
		}
		if current.version.Ignored {
			continue
		}
		if current.read == nil || safetyApprovalTurnedOn(current.read, read) {
			// it was off here
			return false, nil
		}
		if !place.writer(current.version.SignerSidecarId) {
			continue
		}
		if !place.authority.Browser(current.version.SignerSidecarId) {
			return true, nil
		}
		isProven, err := current.isProven(place, func() (uint64, error) {
			below, err := step(i + 1)
			if err != nil || below == nil {
				return 0, err
			}
			return below.version.Version, nil
		})
		if err != nil || isProven {
			return isProven, err
		}
	}
	return false, nil
}

// The trail with the next versions below it, twice as many each time, their bytes read side by side.
func (self *MemberHarnessConfig) lengthenApprovalTrail(ctx context.Context, place *memberHarnessConfigPlace, trail *safetyApprovalTrail,
	known map[Id]*safetyApprovalStep) (*safetyApprovalTrail, error) {
	top := trail.steps[0].version
	longer := &safetyApprovalTrail{steps: slices.Clone(trail.steps)}
	ask := &EvsReadArgs{Path: MemberHarnessConfigPath, VersionCount: min(len(trail.steps), safetyApprovalProofPageCount), After: trail.last}
	if ask.After == nil {
		if top.Version <= 1 {
			longer.isEnd = true
			return longer, nil
		}
		ask.Version = top.Version - 1
	}
	history, err := place.vault.History(ctx, ask)
	if errors.Is(err, ErrEvsPathAbsent) {
		longer.isEnd = true
		return longer, nil
	}
	if err != nil {
		return nil, err
	}
	if history == nil || len(history.Versions) == 0 {
		longer.isEnd = true
		return longer, nil
	}
	steps, errs := make([]*safetyApprovalStep, len(history.Versions)), make([]error, len(history.Versions))
	var group sync.WaitGroup
	for i, version := range history.Versions {
		if step := known[version.PushId]; step != nil && step.version.Version == version.Version {
			steps[i] = step
			continue
		}
		steps[i] = &safetyApprovalStep{version: version}
		if version.Removed || version.Ignored {
			continue
		}
		group.Go(func() {
			read, err := self.readVersionAt(ctx, place, MemberHarnessConfigPath, &MemberHarnessConfigRead{Version: version.Version})
			switch {
			case err == nil:
				steps[i] = newSafetyApprovalStep(version, read)
			case errors.Is(err, ErrEvsCollected), errors.Is(err, ErrEvsContentLost), errors.Is(err, ErrEvsPathAbsent), errors.Is(err, ErrEvsKeyMissing):
				// nothing brings its bytes back, so nothing below it is reached either
			default:
				errs[i] = err
			}
		})
	}
	group.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	longer.steps, longer.last, longer.isEnd = append(longer.steps, steps...), history, !history.More()
	return longer, nil
}

// Holds read, a browser's version with nobody behind what it says of automatic approvals, to ask, and to their
// explanation not acknowledged, both named as the person's to answer.
func (self *MemberHarnessConfigRead) holdApprovals() {
	hold := func(path []string, value json.RawMessage) {
		name, writerId := (&memberSetting{path: path}).name(), self.WriterSidecarId
		self.Unconfirmed = slices.DeleteFunc(slices.Clone(self.Unconfirmed), func(entry *MemberHarnessConfigUnconfirmed) bool { return entry.Name == name })
		self.Unconfirmed = append(self.Unconfirmed, &MemberHarnessConfigUnconfirmed{
			Name: name, Value: value, SidecarId: &writerId, TimeMillis: self.TimeMillis, Reason: MemberSettingUnproven,
		})
	}
	hold([]string{harnessApprovalsKey}, harnessModelsJson(map[string]string{"mode": safetyApprovalModeAsk}))
	disclosures := []string{computeDisclosureAckKeyCompute, computeDisclosureAckKeyDisclosures}
	raw, _ := self.Key(disclosures...)
	if value, err := harnessJsonSplice(raw, 0, len(raw), []string{safetyApprovalDisclosureId}, nil); err == nil {
		hold(disclosures, bytes.Clone(value))
	}
	self.show()
}
