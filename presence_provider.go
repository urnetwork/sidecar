//go:build !ios_extension && !sidecar_http

// Presence keys and their registration (MCP-M3-09; D-MCP-19, I-8, FS-124, FS-28), on every leg that holds a member's
// config but the iOS network extension and the sidecar_http leg, which is no member device, so a host's
// authenticator and the protected page's browser one (sidecar_page) register through one flow (page-member-presence,
// CO-48: the page Worker's own requests take PRESENCE, §16.6). The daemon's prompt and its authenticator stay in
// daemon_presence.go:
//
//	register  RegisterPresenceKey: §16.6's register row, on a person's confirmation alone (ur keys add-presence on
//	          /dev/tty, ur login's offer, the protected page's confirmation), never a harness's word: a consented,
//	          approval-capable device signs the new key's KeyRegister, carrying the key's own signature over the body
//	          before field 9 (QD-086), and the act's countersignature where this device registered a live key, which
//	          the act takes from the log's presence row, never from a caller. What the authenticator's client
//	          answered as the key's attestation (QD-730's map) is checked by VerifyPresenceAttestation first: one it
//	          refuses registers nothing, and the label it reads is answered with the key (QD-885). A browser asks for
//	          attestation none and answers none (QD-1035). The label changes no authorization, and nothing stores
//	          it: the statement stays in the KeyRegister, and a reader's release labels it again
//	list      PresenceKeys: the member's live presence keys, each with its registering device and position;
//	          HeldPresenceKeyId, the one of this device's the authenticator holds; PendingPresenceKeyIds, those this
//	          device signed a registration or a revocation of that has not landed, so nobody makes a second key
//	          meanwhile or takes a key on its way out for a lost one
//	remove    RemovePresenceKey: §16.6's remove row for a presence key, on a phone as on a computer. The daemon's
//	          RevokePresenceKey is it, and takes the member's SSH keys besides
//
// A WebAuthn key's proof verifies only from an origin of §16.6's list, read from the client data's origin alone: a
// browser ceremony runs in the protected top-level https://ur.io document, and one a frame of another origin ran is
// refused whatever top origin it names. A failed or refused check signs nothing. A key the authenticator made for a
// registration that then signed nothing is taken off it again. Nothing here holds a private key: the authenticator
// keeps it, so nothing calls testHookSecret. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A presence key the authenticator made, as its KeyRegister names it.
type PresenceKeyHandle struct {
	// The authenticator's name for it, at most 64 bytes: a credential id, or a hash of the key.
	KeyId []byte
	// webauthn-es256, webauthn-rs256 or ecdsa-p256-sha256.
	Alg bridge.KeyAlg
	// A SEC 1 uncompressed point, 65 bytes (QD-445), or for webauthn-rs256 the RSA modulus (bridge.CheckPresencePublicKey).
	PublicKey []byte
	// KeyRegister.attestation's bytes for a webauthn-es256 key: EncodePresenceAttestation's map of the create ceremony's
	// attestation object and its client data, the clientDataJSON a platform API returned or the JSON a CTAP2 client
	// hashed (QD-730). The object is the authenticator's own, statement included, where its format is one §16.6 names
	// (QD-885): one that verifies and chains to no pinned root still registers, labelled asserted.
	// Empty for an ecdsa-p256-sha256 or webauthn-rs256 key, which carries none, and for a client that kept none.
	Attestation []byte
}

// A platform authenticator holding presence keys (§16.6's profiles). Safe for concurrent use.
type PresenceProvider interface {
	// Makes a new key under its profile, asking the person as its creation does.
	Register(ctx context.Context) (*PresenceKeyHandle, error)
	// Whether it holds the key of keyId.
	Holds(keyId []byte) bool
	// One assertion of keyId over message, asking the person afresh, never a reused authentication: for
	// a WebAuthn key the authenticator_data and client_data_json of a webauthn.get whose challenge is
	// base64url(SHA-256(message)), and the signature over authenticator_data || SHA-256(client_data_json); for
	// ecdsa-p256-sha256 the DER signature over SHA-256(message). key_id and signature are set in the evidence. An
	// error when the person refused, the bound passed or the key failed.
	Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error)
	// Takes the key off the authenticator where it can; a key it does not hold is no error.
	Remove(keyId []byte) error
}

// A provider whose own prompt shows words, so that the person reads there what they sign: a Mac app's, over
// LocalAuthentication. An app asks it once, where every other provider's prompt follows the computer's unlock
// (approvals_unlock.go).
type PresenceWordsProvider interface {
	PresenceProvider
	// Assert, its prompt showing words.
	AssertWords(ctx context.Context, keyId []byte, message []byte, words string) (*bridge.WebAuthnEvidence, error)
}

var (
	// No presence authenticator is set on this host.
	ErrPresenceUnavailable = errors.New("no presence authenticator on this host")
	// The authenticator holds no live presence key this sidecar registered for its member.
	ErrPresenceNoKey = errors.New("this host holds no live presence key of this sidecar's member")
	// What a registration's authenticator answered is no §16.6 presence key.
	ErrPresenceKeyInvalid = errors.New("the authenticator's key is no presence key")
)

// A provider's error that says why its key signed nothing, for a page to say it in its own words. Any other error is a
// failure.
type PresenceRefusal interface {
	error
	// One of PresenceRefused, PresenceLockedOut and PresenceUnsupported.
	PresenceRefused() string
}

const (
	// The person said no, or nobody answered in time.
	PresenceRefused = "refused"
	// The key takes no more tries.
	PresenceLockedOut = "locked_out"
	// No key here that checks who the person is.
	PresenceUnsupported = "unsupported"
)

// This sidecar's member and standing to register or revoke a key: a consented, approval-capable device (§16.6's
// register row). ErrSidecarApprovalNotEligible where it is not.
func (self *Sidecar) presenceStanding() (SidecarAuthority, *SidecarIdentity, *AclSidecar, error) {
	authority := self.authority()
	if authority == nil {
		return nil, nil, nil, ErrSidecarActNoAuthority
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, nil, nil, ErrSidecarNoIdentity
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok || !authority.Consented(identity.SidecarId, own.MemberId) {
		return authority, identity, nil, fmt.Errorf("%w: only a consented, approval-capable device registers or removes a key", ErrSidecarApprovalNotEligible)
	}
	return authority, identity, own, nil
}

// The first live key, by key_id, this sidecar registered for its member that provider holds.
func (self *Sidecar) heldPresenceKey(provider PresenceProvider) (*bridge.KeyRow, error) {
	authority := self.authority()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	keys := slices.Clone(authority.LiveKeys(identity.SidecarId))
	slices.SortFunc(keys, func(a *bridge.KeyRow, b *bridge.KeyRow) int { return bytes.Compare(a.GetKeyId(), b.GetKeyId()) })
	for _, key := range keys {
		if key.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_PRESENCE && provider.Holds(key.GetKeyId()) {
			return key, nil
		}
	}
	return nil, ErrPresenceNoKey
}

// One assertion over message by the key of this sidecar's that provider holds, asked for until ctx ends. A provider that
// shows words shows these, "" for none.
func (self *Sidecar) assertHeldPresence(ctx context.Context, provider PresenceProvider, message []byte, words string) (*bridge.WebAuthnEvidence, error) {
	if provider == nil {
		return nil, ErrPresenceUnavailable
	}
	key, err := self.heldPresenceKey(provider)
	if err != nil {
		return nil, err
	}
	assert := provider.Assert
	if shows, ok := provider.(PresenceWordsProvider); ok && words != "" {
		assert = func(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
			return shows.AssertWords(ctx, keyId, message, words)
		}
	}
	evidence, err := assert(ctx, bytes.Clone(key.GetKeyId()), bytes.Clone(message))
	if err != nil {
		return nil, err
	}
	if evidence == nil || len(evidence.GetSignature()) == 0 {
		return nil, fmt.Errorf("%w: the authenticator answered no signature", ErrSidecarActPresence)
	}
	answered := proto.Clone(evidence).(*bridge.WebAuthnEvidence)
	answered.KeyId = bytes.Clone(key.GetKeyId())
	return answered, nil
}

// The same approver side, which approves by a key that provider holds too, where a desktop app asks (record_approval_key.go);
// nil for a computer that has none. The receiver is not changed.
func (self *ApprovalApprover) WithPresence(provider PresenceProvider) *ApprovalApprover {
	clone := self.clone()
	clone.keyHeld = nil
	if provider != nil && self.sidecar != nil {
		clone.keyHeld = func() bool {
			_, err := self.sidecar.heldPresenceKey(provider)
			return err == nil
		}
	}
	return clone
}

// The key_id a presence check of this sidecar's asks provider for: its first live key provider holds. ErrPresenceNoKey
// for none.
func (self *Sidecar) HeldPresenceKeyId(provider PresenceProvider) ([]byte, error) {
	if provider == nil {
		return nil, ErrPresenceUnavailable
	}
	key, err := self.heldPresenceKey(provider)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(key.GetKeyId()), nil
}

// The key_ids of the presence keys this sidecar signed a KeyRegister of and those it signed a KeyRevoke of, each still
// being posted, in id order. A revoked key may be an SSH one.
func (self *Sidecar) PendingPresenceKeyIds() (registered [][]byte, revoked [][]byte, err error) {
	pendings, err := self.pendingStatements()
	if err != nil {
		return nil, nil, err
	}
	now := self.statementTime().UnixMilli()
	for _, pending := range pendings {
		if pending.notAfterMs <= now {
			continue
		}
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(pending.signed, signed); err != nil {
			return nil, nil, ErrSidecarStoreFailed
		}
		switch bridge.SignedType(signed.GetType()) {
		case bridge.SignedType_SIGNED_KEY_REGISTER:
			register := &protocol.KeyRegister{}
			if err := proto.Unmarshal(signed.GetBody(), register); err != nil {
				return nil, nil, ErrSidecarStoreFailed
			}
			if register.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_PRESENCE {
				registered = append(registered, bytes.Clone(register.GetKeyId()))
			}
		case bridge.SignedType_SIGNED_KEY_REVOKE:
			revoke := &protocol.KeyRevoke{}
			if err := proto.Unmarshal(signed.GetBody(), revoke); err != nil {
				return nil, nil, ErrSidecarStoreFailed
			}
			revoked = append(revoked, bytes.Clone(revoke.GetKeyId()))
		}
	}
	return registered, revoked, nil
}

// One of the member's live presence keys, as ur keys ls lists it.
type SidecarPresenceKey struct {
	KeyId []byte
	Alg   bridge.KeyAlg
	// The device that registered it, and the log position its KeyRegister landed at; 0 while it waits to land.
	RegisteringSidecarId Id
	Position             uint64
	NotAfter             time.Time
	// Whether this host's authenticator holds it.
	Held bool
	// What this release reads of the key's attestation (§16.6's labels), set by the registration that just checked it
	// and 0 for a key listed from the state, whose row keeps no statement to read one from.
	Label PresenceLabel
}

// The member's live presence keys, by registering device then key_id, each marked held where provider, nil for none,
// holds it.
func (self *Sidecar) PresenceKeys(provider PresenceProvider) ([]*SidecarPresenceKey, error) {
	authority, _, own, err := self.presenceStanding()
	if err != nil {
		return nil, err
	}
	devices := authority.MemberDevices(own.MemberId)
	slices.SortFunc(devices, func(a *AclSidecar, b *AclSidecar) int {
		return bytes.Compare(a.Row.GetSidecarId(), b.Row.GetSidecarId())
	})
	keys := []*SidecarPresenceKey{}
	for _, device := range devices {
		deviceId, err := IdFromBytes(device.Row.GetSidecarId())
		if err != nil {
			continue
		}
		rows := slices.Clone(authority.LiveKeys(deviceId))
		slices.SortFunc(rows, func(a *bridge.KeyRow, b *bridge.KeyRow) int { return bytes.Compare(a.GetKeyId(), b.GetKeyId()) })
		for _, row := range rows {
			if !bytes.Equal(row.GetMemberId(), own.MemberId.Bytes()) {
				continue
			}
			keys = append(keys, &SidecarPresenceKey{
				KeyId:                bytes.Clone(row.GetKeyId()),
				Alg:                  row.GetAlg(),
				RegisteringSidecarId: deviceId,
				Position:             row.GetAt(),
				NotAfter:             time.UnixMilli(row.GetNotAfter()),
				Held:                 provider != nil && provider.Holds(row.GetKeyId()),
			})
		}
	}
	return keys, nil
}

// §16.6's register row for a new key of provider's: on the person's confirmation alone, a KeyRegister of this sidecar's
// member carrying the key's own proof, signed as an act, countersigned by check where the log covers it (a live key
// this device registered). A first presence key needs no check. The new key is taken off the authenticator again when
// nothing was signed. Answers the key as ur keys ls lists it, its position 0 until it lands, with the label this
// release reads of its attestation, once this device's own log holds it live: whoever asked reads the keys next.
func (self *Sidecar) RegisterPresenceKey(ctx context.Context, provider PresenceProvider, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarPresenceKey, error) {
	return self.registerPresenceKey(ctx, provider, origin, check, presenceReleaseAttestationRoots())
}

// RegisterPresenceKey with the attestation checked against roots, the release's for every caller but a test, which
// pins fixture roots.
func (self *Sidecar) registerPresenceKey(
	ctx context.Context,
	provider PresenceProvider,
	origin SidecarActOrigin,
	check SidecarPresenceCheck,
	roots *presenceAttestationRoots,
) (*SidecarPresenceKey, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	if provider == nil {
		return nil, ErrPresenceUnavailable
	}
	_, identity, own, err := self.presenceStanding()
	if err != nil {
		return nil, err
	}
	act, err := self.newAct(origin)
	if err != nil {
		return nil, err
	}
	handle, err := provider.Register(ctx)
	if err != nil {
		return nil, err
	}
	signed := false
	defer func() {
		if !signed {
			if err := provider.Remove(handle.KeyId); err != nil {
				self.log.Warningf("[presence]a key registered for nothing was not removed from the authenticator: %s", err)
			}
		}
	}()
	keyAlg, err := presenceSignedKeyAlg(handle.Alg)
	if err != nil || bridge.CheckPresencePublicKey(keyAlg, handle.PublicKey) != nil ||
		len(handle.KeyId) == 0 || configKeyIdMaxByteCount < len(handle.KeyId) {
		return nil, fmt.Errorf("%w: alg %s, key_id %d bytes, public key %d bytes", ErrPresenceKeyInvalid, handle.Alg, len(handle.KeyId), len(handle.PublicKey))
	}
	notAfter := self.clock.Now().Add(self.settings.Mcp.PresenceKeyLifetime)
	register := &protocol.KeyRegister{
		MemberId:    own.MemberId.Bytes(),
		KeyId:       bytes.Clone(handle.KeyId),
		Alg:         handle.Alg,
		PublicKey:   bytes.Clone(handle.PublicKey),
		Attestation: bytes.Clone(handle.Attestation),
		Purpose:     bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
		NotAfter:    notAfter.UnixMilli(),
	}
	// the device about to sign refuses an attestation the check refuses, never signing it as asserted, and keeps the
	// label of one it takes (§16.6's labels; QD-885)
	label, err := verifyPresenceRegisterAttestation(
		register,
		roots,
		DefaultPresenceAttestationSettings(),
		time.UnixMilli(self.clock.Now().UnixMilli()),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPresenceKeyInvalid, err)
	}
	// QD-086: the new key signs the body before field 9, header included, which AddSealed has set by now
	err = act.AddSealed(bridge.SignedType_SIGNED_KEY_REGISTER, register, func(header *bridge.StatementHeader, statement proto.Message) error {
		keyRegister := statement.(*protocol.KeyRegister)
		keyRegister.KeySignature = nil
		keyRegister.KeyWebauthn = nil
		prefix, err := proto.MarshalOptions{Deterministic: true}.Marshal(keyRegister)
		if err != nil {
			return err
		}
		evidence, err := provider.Assert(ctx, bytes.Clone(handle.KeyId), bridge.SignedBytes(PresenceKeyProofPurpose, bridge.SignedType_SIGNED_KEY_REGISTER, prefix))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
		}
		keyRegister.KeySignature = bytes.Clone(evidence.GetSignature())
		if len(evidence.GetAuthenticatorData()) != 0 || len(evidence.GetClientDataJson()) != 0 {
			keyRegister.KeyWebauthn = &bridge.WebAuthnEvidence{
				AuthenticatorData: bytes.Clone(evidence.GetAuthenticatorData()),
				ClientDataJson:    bytes.Clone(evidence.GetClientDataJson()),
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// the proof covers the bytes the act signs, which every verifier slices at field 9
	body := act.statements[len(act.statements)-1].body
	parsed := &protocol.KeyRegister{}
	if err := proto.Unmarshal(body, parsed); err != nil {
		return nil, err
	}
	verify := VerifyPresenceRegistration
	if own.Row.GetCapabilities()&configCapabilityBrowser != 0 {
		verify = VerifyBrowserPresenceRegistration
	}
	if err := verify(parsed, &bridge.Signed{Body: body, Type: uint32(bridge.SignedType_SIGNED_KEY_REGISTER)}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
	}
	pins, err := act.Run(ctx, check)
	if err != nil && !errors.Is(err, ErrSidecarActPending) {
		return nil, err
	}
	signed = true
	key := &SidecarPresenceKey{
		KeyId:                bytes.Clone(handle.KeyId),
		Alg:                  handle.Alg,
		RegisteringSidecarId: identity.SidecarId,
		NotAfter:             time.UnixMilli(notAfter.UnixMilli()),
		Held:                 true,
		Label:                label,
	}
	if 0 < len(pins) && pins[0] != nil {
		key.Position = pins[0].GetVersion()
	}
	if err == nil {
		err = self.awaitPresenceKeys(ctx, pins)
	}
	return key, err
}

// Waits, one follow long at most, until this device's own log holds the change of its keys that api took at pins.
// ErrSidecarActPending where it doesn't by then: the change stands, and SidecarEventPresenceKeys tells when it is here.
func (self *Sidecar) awaitPresenceKeys(ctx context.Context, pins []*bridge.AuthPin) error {
	version := uint64(0)
	for _, pin := range pins {
		version = max(version, pin.GetVersion())
	}
	client := (*ConfigClient)(nil)
	if follower := self.ConfigFollower(); follower != nil {
		client = follower.Client()
	}
	if version == 0 || client == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, client.settings.FollowTimeout)
	defer cancel()
	if _, err := client.WaitFor(ctx, version); err != nil {
		return fmt.Errorf("%w: this device's log doesn't hold the key's entry yet: %w", ErrSidecarActPending, err)
	}
	return nil
}

// Tells the screens that show or ask an approval key of each entry that changes one, whichever device signed it.
func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if entry != nil && !entry.PastHold && slices.ContainsFunc(entry.Effects, changesPresenceKeys) {
			sidecar.emitEvent(SidecarEvent{Kind: SidecarEventPresenceKeys})
		}
	})
}

// Whether effect registers a presence key, or revokes a key: a KeyRevoke names no purpose.
func changesPresenceKeys(effect *SidecarAuthorityEffect) bool {
	switch effect.Type {
	case bridge.SignedType_SIGNED_KEY_REVOKE:
		return true
	case bridge.SignedType_SIGNED_KEY_REGISTER:
		register := &protocol.KeyRegister{}
		return proto.Unmarshal(effect.Body, register) == nil && register.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_PRESENCE
	}
	return false
}

// §16.6's remove row for a presence key of the member's: on the person's confirmation alone, its KeyRevoke, from a
// device that registered a live presence key of its own, countersigned by check. ErrSidecarApprovalUnknown for a key
// that is no live one of the member's. provider, nil for none, drops the key once the revocation is signed.
func (self *Sidecar) RemovePresenceKey(ctx context.Context, keyId []byte, provider PresenceProvider, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	authority, identity, own, err := self.presenceStanding()
	if err != nil {
		return err
	}
	keys, err := self.PresenceKeys(nil)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(keys, func(key *SidecarPresenceKey) bool { return bytes.Equal(key.KeyId, keyId) }) {
		return fmt.Errorf("%w: no live key of member %s has that key_id", ErrSidecarApprovalUnknown, own.MemberId)
	}
	ownKeys := authority.LiveKeys(identity.SidecarId)
	if !slices.ContainsFunc(ownKeys, func(key *bridge.KeyRow) bool { return key.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_PRESENCE }) {
		return fmt.Errorf("%w: a presence key is removed only from a device that registered a live one of its own", ErrSidecarApprovalNotEligible)
	}
	return self.revokeMemberKey(ctx, keyId, provider, origin, check)
}

// The KeyRevoke of keyId, which the caller found this device may sign, countersigned by check where the log covers
// it, then provider's removal of the key.
func (self *Sidecar) revokeMemberKey(ctx context.Context, keyId []byte, provider PresenceProvider, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{KeyId: bytes.Clone(keyId)}); err != nil {
		return err
	}
	pins, err := act.Run(ctx, check)
	if err != nil && !errors.Is(err, ErrSidecarActPending) {
		return err
	}
	if provider != nil && provider.Holds(keyId) {
		if removeErr := provider.Remove(keyId); removeErr != nil {
			self.log.Warningf("[presence]a revoked key stays on the authenticator: %s", removeErr)
		}
	}
	if err == nil {
		err = self.awaitPresenceKeys(ctx, pins)
	}
	return err
}
