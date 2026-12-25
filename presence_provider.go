//go:build !ios_extension && !sidecar_http

// Presence keys and their registration (MCP-M3-09; D-MCP-19, I-8, FS-124, FS-28), on every leg that holds a member's
// config but the iOS network extension and the sidecar_http leg, which is no member device, so a host's
// authenticator and the protected page's browser one (sidecar_page) register through one flow (page-member-presence,
// CO-48: the page Worker's own requests take PRESENCE, §16.6). The daemon's prompt, its authenticator and revocation
// stay in daemon_presence.go:
//
//	register  RegisterPresenceKey: §16.6's register row, on a person's confirmation alone (ur keys add-presence on
//	          /dev/tty, ur login's offer, the protected page's confirmation), never a harness's word: a consented,
//	          approval-capable device signs the new key's KeyRegister, carrying the key's own signature over the body
//	          before field 9 (QD-086), and the act's countersignature where this device registered a live key, which
//	          the act takes from the log's presence row, never from a caller. KeyRegister.attestation stays empty: no
//	          client asks for a statement or passes one on, no device checks one, and every key shows as a presence
//	          key, with no other label (owner decision 608)
//	list      PresenceKeys: the member's live presence keys, each with its registering device and position
//
// A webauthn-es256 proof verifies only from an origin of §16.6's list, read from the client data's origin alone: a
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
	// webauthn-es256 or ecdsa-p256-sha256.
	Alg bridge.KeyAlg
	// A SEC 1 uncompressed point, 65 bytes (QD-445).
	PublicKey []byte
}

// A platform authenticator holding presence keys (§16.6's profiles). Safe for concurrent use.
type PresenceProvider interface {
	// Makes a new key under its profile, asking the person as its creation does.
	Register(ctx context.Context) (*PresenceKeyHandle, error)
	// Whether it holds the key of keyId.
	Holds(keyId []byte) bool
	// One assertion of keyId over message, asking the person afresh, never a reused authentication: for
	// webauthn-es256 the authenticator_data and client_data_json of a webauthn.get whose challenge is
	// base64url(SHA-256(message)), and the DER signature over authenticator_data || SHA-256(client_data_json); for
	// ecdsa-p256-sha256 the DER signature over SHA-256(message). key_id and signature are set in the evidence. An
	// error when the person refused, the bound passed or the key failed.
	Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error)
	// Takes the key off the authenticator where it can; a key it does not hold is no error.
	Remove(keyId []byte) error
}

var (
	// No presence authenticator is set on this host.
	ErrPresenceUnavailable = errors.New("no presence authenticator on this host")
	// The authenticator holds no live presence key this sidecar registered for its member.
	ErrPresenceNoKey = errors.New("this host holds no live presence key of this sidecar's member")
	// What a registration's authenticator answered is no §16.6 presence key.
	ErrPresenceKeyInvalid = errors.New("the authenticator's key is no presence key")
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

// Waits until this device's own log holds an act's entries, for at most ActFollowTimeout: the service that ordered them
// may be the network's store on another device, and the log follows it a moment later, so without the wait the list a
// person reads right after their act would not show it. The act landed either way, so a wait that ends first is no error.
func (self *Sidecar) followAct(ctx context.Context, pins []*bridge.AuthPin) {
	through := uint64(0)
	for _, pin := range pins {
		through = max(through, pin.GetVersion())
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || through <= authority.client.Pin().GetVersion() {
		return
	}
	timeout := self.settings.ActFollowTimeout
	if timeout <= 0 {
		timeout = DefaultSidecarSettings().ActFollowTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := authority.client.WaitFor(waitCtx, through); err != nil {
		self.log.Infof("[identity]the act at %d landed, and this device's log does not hold it yet: %s", through, err)
	}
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
// nothing was signed. Answers the key as ur keys ls lists it, its position 0 until it lands.
func (self *Sidecar) RegisterPresenceKey(ctx context.Context, provider PresenceProvider, origin SidecarActOrigin, check SidecarPresenceCheck) (*SidecarPresenceKey, error) {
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
	// the person is asked at the authenticator, for the new key and again for its proof: each asking has an end of its
	// own, outside the bound of the request ctx carries (§5.8; QD-518)
	asking := func() (context.Context, func()) {
		askCtx, cancel := context.WithTimeout(ctx, self.settings.Ingest.PresencePromptTimeout)
		resume := pauseRequest(ctx)
		return askCtx, func() {
			resume()
			cancel()
		}
	}
	handle, err := func() (*PresenceKeyHandle, error) {
		askCtx, answered := asking()
		defer answered()
		return provider.Register(askCtx)
	}()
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
	if _, err := presenceSignedKeyAlg(handle.Alg); err != nil || len(handle.PublicKey) != 65 ||
		len(handle.KeyId) == 0 || configKeyIdMaxByteCount < len(handle.KeyId) {
		return nil, fmt.Errorf("%w: alg %s, key_id %d bytes, public key %d bytes", ErrPresenceKeyInvalid, handle.Alg, len(handle.KeyId), len(handle.PublicKey))
	}
	notAfter := self.clock.Now().Add(self.settings.Mcp.PresenceKeyLifetime)
	register := &protocol.KeyRegister{
		MemberId:  own.MemberId.Bytes(),
		KeyId:     bytes.Clone(handle.KeyId),
		Alg:       handle.Alg,
		PublicKey: bytes.Clone(handle.PublicKey),
		Purpose:   bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
		NotAfter:  notAfter.UnixMilli(),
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
		askCtx, answered := asking()
		defer answered()
		evidence, err := provider.Assert(askCtx, bytes.Clone(handle.KeyId), bridge.SignedBytes(PresenceKeyProofPurpose, bridge.SignedType_SIGNED_KEY_REGISTER, prefix))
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
	if err := VerifyPresenceRegistration(parsed, &bridge.Signed{Body: body, Type: uint32(bridge.SignedType_SIGNED_KEY_REGISTER)}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
	}
	pins, err := act.Run(ctx, check)
	if err != nil && !errors.Is(err, ErrSidecarActPending) {
		return nil, err
	}
	signed = true
	self.followAct(ctx, pins)
	key := &SidecarPresenceKey{
		KeyId:                bytes.Clone(handle.KeyId),
		Alg:                  handle.Alg,
		RegisteringSidecarId: identity.SidecarId,
		NotAfter:             time.UnixMilli(notAfter.UnixMilli()),
		Held:                 true,
	}
	if 0 < len(pins) && pins[0] != nil {
		key.Position = pins[0].GetVersion()
	}
	return key, err
}
