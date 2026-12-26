//go:build !ios_extension && !sidecar_http

// The browser's authenticator as the page Worker reaches it (page_member_presence.go's sessions): a PresenceProvider
// whose Register and Assert are ceremonies the protected top-level page runs, and the key origin's sealed store,
// which keeps each enrolled credential's id under the key_id its KeyRegister names. The authenticator keeps the
// private key, so nothing here holds one, and the id is all that is stored:
//
//	create   a fresh challenge and user handle go to the page, and the answer's client data must be a create of that
//	         challenge, same-origin (no crossOrigin, no topOrigin) and from an origin of §16.6's list
//	         (CheckWebAuthnRegistrationClientData); its key must be an ECDSA P-256 SubjectPublicKeyInfo. The key_id is
//	         the first KeyIdByteCount bytes of the credential id's SHA-256, as the FIDO provider's, and the mapping
//	         is staged before anything is signed, so a KeyRegister that lands has its credential, and one that signs
//	         nothing has it removed again (RegisterPresenceKey removes the key)
//	assert   the challenge is SHA-256 of the native bytes given, the credential the one stored for the key_id; the
//	         answer must name that credential and carry a get of that challenge, bounded fields: same-origin for a new
//	         key's proof, and for a decision also from the key origin's own document (owner decision 1437), which the
//	         native check alone tells. The evidence is then verified by the native checks (origin, RP, UP and UV, the
//	         signature against the key row) before anything is signed
//
// A new key's proof and a countersignature are separate ceremonies, each its own click. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sealed store's class and directory for the page's credential ids, narrowed by this device's sidecar id.
const (
	pagePresenceStoreClass     = "page-presence"
	pagePresenceStoreDirectory = "page-presence"
)

// Turns on the page's browser presence, store being the key origin's sealed store of this network (the Worker's
// instance). The page's own requests then show enroll or ready instead of unavailable.
func (self *PageApprovalChannel) EnablePresence(store SidecarStore) error {
	if store == nil || !self.settings.Presence.valid() {
		return errInvalidSettings
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.presence = &pagePresenceBrowser{sidecar: self.sidecar, store: store, settings: self.settings.Presence}
	return nil
}

// The browser presence host over the key origin's store.
type pagePresenceBrowser struct {
	sidecar  *Sidecar
	store    SidecarStore
	settings PagePresenceSettings
}

// This device's credential directory.
func (self *pagePresenceBrowser) credentials() (SidecarStore, error) {
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	return self.store.Directory(pagePresenceStoreDirectory+"/"+identity.SidecarId.String(), pagePresenceStoreClass)
}

// The credential id stored for keyId; ErrPresenceNoKey where none is.
func (self *pagePresenceBrowser) credentialId(keyId []byte) ([]byte, error) {
	if len(keyId) != self.settings.KeyIdByteCount {
		return nil, ErrPresenceNoKey
	}
	store, err := self.credentials()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(hex.EncodeToString(keyId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrPresenceNoKey
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	credentialId, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.CredentialIdMaxByteCount)+1))
	if err != nil {
		return nil, err
	}
	// the stored id must still be the one its key_id names
	if len(credentialId) == 0 || self.settings.CredentialIdMaxByteCount < len(credentialId) ||
		!bytes.Equal(self.keyId(credentialId), keyId) {
		return nil, fmt.Errorf("%w: a stored credential id does not match its key_id", ErrSidecarStoreFailed)
	}
	return credentialId, nil
}

// The key_id a credential's KeyRegister names.
func (self *pagePresenceBrowser) keyId(credentialId []byte) []byte {
	digest := sha256.Sum256(credentialId)
	return bytes.Clone(digest[:self.settings.KeyIdByteCount])
}

// Whether this browser holds a live presence key of this device: its credential id is stored for the key's key_id.
func (self *pagePresenceBrowser) held() bool {
	_, err := self.sidecar.heldPresenceKey(&pagePresenceProvider{browser: self})
	return err == nil
}

// This device and its member, where it is a consented, approval-capable device that may register a key.
func (self *pagePresenceBrowser) standing() (Id, Id, error) {
	_, identity, own, err := self.sidecar.presenceStanding()
	if err != nil {
		return Id{}, Id{}, err
	}
	return identity.SidecarId, own.MemberId, nil
}

// §16.6's register row over session's ceremonies, the live key's check covering the KeyRegister where the log asks.
func (self *pagePresenceBrowser) enroll(ctx context.Context, session *pagePresenceSession) error {
	_, err := self.sidecar.RegisterPresenceKey(ctx, &pagePresenceProvider{browser: self, session: session},
		SidecarActConfirmed, self.check(session))
	return err
}

// The first live key of this device the browser holds, asserted over each message through session's ceremony, as
// the daemon's prompt does over its authenticator.
func (self *pagePresenceBrowser) check(session *pagePresenceSession) SidecarPresenceCheck {
	provider := &pagePresenceProvider{browser: self, session: session}
	return func(message []byte) (*bridge.WebAuthnEvidence, error) {
		key, err := self.sidecar.heldPresenceKey(provider)
		if err != nil {
			return nil, err
		}
		evidence, err := provider.Assert(session.ctx, bytes.Clone(key.GetKeyId()), bytes.Clone(message))
		if err != nil {
			return nil, err
		}
		answered := proto.Clone(evidence).(*bridge.WebAuthnEvidence)
		answered.KeyId = bytes.Clone(key.GetKeyId())
		return answered, nil
	}
}

// What the act with these countersigned bytes signs, with the names of the devices it is about.
func (self *pagePresenceBrowser) signs(message []byte) []PresenceActSign {
	signs := slices.Clone(self.sidecar.presenceSigns.of(message))
	if !slices.ContainsFunc(signs, func(sign PresenceActSign) bool { return sign.SidecarId != "" }) {
		return signs
	}
	names := self.sidecar.deviceNames()
	for i := range signs {
		if sidecarId, err := ParseId(signs[i].SidecarId); err == nil {
			signs[i].SidecarName = names[sidecarId]
		}
	}
	return signs
}

// The browser's authenticator for one session's ceremonies; with no session it only reads what is held.
type pagePresenceProvider struct {
	browser *pagePresenceBrowser
	session *pagePresenceSession
	// the key_id this provider's Register staged, whose first assertion is its proof of possession
	staged []byte
}

// The create ceremony (the file header's create row), staging the new credential's id before anything is signed.
func (self *pagePresenceProvider) Register(ctx context.Context) (*PresenceKeyHandle, error) {
	if self.session == nil {
		return nil, ErrPresenceUnavailable
	}
	settings := &self.browser.settings
	random := make([]byte, settings.CreateChallengeByteCount+settings.UserIdByteCount)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	challenge := random[:settings.CreateChallengeByteCount]
	answer, err := self.session.ask(PagePresenceCeremony{
		Operation: PagePresenceCreate,
		Challenge: bytes.Clone(challenge),
		UserId:    bytes.Clone(random[settings.CreateChallengeByteCount:]),
	})
	if err != nil {
		return nil, err
	}
	if len(answer.CredentialId) == 0 || settings.CredentialIdMaxByteCount < len(answer.CredentialId) ||
		len(answer.PublicKeySpki) == 0 || settings.PublicKeySpkiMaxByteCount < len(answer.PublicKeySpki) ||
		len(answer.AuthenticatorData) != 0 || len(answer.Signature) != 0 ||
		!self.browser.clientDataMatches(answer.ClientDataJson, PagePresenceCreate, challenge) {
		return nil, ErrPagePresenceAnswer
	}
	if err := bridge.CheckWebAuthnRegistrationClientData(answer.ClientDataJson); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPagePresenceAnswer, err)
	}
	parsed, err := x509.ParsePKIXPublicKey(answer.PublicKeySpki)
	if err != nil {
		return nil, ErrPagePresenceAnswer
	}
	publicKey, ok := parsed.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		return nil, ErrPagePresenceAnswer
	}
	point, err := publicKey.Bytes()
	if err != nil {
		return nil, ErrPagePresenceAnswer
	}
	keyId := self.browser.keyId(answer.CredentialId)
	store, err := self.browser.credentials()
	if err != nil {
		return nil, err
	}
	writer, err := store.Create(hex.EncodeToString(keyId))
	if err != nil {
		return nil, err
	}
	defer writer.Close()
	if _, err := writer.Write(answer.CredentialId); err != nil {
		return nil, err
	}
	if err := writer.Commit(); err != nil {
		return nil, err
	}
	self.staged = keyId
	// a browser asks for attestation none and answers none (QD-1035)
	return &PresenceKeyHandle{KeyId: bytes.Clone(keyId), Alg: bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256, PublicKey: point}, nil
}

// Whether a credential id is stored for keyId.
func (self *pagePresenceProvider) Holds(keyId []byte) bool {
	_, err := self.browser.credentialId(keyId)
	return err == nil
}

// The get ceremony (the file header's assert row): the new key's proof where keyId is the one Register staged, else
// an enrolled key's assertion.
func (self *pagePresenceProvider) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	if self.session == nil {
		return nil, ErrPresenceUnavailable
	}
	credentialId, err := self.browser.credentialId(keyId)
	if err != nil {
		return nil, err
	}
	operation := PagePresenceDecide
	if self.staged != nil && bytes.Equal(self.staged, keyId) {
		operation = PagePresenceProveRegistration
	}
	challenge := sha256.Sum256(message)
	answer, err := self.session.ask(PagePresenceCeremony{
		Operation:    operation,
		Challenge:    challenge[:],
		CredentialId: bytes.Clone(credentialId),
		Signs:        self.browser.signs(message),
	})
	if err != nil {
		return nil, err
	}
	settings := &self.browser.settings
	if !bytes.Equal(answer.CredentialId, credentialId) || len(answer.PublicKeySpki) != 0 ||
		len(answer.AuthenticatorData) < 37 || settings.AuthenticatorDataMaxByteCount < len(answer.AuthenticatorData) ||
		len(answer.Signature) < settings.SignatureMinByteCount || settings.SignatureMaxByteCount < len(answer.Signature) ||
		!self.browser.clientDataMatches(answer.ClientDataJson, operation, challenge[:]) {
		return nil, ErrPagePresenceAnswer
	}
	return &bridge.WebAuthnEvidence{
		KeyId:             bytes.Clone(keyId),
		AuthenticatorData: bytes.Clone(answer.AuthenticatorData),
		ClientDataJson:    bytes.Clone(answer.ClientDataJson),
		Signature:         bytes.Clone(answer.Signature),
	}, nil
}

// Forgets keyId's credential id. WebAuthn deletes no credential from a page, so the authenticator may keep it unused.
func (self *pagePresenceProvider) Remove(keyId []byte) error {
	store, err := self.browser.credentials()
	if err != nil {
		return err
	}
	return store.Remove(hex.EncodeToString(keyId))
}

// Whether data is operation's client data over challenge, within its bound, and from a same-origin, top-level ceremony
// where a key is made. Which origins a decision may come from, framed or not, is the native verifiers' to check.
func (self *pagePresenceBrowser) clientDataMatches(data []byte, operation string, challenge []byte) bool {
	kind := "webauthn.get"
	if operation == PagePresenceCreate {
		kind = "webauthn.create"
	}
	if len(data) == 0 || self.settings.ClientDataMaxByteCount < len(data) {
		return false
	}
	var clientData struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		CrossOrigin bool   `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	return json.Unmarshal(data, &clientData) == nil && clientData.Type == kind &&
		clientData.Challenge == base64.RawURLEncoding.EncodeToString(challenge) &&
		(operation == PagePresenceDecide || !clientData.CrossOrigin && clientData.TopOrigin == "")
}
