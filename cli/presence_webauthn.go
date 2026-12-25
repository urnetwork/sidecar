package cli

// A computer's own WebAuthn as ur daemon's presence provider (§16.6's webauthn-es256 and webauthn-rs256 profiles; owner
// decision 1272): Windows Hello through webauthn.dll (presence_windows.go). The authenticator picks the kind of key,
// ES256 where it makes one and RS256 on the many computers that make no other.
//
// The system's prompt names ur.io and can show no words of ours, so this provider is no sidecar.PresenceWordsProvider:
// the computer's unlock, with the words and the code of the request, comes first (approvals_unlock.go).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// COSE's values for a webauthn-rs256 key (RFC 8812, RFC 8230), beside presence_fido.go's for ES256.
const (
	urWebauthnCoseRs256      int64 = -257
	urWebauthnCoseKeyTypeRsa int64 = 3
	// the file of key_ids' credential ids under <state>/presence
	urWebauthnCredentialsName = "webauthn.json"
)

// The exponent every webauthn-rs256 key has.
var urWebauthnRsaExponent = []byte{1, 0, 1}

// The HRESULTs of webauthn.dll that urWebauthnRefusalOf names, as webauthn.h lists them at WebAuthNGetErrorName.
const (
	urWebauthnNotSupported      uint32 = 0x80070032
	urWebauthnTimeout           uint32 = 0x800705b4
	urWebauthnCancelled         uint32 = 0x800704c7
	urWebauthnKeyNotFound       uint32 = 0x80090011
	urWebauthnKeyNotSupported   uint32 = 0x80090029
	urWebauthnDeviceNotFound    uint32 = 0x80090035
	urWebauthnCancelledByPerson uint32 = 0x80090036
)

// The system's WebAuthn answered no key and no signature.
type urWebauthnError struct {
	code uint32
}

func (self *urWebauthnError) Error() string {
	return fmt.Sprintf("the computer's authenticator refused: %#x", self.code)
}

// The system's WebAuthn for rp ur.io, with user verification required: presence_windows.go's, and a test's. A call that
// asks the person ends its prompt when ctx ends.
type urWebauthnCalls interface {
	// Whether the computer's own authenticator can ask who the person is: on Windows, whether Windows Hello is set up.
	isSetUp() (bool, error)
	// Makes a key of the first of coseAlgs that the authenticator makes, and gives the authenticator data that names it.
	makeCredential(ctx context.Context, clientData []byte, userId []byte, coseAlgs []int64) ([]byte, error)
	// The authenticator data and the signature.
	getAssertion(ctx context.Context, clientData []byte, credentialId []byte) ([]byte, []byte, error)
	// No error where the system lets no program delete one.
	deleteCredential(credentialId []byte) error
}

type urWebauthnProvider struct {
	settings    *urFidoSettings
	calls       urWebauthnCalls
	credentials *urPresenceCredentials
	random      io.Reader
	log         sidecar.Logger
}

var _ sidecar.PresenceProvider = (*urWebauthnProvider)(nil)

// A provider over calls, its credentials file in directory.
func newUrWebauthnProvider(directory string, calls urWebauthnCalls, settings *urFidoSettings, log sidecar.Logger) *urWebauthnProvider {
	return &urWebauthnProvider{
		settings: settings,
		calls:    calls,
		credentials: &urPresenceCredentials{
			path:           filepath.Join(directory, urWebauthnCredentialsName),
			keyIdByteCount: settings.KeyIdByteCount,
			log:            log,
		},
		random: rand.Reader,
		log:    log,
	}
}

// See urPresenceReasoner.
func (self *urWebauthnProvider) presenceReason() string {
	isSetUp, err := self.calls.isSetUp()
	switch {
	case err != nil:
		self.log.Warningf("[presence]the computer's authenticator does not say whether it is set up: %s", err)
		return urPresenceUnsupportedId
	case !isSetUp:
		return urPresenceNoPasscodeId
	}
	return ""
}

// See PresenceProvider. A refusal whose reason an app can name is a urPresenceRefusal.
func (self *urWebauthnProvider) Register(ctx context.Context) (*sidecar.PresenceKeyHandle, error) {
	challenge := make([]byte, self.settings.ChallengeByteCount)
	userId := make([]byte, self.settings.UserIdByteCount)
	if _, err := io.ReadFull(self.random, challenge); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(self.random, userId); err != nil {
		return nil, err
	}
	clientData := urPresenceClientData(urPresenceCreateType, challenge)
	authenticatorData, err := self.calls.makeCredential(ctx, clientData, userId, []int64{urFidoCoseEs256, urWebauthnCoseRs256})
	if err != nil {
		return nil, urWebauthnRefusalOf(err, sidecar.ErrPresenceUnavailable)
	}
	credential, err := urPresenceAttestedCredential(authenticatorData, self.settings)
	if err != nil {
		return nil, err
	}
	keyId, attestation, err := func() ([]byte, []byte, error) {
		// a webauthn-rs256 registration carries no attestation
		var attestation []byte
		if credential.alg == bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256 {
			var err error
			if attestation, err = urFidoNoneAttestation(authenticatorData, clientData); err != nil {
				return nil, nil, err
			}
		}
		keyId, err := self.credentials.keep(credential.credentialId)
		return keyId, attestation, err
	}()
	if err != nil {
		self.deleteCredential(credential.credentialId)
		return nil, err
	}
	return &sidecar.PresenceKeyHandle{KeyId: keyId, Alg: credential.alg, PublicKey: credential.publicKey, Attestation: attestation}, nil
}

// See PresenceProvider: whether this provider made the key. One that the person has since taken out of the system's own
// list is found missing when it is asked to sign.
func (self *urWebauthnProvider) Holds(keyId []byte) bool {
	_, ok := self.credentials.credentialId(keyId)
	return ok
}

// See PresenceProvider. A refusal whose reason an app can name is a urPresenceRefusal.
func (self *urWebauthnProvider) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	credentialId, ok := self.credentials.credentialId(keyId)
	if !ok {
		return nil, sidecar.ErrPresenceNoKey
	}
	clientData := urPresenceClientData(urPresenceGetType, message)
	authenticatorData, signature, err := self.calls.getAssertion(ctx, clientData, credentialId)
	if err != nil {
		return nil, urWebauthnRefusalOf(err, sidecar.ErrPresenceNoKey)
	}
	if err := urFidoCheckFlags(authenticatorData); err != nil {
		return nil, err
	}
	return &bridge.WebAuthnEvidence{
		AuthenticatorData: authenticatorData,
		ClientDataJson:    clientData,
		KeyId:             bytes.Clone(keyId),
		Signature:         signature,
	}, nil
}

// See PresenceProvider: takes the key out of the system's list too, where the system lets a program.
func (self *urWebauthnProvider) Remove(keyId []byte) error {
	credentialId, ok := self.credentials.credentialId(keyId)
	if !ok {
		return nil
	}
	self.deleteCredential(credentialId)
	return self.credentials.forget(keyId)
}

// A key that stays in the system's list approves nothing: the network never had it or has it revoked.
func (self *urWebauthnProvider) deleteCredential(credentialId []byte) {
	if err := self.calls.deleteCredential(credentialId); err != nil {
		self.log.Warningf("[presence]a key stays in the computer's authenticator: %s", err)
	}
}

// err with the reason an app can name, or err as it is. missing is what err is too where the system finds no key, or no
// authenticator, for what it was asked.
func urWebauthnRefusalOf(err error, missing error) error {
	refused := func(id string) error {
		return &urPresenceRefusal{id: id, err: err}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return refused(urPresenceRefusedId)
	}
	var failure *urWebauthnError
	if !errors.As(err, &failure) {
		return err
	}
	switch failure.code {
	case urWebauthnCancelled, urWebauthnCancelledByPerson, urWebauthnTimeout:
		return refused(urPresenceRefusedId)
	case urWebauthnKeyNotFound, urWebauthnDeviceNotFound:
		return fmt.Errorf("%w: %w", missing, err)
	case urWebauthnNotSupported, urWebauthnKeyNotSupported:
		return refused(urPresenceUnsupportedId)
	}
	return err
}

// A new key as the authenticator data of its creation names it.
type urPresenceCredential struct {
	credentialId []byte
	alg          bridge.KeyAlg
	// as PresenceKeyHandle has it
	publicKey []byte
}

// The key in a creation's authenticator data, after UP, UV and the attested credential flag, the rp id ur.io's.
func urPresenceAttestedCredential(authenticatorData []byte, settings *urFidoSettings) (*urPresenceCredential, error) {
	if err := urFidoCheckFlags(authenticatorData); err != nil {
		return nil, err
	}
	if authenticatorData[32]&urFidoFlagAttested == 0 {
		return nil, fmt.Errorf("%w: no attested credential", errUrFido)
	}
	rest := authenticatorData[urFidoAaguidOffset:]
	// the aaguid, then the credential id's length and the id
	if len(rest) < urFidoAaguidByteCount+2 {
		return nil, fmt.Errorf("%w: a short attested credential", errUrFido)
	}
	credentialIdByteCount := int(binary.BigEndian.Uint16(rest[urFidoAaguidByteCount:]))
	rest = rest[urFidoAaguidByteCount+2:]
	if credentialIdByteCount == 0 || settings.CredentialIdByteCount < credentialIdByteCount || len(rest) < credentialIdByteCount {
		return nil, fmt.Errorf("%w: a credential id of %d bytes", errUrFido, credentialIdByteCount)
	}
	credential := &urPresenceCredential{credentialId: bytes.Clone(rest[:credentialIdByteCount])}
	value, _, err := urCborRead(rest[credentialIdByteCount:], settings.CborDepthCount)
	if err != nil {
		return nil, err
	}
	coseKey, ok := value.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("%w: a credential key that is no COSE key", errUrFido)
	}
	var keyAlg bridge.SignedKeyAlg
	switch coseKey[int64(3)] {
	case urFidoCoseEs256:
		x, xOk := coseKey[int64(-2)].([]byte)
		y, yOk := coseKey[int64(-3)].([]byte)
		if coseKey[int64(1)] != urFidoCoseKeyTypeEc2 || coseKey[int64(-1)] != urFidoCoseCurveP256 || !xOk || !yOk || len(x) != 32 || len(y) != 32 {
			return nil, fmt.Errorf("%w: a credential key that is no ES256 P-256 key", errUrFido)
		}
		credential.alg, keyAlg = bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256, bridge.SignedKeyAlgWebAuthnEs256
		credential.publicKey = append(append([]byte{0x04}, x...), y...)
	case urWebauthnCoseRs256:
		modulus, modulusOk := coseKey[int64(-1)].([]byte)
		exponent, exponentOk := coseKey[int64(-2)].([]byte)
		if coseKey[int64(1)] != urWebauthnCoseKeyTypeRsa || !modulusOk || !exponentOk || !bytes.Equal(exponent, urWebauthnRsaExponent) {
			return nil, fmt.Errorf("%w: a credential key that is no RS256 key of exponent 65537", errUrFido)
		}
		credential.alg, keyAlg = bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256, bridge.SignedKeyAlgWebAuthnRs256
		credential.publicKey = bytes.Clone(modulus)
	default:
		return nil, fmt.Errorf("%w: a credential key of COSE algorithm %v", errUrFido, coseKey[int64(3)])
	}
	if err := bridge.CheckPresencePublicKey(keyAlg, credential.publicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", errUrFido, err)
	}
	return credential, nil
}
