// §7.9's presence countersignature: one presence check over an act of statements, which each statement carries and
// verifies alone, in any landing order (owner decisions 185, 187, 189 and 192; D-TEAM-32). api, evs, gkm and every
// member device run VerifyPresenceCountersign, so they refuse alike, and an act's tree is defined here, once, for
// TEAM-M2-06's BuildPresenceAct to build on. §16.6's presence decision is such an act of one statement: the deciding
// device's identity key signs it, a double signature, and the presence key countersigns it beside that signature, never
// alone (D-MCP-43; owner decision 821's answer 2).
//
// §16.6's two WebAuthn profiles live here too, because protocol/bridge imports nothing upward: the MCP area extends
// this file's table rather than supplying a function. The table is values, so a release changes it and nothing
// registers into it.
//
// An act's tree is RFC 9162's over d_0..d_{m-1}, each d_i the SHA-256 of statement i's signed bytes, so a leaf hash is
// SHA-256(0x00 || d_i) and each statement still covers its own purpose and type. No key is created, derived or
// unwrapped here, so nothing calls testHookSecret. Package-level functions are safe for concurrent use.

package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"slices"
	"strings"
)

// §16.6's webauthn-es256 and webauthn-rs256, which differ in the key and its signature alone. The authenticator data is
// the rp id's SHA-256, a flags byte, then a 4-byte counter (WebAuthn §6.1).
const (
	webAuthnRpId                          = "ur.io"
	webAuthnClientDataTypeGet             = "webauthn.get"
	webAuthnClientDataTypeCreate          = "webauthn.create"
	webAuthnFlagsOffset                   = sha256.Size
	webAuthnFlagUserPresent          byte = 0x01
	webAuthnFlagUserVerified         byte = 0x04
	webAuthnAuthenticatorDataMinSize      = sha256.Size + 1 + 4
)

// One certificate that signs released builds of the Android app.
type androidReleaseCertificate struct {
	// Where a build signed by it ships.
	channel string
	// The certificate's SHA-256, as apksigner and assetlinks.json print it.
	sha256 string
}

// ANDROID'S RELEASE CERTIFICATES, the one place they are named (QD-073, answered 2026-12-23). Each signs builds people install, so each is an origin a presence key's assertion may come from. All five are in the assetlinks.json
// that ur.io publishes, which a passkey for ur.io needs too; the GitHub and Solana ones were read from the published APKs
// of 2026.12.22 as well.
//
// The published assetlinks.json lists more than these: three that sign no published APK, which count as debug keys.
// Those stay out, as does Play's upload key, since Google signs again before the store serves a build. An entry lets
// any app signed by that certificate answer for a presence key, so a retired certificate is taken out again.
//
// Ethos (2F:D8:AF:11:..., in the test's list) has shipped no build since 2026-09-04: add it when that build ships again.
//
// Every verifier (api, evs, gkm and the devices) reads the table it was built with, so a new entry reaches them before
// the app that needs it.
var androidReleaseCertificates = []androidReleaseCertificate{
	{
		channel: "Google Play, the key Google signs with",
		sha256:  "4B:B1:1E:A6:5A:B6:A6:84:D4:F0:F7:6B:A2:85:26:69:65:D6:36:2B:62:33:F8:58:A4:63:F9:03:EB:4E:B1:7C",
	},
	{
		channel: "Google Play, upgraded key, RSA",
		sha256:  "14:40:32:06:53:BE:D2:EE:65:A4:8D:84:A5:58:FA:78:DE:65:C1:12:DA:F0:BC:E8:4D:3D:75:00:1A:32:27:F9",
	},
	{
		channel: "Google Play, upgraded key, ML-DSA",
		sha256:  "12:8F:C9:CF:48:CF:C3:38:25:5D:B7:0A:5F:8E:0D:75:99:44:DC:14:F1:77:51:24:8E:86:94:28:4A:5E:56:8B",
	},
	{
		channel: "GitHub and F-Droid",
		sha256:  "77:78:38:77:01:94:47:C1:F1:6C:EA:6F:AF:D8:27:46:DF:57:F4:F4:82:30:4E:08:0F:9C:C6:08:CF:B2:E0:97",
	},
	{
		channel: "Solana dApp Store",
		sha256:  "BD:F9:03:A2:71:80:2A:E8:50:14:03:C5:AA:E2:0E:D4:A9:77:39:F7:AF:B9:A4:AD:76:56:53:25:DC:A5:14:2A",
	},
}

const (
	// What iOS and macOS passkeys, Windows Hello through the platform WebAuthn API and a FIDO key over CTAP2, whose
	// client data ur writes, report.
	webAuthnWebOrigin = "https://ur.io"
	// What a browser reports for ur.io's key origin, whose own document asks beside the words of what is approved
	// (owner decision 1437). It isn't in webAuthnOrigins: what may be asked for there says so (asKeyOrigin), a
	// countersignature and a browser's new key, and for a browser nothing else counts (the KeyOrigin checks here).
	webAuthnKeyOrigin = "https://sidecar.ur.io"
	// What Android reports before the unpadded base64url SHA-256 of the app's current signing certificate.
	webAuthnAndroidOriginPrefix = "android:apk-key-hash:"
)

// §16.6's "profile's per-platform list" (QD-073): the client data's origin of every WebAuthn assertion, a
// KeyRegister's own proof or a countersignature, equals one of these byte for byte, with no subdomain, prefix or
// wildcard, and no page of another origin was above the one that asked. A countersignature may also come from
// webAuthnKeyOrigin. A debug-signed Android build is always refused, since the origin is what tells it from a release.
//
// A release changes these values, so tests verify against testdata/signed/origins.json's fixture origins instead.
var webAuthnOrigins = webAuthnOriginsOf(androidReleaseCertificates)

// The web's origin, then each certificate's. A fingerprint that is no SHA-256 adds none, so a typing error refuses.
func webAuthnOriginsOf(certificates []androidReleaseCertificate) []string {
	origins := []string{webAuthnWebOrigin}
	for _, certificate := range certificates {
		hash, err := hex.DecodeString(strings.ReplaceAll(certificate.sha256, ":", ""))
		if err != nil || len(hash) != sha256.Size {
			continue
		}
		origins = append(origins, webAuthnAndroidOriginPrefix+base64.RawURLEncoding.EncodeToString(hash))
	}
	return origins
}

// A native host must recognize the current release origin before asking
// for a new credential. The complete verifier checks the returned bytes.
func WebAuthnOriginAllowed(origin string) bool {
	return slices.Contains(webAuthnOrigins, origin)
}

// Android's part of the table, for the app's own check of the build it runs in.
func WebAuthnAndroidOrigins() []string {
	return slices.Clone(webAuthnOrigins[1:])
}

// §7.9's act: m is 1 to 65,535, so its deepest leaf has 16 hashes to the root.
const (
	presenceActMaxSize     = 65535
	presenceActPathMaxSize = 16
)

// RFC 9162 §2.1.1's prefixes, which keep a leaf from being read as a node.
const (
	presenceActLeafPrefix byte = 0x00
	presenceActNodePrefix byte = 0x01
)

// What a presence key signs for an act (§7.9): "urnetwork-sidecar-v1/presence-act" || 0x00 || signer_id ||
// u32be(act_size) || root. signer_id is the only field that varies in length, so the last 36 bytes split it from the
// rest. Signers call this too, so one definition serves both ends.
func PresenceActBytes(signerId []byte, actSize uint32, root [sha256.Size]byte) []byte {
	actBytes := make([]byte, 0, len(signedBytesPrefix)+len(presenceActPurpose)+1+len(signerId)+4+sha256.Size)
	actBytes = append(actBytes, signedBytesPrefix...)
	actBytes = append(actBytes, presenceActPurpose...)
	actBytes = append(actBytes, 0x00)
	actBytes = append(actBytes, signerId...)
	actBytes = binary.BigEndian.AppendUint32(actBytes, actSize)
	return append(actBytes, root[:]...)
}

// RFC 9162's MTH over an act's statements in act order, each given as SignedBytesSha256 returns it. Refuses an act
// with no statement or over 65,535, which no verifier would take.
func PresenceActRoot(statementDigests [][sha256.Size]byte) ([sha256.Size]byte, error) {
	leafHashes, err := presenceActLeafHashes(statementDigests)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return presenceActTreeHash(leafHashes), nil
}

// RFC 9162 §2.1.3.1's inclusion path of the statement at actIndex, as WebAuthnEvidence.act_path carries it: empty for
// an act of one. Each call hashes the whole act, so a builder that paths all m statements does about m² hashes, which
// is nothing at the few statements an act signs and minutes near the cap.
func PresenceActPath(statementDigests [][sha256.Size]byte, actIndex uint32) ([][]byte, error) {
	leafHashes, err := presenceActLeafHashes(statementDigests)
	if err != nil {
		return nil, err
	}
	if uint64(actIndex) >= uint64(len(leafHashes)) {
		return nil, fmt.Errorf("%w: index %d of %d statements", ErrSignedAct, actIndex, len(leafHashes))
	}
	return presenceActTreePath(leafHashes, int(actIndex)), nil
}

// Checks signed.webauthn as §7.9's presence countersignature by the key its key_id names, keyAlg and publicKey being
// that key's: hashes signed's own signed bytes as its leaf, walks its inclusion path to the act's root, and runs
// §16.6's countersign check over the countersigned bytes they give, UV set and the signCount not compared: the
// statement's nonce and §7.9's replay row refuse a reuse, a decision's approval_id and uses bound its own, and a
// verifier of one statement holds no counter.
//
// A nil says this key countersigned this purpose, type and body in an act of this signer_id, and nothing more. So a
// caller also runs VerifySigned, for the type its position expects and the identity signature, first; resolves key_id
// to a presence key its position names, live at the verifying state: one the signer registered, for §7.9's presence
// row, or one registered to the approver, for a presence decision (§16.6's spend check, D-MCP-43); and decides that a
// countersignature is required at all, ignoring it where neither asks for one (TEAM-M2-06).
//
// A presence key is no double key, so SignedKeyAlgDouble refuses. For SignedKeyAlgEcdsaP256 the user verification is
// the access control the key was created with, which no verifier can see (§16.6). For the WebAuthn profiles the rp id
// hash, client data type and origin come from this file's table.
func VerifyPresenceCountersign(signed *Signed, purpose string, keyAlg SignedKeyAlg, publicKey []byte) error {
	return verifyPresenceCountersign(signed, purpose, keyAlg, publicKey, webAuthnOrigins)
}

// VerifyPresenceCountersign for a passkey that ur.io's key origin asked for itself, and nobody else (asKeyOrigin). A
// script on ur.io's page can have the person touch their passkey for a challenge of its own, under words of its own;
// what comes of it names ur.io's origin, or the frame's under another page, and is refused here. A platform key's
// countersignature names no origin and is refused too.
func VerifyKeyOriginCountersign(signed *Signed, purpose string, keyAlg SignedKeyAlg, publicKey []byte) error {
	if err := checkKeyOriginAlg(keyAlg); err != nil {
		return err
	}
	return verifyPresenceCountersignFrom(signed, purpose, keyAlg, publicKey, (*webAuthnClientData).asKeyOrigin)
}

// Whether a key of keyAlg says in what it signs where it was asked.
func checkKeyOriginAlg(keyAlg SignedKeyAlg) error {
	if keyAlg != SignedKeyAlgWebAuthnEs256 && keyAlg != SignedKeyAlgWebAuthnRs256 {
		return fmt.Errorf("%w: algorithm %d is no passkey's", ErrSignedKey, int(keyAlg))
	}
	return nil
}

// VerifyPresenceCountersign's checks with origins in place of webAuthnOrigins. Only tests pass another list, the
// fixture origins in testdata/, so no test needs a release's value (QD-073).
func verifyPresenceCountersign(
	signed *Signed,
	purpose string,
	keyAlg SignedKeyAlg,
	publicKey []byte,
	origins []string,
) error {
	return verifyPresenceCountersignFrom(signed, purpose, keyAlg, publicKey, func(clientData *webAuthnClientData) bool {
		return clientData.asTopDocument(origins) || clientData.asKeyOrigin()
	})
}

// The checks of a countersignature that was asked for where allowed takes.
func verifyPresenceCountersignFrom(
	signed *Signed,
	purpose string,
	keyAlg SignedKeyAlg,
	publicKey []byte,
	allowed func(clientData *webAuthnClientData) bool,
) error {
	if signed == nil {
		return ErrSignedMissing
	}
	// Signed.type is the leaf's, so an unregistered value stops here as VerifySigned stops one. It is not compared with
	// an expected type, which is VerifySigned's: the leaf covers it, so a rewritten value walks to another root.
	signedType := SignedType(signed.GetType())
	if !signedTypeRegistered(signedType) {
		return fmt.Errorf("%w: %d", ErrSignedTypeUnknown, signed.GetType())
	}
	if !signedPurposeUsable(purpose) {
		return fmt.Errorf("%w: %q", ErrSignedPurpose, purpose)
	}

	evidence := signed.GetWebauthn()
	if len(evidence.GetKeyId()) == 0 {
		return fmt.Errorf("%w: no countersignature", ErrSignedEvidence)
	}
	// An act is one signer's, and an empty id would leave the bytes naming nobody.
	if len(signed.GetSignerId()) == 0 {
		return fmt.Errorf("%w: a countersignature with no signer_id", ErrSignedEvidence)
	}

	statementDigest := SignedBytesSha256(purpose, signedType, signed.GetBody())
	root, err := presenceActPathRoot(
		presenceActLeafHash(statementDigest),
		evidence.GetActIndex(),
		evidence.GetActSize(),
		evidence.GetActPath(),
	)
	if err != nil {
		return err
	}
	countersignedBytes := PresenceActBytes(signed.GetSignerId(), evidence.GetActSize(), root)

	switch keyAlg {
	case SignedKeyAlgEcdsaP256:
		if len(evidence.GetAuthenticatorData()) != 0 || len(evidence.GetClientDataJson()) != 0 {
			return fmt.Errorf("%w: an assertion beside an ecdsa-p256-sha256 countersignature", ErrSignedEvidence)
		}
		digest := sha256.Sum256(countersignedBytes)
		return verifyP256Signature(publicKey, digest[:], evidence.GetSignature())

	case SignedKeyAlgWebAuthnEs256, SignedKeyAlgWebAuthnRs256:
		if err := checkWebAuthnAssertion(evidence, countersignedBytes, allowed); err != nil {
			return err
		}
		return verifyWebAuthnSignature(evidence, evidence.GetSignature(), keyAlg, publicKey)

	default:
		return fmt.Errorf("%w: algorithm %d is no presence key's", ErrSignedKey, int(keyAlg))
	}
}

// The fields of an assertion's client data that are checked. crossOrigin says that a page of another origin was above
// the document that asked, and topOrigin which one, where the browser says it.
type webAuthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
	TopOrigin   string `json:"topOrigin"`
}

// An app or a page of one of origins, with no page of another origin above it.
func (self *webAuthnClientData) asTopDocument(origins []string) bool {
	return slices.Contains(origins, self.Origin) && !self.CrossOrigin && self.TopOrigin == ""
}

// ur.io's key origin, in ur.io's page or in a window of its own (owner decision 1437). Safari names no topOrigin: there
// the key origin's own policy, which lets ur.io alone frame it, is what stands.
func (self *webAuthnClientData) asKeyOrigin() bool {
	return self.Origin == webAuthnKeyOrigin &&
		(self.TopOrigin == "" || self.CrossOrigin && self.TopOrigin == webAuthnWebOrigin)
}

// §16.6's WebAuthn checks that come before the signature, over message, a statement's signed bytes or an act's
// countersigned bytes: the rp id hash, UP and UV, the client data's type, a challenge that is message's SHA-256, and an
// origin that allowed takes. Both checks call this, so neither can leave the origin to its caller.
func checkWebAuthnAssertion(evidence *WebAuthnEvidence, message []byte, allowed func(clientData *webAuthnClientData) bool) error {
	authenticatorData := evidence.GetAuthenticatorData()
	if len(authenticatorData) < webAuthnAuthenticatorDataMinSize {
		return fmt.Errorf("%w: authenticator data of %d bytes", ErrSignedEvidence, len(authenticatorData))
	}
	rpIdHash := sha256.Sum256([]byte(webAuthnRpId))
	if !bytes.Equal(authenticatorData[:sha256.Size], rpIdHash[:]) {
		return fmt.Errorf("%w: rp id hash", ErrSignedEvidence)
	}
	requiredFlags := webAuthnFlagUserPresent | webAuthnFlagUserVerified
	if authenticatorData[webAuthnFlagsOffset]&requiredFlags != requiredFlags {
		return fmt.Errorf("%w: UP or UV unset", ErrSignedEvidence)
	}

	clientData := &webAuthnClientData{}
	if err := json.Unmarshal(evidence.GetClientDataJson(), clientData); err != nil {
		return fmt.Errorf("%w: client data: %w", ErrSignedEvidence, err)
	}
	if clientData.Type != webAuthnClientDataTypeGet {
		return fmt.Errorf("%w: client data type", ErrSignedEvidence)
	}
	challenge := sha256.Sum256(message)
	if clientData.Challenge != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		return fmt.Errorf("%w: challenge", ErrSignedEvidence)
	}
	if !allowed(clientData) {
		return fmt.Errorf("%w: origin %q, cross-origin %t, top origin %q",
			ErrSignedEvidence, clientData.Origin, clientData.CrossOrigin, clientData.TopOrigin)
	}
	return nil
}

// What a passkey signs so that the key origin's own sheet shows a person their secret in this browser (§18.8):
// "urnetwork-sidecar-v1/key-origin-unlock" || 0x00 || nonce, the nonce being the asking Worker's and used once. No purpose,
// no act and no statement begins this way, so the answer approves nothing anywhere.
func KeyOriginUnlockBytes(nonce [sha256.Size]byte) []byte {
	unlockBytes := make([]byte, 0, len(signedBytesPrefix)+len(keyOriginUnlockPurpose)+1+len(nonce))
	unlockBytes = append(unlockBytes, signedBytesPrefix...)
	unlockBytes = append(unlockBytes, keyOriginUnlockPurpose...)
	unlockBytes = append(unlockBytes, 0x00)
	return append(unlockBytes, nonce[:]...)
}

// Checks evidence as the answer of the presence key with publicKey over KeyOriginUnlockBytes of nonce: a countersignature's
// checks, but from the key origin's own document alone (asKeyOrigin). ur.io's page runs its passkeys at its own origin, so
// nothing it can ask the person for is one.
func VerifyKeyOriginUnlock(evidence *WebAuthnEvidence, nonce [sha256.Size]byte, keyAlg SignedKeyAlg, publicKey []byte) error {
	if err := checkKeyOriginAlg(keyAlg); err != nil {
		return err
	}
	if err := checkWebAuthnAssertion(evidence, KeyOriginUnlockBytes(nonce), (*webAuthnClientData).asKeyOrigin); err != nil {
		return err
	}
	return verifyWebAuthnSignature(evidence, evidence.GetSignature(), keyAlg, publicKey)
}

// §16.6's check of the client data a WebAuthn key's registration carries beside its attestation object (QD-730):
// the create ceremony's, so its type is webauthn.create, and its origin equals one of this file's table, as an
// assertion's does. The challenge is left unread: the credential key in the attestation's authenticator data, which the
// caller holds equal to the registered public key, is what binds an attestation to its registration. The root's
// VerifyPresenceAttestation calls this, so the origin table stays here, with one reader.
func CheckWebAuthnRegistrationClientData(clientDataJson []byte) error {
	return checkWebAuthnRegistrationClientData(clientDataJson, webAuthnOrigins)
}

// The same check of a passkey that ur.io's key origin made itself, and nobody else (asKeyOrigin). Nothing signs these
// bytes, so they say where a browser that is honest made the key; what holds a script off is that the page Worker takes
// them from the key origin's document alone.
func CheckKeyOriginRegistrationClientData(clientDataJson []byte) error {
	return checkKeyOriginClientData(clientDataJson, webAuthnClientDataTypeCreate)
}

// Where the key origin asked for an assertion, of the client data alone: what the page Worker looks at before it takes an
// answer. The signature over it is the verifiers' above.
func CheckKeyOriginAssertionClientData(clientDataJson []byte) error {
	return checkKeyOriginClientData(clientDataJson, webAuthnClientDataTypeGet)
}

func checkKeyOriginClientData(clientDataJson []byte, clientDataType string) error {
	clientData := &webAuthnClientData{}
	if err := json.Unmarshal(clientDataJson, clientData); err != nil {
		return fmt.Errorf("%w: client data: %w", ErrSignedEvidence, err)
	}
	if clientData.Type != clientDataType {
		return fmt.Errorf("%w: client data type", ErrSignedEvidence)
	}
	if !clientData.asKeyOrigin() {
		return fmt.Errorf("%w: origin %q, cross-origin %t, top origin %q",
			ErrSignedEvidence, clientData.Origin, clientData.CrossOrigin, clientData.TopOrigin)
	}
	return nil
}

// CheckWebAuthnRegistrationClientData's checks with origins in place of webAuthnOrigins. Only tests pass another list,
// the fixture origins in testdata/ (QD-073).
func checkWebAuthnRegistrationClientData(clientDataJson []byte, origins []string) error {
	var clientData struct {
		Type   string `json:"type"`
		Origin string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataJson, &clientData); err != nil {
		return fmt.Errorf("%w: client data: %w", ErrSignedEvidence, err)
	}
	if clientData.Type != webAuthnClientDataTypeCreate {
		return fmt.Errorf("%w: client data type", ErrSignedEvidence)
	}
	if !slices.Contains(origins, clientData.Origin) {
		return fmt.Errorf("%w: origin %q", ErrSignedEvidence, clientData.Origin)
	}
	return nil
}

// Checks a WebAuthn key's signature over authenticatorData || SHA-256(clientDataJSON), which is Signed.signature for a
// signer and the evidence's own for a countersignature: DER ECDSA P-256 for webauthn-es256, RSASSA-PKCS1-v1_5 with
// SHA-256 for webauthn-rs256.
func verifyWebAuthnSignature(evidence *WebAuthnEvidence, signature []byte, keyAlg SignedKeyAlg, publicKey []byte) error {
	clientDataHash := sha256.Sum256(evidence.GetClientDataJson())
	digest := sha256.New()
	digest.Write(evidence.GetAuthenticatorData())
	digest.Write(clientDataHash[:])
	if keyAlg == SignedKeyAlgWebAuthnRs256 {
		return verifyRsaSignature(publicKey, digest.Sum(nil), signature)
	}
	return verifyP256Signature(publicKey, digest.Sum(nil), signature)
}

// Each statement's leaf hash, or a refusal of a size no act has.
func presenceActLeafHashes(statementDigests [][sha256.Size]byte) ([][sha256.Size]byte, error) {
	if len(statementDigests) == 0 || len(statementDigests) > presenceActMaxSize {
		return nil, fmt.Errorf("%w: %d statements", ErrSignedAct, len(statementDigests))
	}
	leafHashes := make([][sha256.Size]byte, len(statementDigests))
	for i, statementDigest := range statementDigests {
		leafHashes[i] = presenceActLeafHash(statementDigest)
	}
	return leafHashes, nil
}

// RFC 9162 §2.1.1's MTH({d}) = HASH(0x00 || d).
func presenceActLeafHash(statementDigest [sha256.Size]byte) [sha256.Size]byte {
	var input [1 + sha256.Size]byte
	input[0] = presenceActLeafPrefix
	copy(input[1:], statementDigest[:])
	return sha256.Sum256(input[:])
}

// RFC 9162 §2.1.1's HASH(0x01 || left || right). Both sides are 32 bytes, which the path's walk checks of what it reads.
func presenceActNodeHash(left []byte, right []byte) [sha256.Size]byte {
	var input [1 + 2*sha256.Size]byte
	input[0] = presenceActNodePrefix
	copy(input[1:], left)
	copy(input[1+sha256.Size:], right)
	return sha256.Sum256(input[:])
}

// RFC 9162 §2.1.1's k: the largest power of two smaller than a size of at least 2.
func presenceActSplit(size int) int {
	return 1 << (bits.Len(uint(size-1)) - 1)
}

// MTH over at least one leaf hash, by §2.1.1's recursion.
func presenceActTreeHash(leafHashes [][sha256.Size]byte) [sha256.Size]byte {
	if len(leafHashes) == 1 {
		return leafHashes[0]
	}
	split := presenceActSplit(len(leafHashes))
	left := presenceActTreeHash(leafHashes[:split])
	right := presenceActTreeHash(leafHashes[split:])
	return presenceActNodeHash(left[:], right[:])
}

// PATH(actIndex, leaves) by §2.1.3.1's recursion, nearest the leaf first.
func presenceActTreePath(leafHashes [][sha256.Size]byte, actIndex int) [][]byte {
	if len(leafHashes) == 1 {
		return [][]byte{}
	}
	split := presenceActSplit(len(leafHashes))
	if actIndex < split {
		sibling := presenceActTreeHash(leafHashes[split:])
		return append(presenceActTreePath(leafHashes[:split], actIndex), sibling[:])
	}
	sibling := presenceActTreeHash(leafHashes[:split])
	return append(presenceActTreePath(leafHashes[split:], actIndex-split), sibling[:])
}

// RFC 9162 §2.1.3.2 from a leaf hash to the root its path proves, the bounds first. The root is not compared with
// anything, because an act's is known only as what its key signed: a path that misses its leaf gives another root, and
// the signature over the bytes that name it fails.
func presenceActPathRoot(
	leafHash [sha256.Size]byte,
	actIndex uint32,
	actSize uint32,
	actPath [][]byte,
) ([sha256.Size]byte, error) {
	noRoot := [sha256.Size]byte{}
	if actSize == 0 || actSize > presenceActMaxSize {
		return noRoot, fmt.Errorf("%w: size %d", ErrSignedAct, actSize)
	}
	if actIndex >= actSize {
		return noRoot, fmt.Errorf("%w: index %d of %d", ErrSignedAct, actIndex, actSize)
	}
	if len(actPath) > presenceActPathMaxSize {
		return noRoot, fmt.Errorf("%w: a path of %d hashes", ErrSignedAct, len(actPath))
	}

	// §2.1.3.2's fn, sn and r.
	index := actIndex
	lastIndex := actSize - 1
	root := leafHash
	for _, sibling := range actPath {
		if len(sibling) != sha256.Size {
			return noRoot, fmt.Errorf("%w: a path hash of %d bytes", ErrSignedAct, len(sibling))
		}
		if lastIndex == 0 {
			return noRoot, fmt.Errorf("%w: a path longer than index %d of %d", ErrSignedAct, actIndex, actSize)
		}
		if index&1 == 1 || index == lastIndex {
			root = presenceActNodeHash(sibling, root[:])
			for index&1 == 0 && index != 0 {
				index >>= 1
				lastIndex >>= 1
			}
		} else {
			root = presenceActNodeHash(root[:], sibling)
		}
		index >>= 1
		lastIndex >>= 1
	}
	if lastIndex != 0 {
		return noRoot, fmt.Errorf("%w: a path shorter than index %d of %d", ErrSignedAct, actIndex, actSize)
	}
	return root, nil
}
