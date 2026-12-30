//go:build !ios_extension

// §15.8's passkeys (owner decision 917; AN-8's B6 and B8; sdk-ui-mail-passkeys): one WebAuthn credential per site,
// its private key sealed in that site's vault entry (VaultEntry.passkey, MAIL-FORMAT.md's vault entries), which the
// apps relay to the platform as its passkey provider (§18.15's app work; android-ui-autofill reads it).
//
//	create   MailVault.CreatePasskey: on a consented device of the mailbox's owner, for an entry that stands and whose
//	         site holds the rp id (below), a new ES256 key (P-256, COSE -7) under a 16-byte random credential id,
//	         written into the entry through the vault's compare-and-swap, a racing writer's version read and the same
//	         passkey applied again over it. An entry that holds a passkey refuses unless Replace, the person's say. It
//	         answers WebAuthn's registration with attestation format none: the authenticator data (the rp id's hash,
//	         UP, UV only where the app verified the person, BE and BS, a zero signature counter, a zero AAGUID and the
//	         attested credential), the attestation object, the client data where the vault built it, and the public key
//	assert   MailVault.PasskeyAssertion: the entry's passkey signs the authenticator data and the client data's hash,
//	         ECDSA over SHA-256 (WebAuthn §6.3.3), for an rp id equal to the passkey's and still held by the entry's
//	         site; a request that names credentials must name the entry's. It writes nothing: the counter stays 0,
//	         WebAuthn's value for an authenticator without one, since every consented device signs with the one key
//	site     an rp id is the entry's when it is a host name whose registrable domain (the public suffix list's
//	         eTLD+1) is that of a host one of the entry's urls names, so login.shop.example's passkey is the
//	         shop.example entry's; an entry whose urls name no host holds no site and takes no passkey
//	client   the platform hands either the client data's hash, which a browser built (Android's privileged callers,
//	         Apple's provider extension), and the vault signs over it as given, with no challenge beside it; or the
//	         challenge and the origin, and the vault builds the client data as WebAuthn's §5.8.1.1 serializes it:
//	         type, the challenge in base64url, the origin, crossOrigin false. An origin is https://<host>[:<port>]
//	         whose host is the rp id or a name under it (§5.1.4.1's rule), or android:apk-key-hash:<the base64url of
//	         32 bytes>, an app's own, whose tie to the site the app checks before it asks (QD-1828's rule for
//	         passwords); a hash may come with an origin, which is then checked the same way
//	secret   the private key never leaves the core: no read or write of the vault answers it (mailVaultAnswerOf),
//	         each use hands it to testHookSecret, and no log line or error names a key, a challenge, a user, an
//	         origin or a site (I-7, I-13)
//	prompt   PasskeyCreationLogin and PasskeyAssertionLogin answer what a prompt names of the entry, refusing first what
//	         the ceremony would, and the ceremony they come before takes that login with it and refuses an entry that is
//	         another by then
//
// MailClient's calls are MailVault's on this device's member's vault, for the sdk's Book, whose app unlocks the device
// itself, and ur daemon's mail.vault.passkey methods, where ur does (mail_passkey_daemon.go), each a person's act. On
// every leg but the extension's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/fill"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The rp id is not a host name of the entry's site, or not the passkey's, or an origin is not the rp id's: nothing
	// made or signed. Names no site.
	ErrMailPasskeyRpMismatch = errors.New("mail vault: the relying party is not the entry's site")
	// The entry holds a passkey and the person did not say to replace it.
	ErrMailPasskeyStands = errors.New("mail vault: the entry holds a passkey")
	// The entry holds no passkey, or none the request allows.
	ErrMailPasskeyAbsent = errors.New("mail vault: no such passkey")
	// A ceremony's request out of shape: its rp id, challenge, user, origin or client data hash. Names no value.
	ErrMailPasskeyInvalid = errors.New("mail vault: passkey request invalid")
)

// WebAuthn's identifiers (WebAuthn §5.8.1); fill/passkey.go has its bytes.
const (
	// The client data's types.
	mailPasskeyCreateType = "webauthn.create"
	mailPasskeyGetType    = "webauthn.get"
	// An Android app's origin, the base64url of its signing certificate's SHA-256 after it.
	mailPasskeyAndroidOriginPrefix = "android:apk-key-hash:"
)

// What a passkey ceremony takes (AN-8). A non-positive maximum lets nothing it bounds through, so a ceremony that
// needs one refuses; a non-positive minimum is 1.
type MailPasskeySettings struct {
	// The fewest bytes a relying party's challenge takes: 16, WebAuthn's own floor (§13.4.3).
	ChallengeMinByteCount int
	// The most bytes a challenge takes: 1,024, past any relying party's.
	ChallengeMaxByteCount int
	// The most bytes a user handle takes: 64, WebAuthn's bound on user.id (§5.4.3).
	UserHandleMaxByteCount int
	// The most bytes a user name takes: 256, past what a relying party shows. The entry keeps it.
	UserNameMaxByteCount int
	// The most bytes an origin takes: 1,024.
	OriginMaxByteCount int
	// The most credential ids an assertion's request names: 64, past any relying party's list for one person.
	AllowCredentialMaxCount int
}

// The one default.
func DefaultMailPasskeySettings() *MailPasskeySettings {
	return &MailPasskeySettings{
		ChallengeMinByteCount:   16,
		ChallengeMaxByteCount:   1024,
		UserHandleMaxByteCount:  64,
		UserNameMaxByteCount:    256,
		OriginMaxByteCount:      1024,
		AllowCredentialMaxCount: 64,
	}
}

// The client data of a ceremony: the hash a browser built, or the challenge and origin the vault builds it from.
type MailPasskeyClient struct {
	// The client data's SHA-256, 32 bytes, as the platform gives it; nil makes the vault build the client data from
	// Challenge and Origin.
	ClientDataHash []byte
	// The relying party's challenge, its bytes; empty beside ClientDataHash.
	Challenge []byte
	// https://<host>[:<port>] or android:apk-key-hash:<base64url>; optional beside ClientDataHash, then checked alike.
	Origin string
	// The app verified the person (a biometric or the device's lock) for this ceremony, so the authenticator data
	// says UV.
	UserVerified bool
}

// What CreatePasskey makes.
type MailPasskeyCreateArgs struct {
	// The site's entry.
	EntryId Id
	// The relying party's id: a host name the entry's site holds.
	RpId string
	// The relying party's user.id and user.name.
	UserHandle []byte
	UserName   string
	Client     MailPasskeyClient
	// The person said to replace the passkey the entry holds.
	Replace bool
	// The login as a prompt named it to the person (PasskeyCreationLogin), which the entry must still be when it is
	// written; nil where no prompt named one.
	Login *MailSecretLogin
}

// What PasskeyAssertion signs for.
type MailPasskeyAssertionArgs struct {
	// The site's entry.
	EntryId Id
	// The relying party's id, which must be the passkey's.
	RpId   string
	Client MailPasskeyClient
	// The credential ids the relying party allows; none allows the entry's (a discoverable credential's request).
	AllowCredentialIds [][]byte
	// The login as a prompt named it to the person (PasskeyAssertionLogin), which the entry must still be when it
	// signs; nil where no prompt named one.
	Login *MailSecretLogin
}

// A new passkey's registration (WebAuthn §5.2.1's AuthenticatorAttestationResponse), with nothing secret in it.
type MailPasskeyRegistration struct {
	CredentialId Id
	RpId         string
	UserHandle   []byte
	// The authenticator data with the attested credential.
	AuthenticatorData []byte
	// The attestation object, fmt none, in CTAP2's canonical CBOR.
	AttestationObject []byte
	// The client data the vault built; nil where the platform gave its hash.
	ClientDataJson []byte
	// The credential's public key as a SubjectPublicKeyInfo, DER (WebAuthn's getPublicKey()).
	PublicKey []byte
	// COSE -7, ES256.
	PublicKeyAlgorithm int64
	Created            time.Time
}

// An assertion (WebAuthn §5.2.2's AuthenticatorAssertionResponse).
type MailPasskeyAssertion struct {
	CredentialId Id
	// The authenticator data the signature covers.
	AuthenticatorData []byte
	// The client data the vault built; nil where the platform gave its hash.
	ClientDataJson []byte
	// ECDSA over SHA-256 of the authenticator data and the client data's hash, ASN.1 DER.
	Signature []byte
	// The relying party's user.id the passkey was made for.
	UserHandle []byte
}

// Makes the entry's passkey and answers its registration (the file header's create row). ErrMailVaultNotConsented on
// any device but the owner's consented ones, ErrMailVaultEntryAbsent or ErrMailVaultEntryDeleted for an entry that
// does not stand, ErrMailPasskeyRpMismatch for an rp id its site does not hold, ErrMailPasskeyStands where a passkey
// stands and args.Replace is false, ErrMailPasskeyInvalid for a request out of shape, ErrMailSecretChanged for an entry
// that is not args.Login any more.
func (self *MailVault) CreatePasskey(ctx context.Context, args *MailPasskeyCreateArgs) (*MailPasskeyRegistration, error) {
	clientDataJson, err := self.checkPasskeyCreation(args)
	if err != nil {
		return nil, err
	}

	// one key and one credential id for every attempt, so a retry over a racing write writes the same passkey
	made, err := fill.NewPasskey()
	if err != nil {
		return nil, fmt.Errorf("%w: no key", ErrMailPasskeyInvalid)
	}
	testHookSecret("vault_passkey_key", made.PrivateKey)
	credentialId := Id(made.Id)
	createdMillis := uint64(max(1, self.clock.Now().UnixMilli()))
	passkey := &protocol.VaultPasskey{
		CredentialId: credentialId.Bytes(),
		RpId:         args.RpId,
		UserHandle:   bytes.Clone(args.UserHandle),
		UserName:     args.UserName,
		PrivateKey:   made.PrivateKey,
		Created:      createdMillis,
	}

	for attempt := 0; ; attempt += 1 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		current, version, err := self.entryForPasskey(ctx, args)
		if err != nil {
			return nil, err
		}
		next := proto.Clone(current).(*protocol.VaultEntry)
		next.Passkey = proto.Clone(passkey).(*protocol.VaultPasskey)
		next.Updated = max(createdMillis, current.GetUpdated())
		testHookBarrier("mail.passkey.create.write", "")
		_, err = self.writeEntry(ctx, next, version)
		if err == nil {
			self.indexEntry(current, next)
			break
		}
		if !mailStoreConflictOn(err, MailVaultPath(args.EntryId)) || self.settings.WriteRetryCount <= attempt {
			return nil, err
		}
	}

	authenticatorData, attestationObject := made.Register(args.RpId, args.Client.UserVerified)
	return &MailPasskeyRegistration{
		CredentialId:       credentialId,
		RpId:               args.RpId,
		UserHandle:         bytes.Clone(args.UserHandle),
		AuthenticatorData:  authenticatorData,
		AttestationObject:  attestationObject,
		ClientDataJson:     clientDataJson,
		PublicKey:          made.PublicKey,
		PublicKeyAlgorithm: fill.PasskeyAlgorithmEs256,
		Created:            time.UnixMilli(int64(createdMillis)),
	}, nil
}

// Refuses a creation's request out of shape, and answers the client data the vault builds for it, nil where the
// platform gave its hash.
func (self *MailVault) checkPasskeyCreation(args *MailPasskeyCreateArgs) ([]byte, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	settings := self.settings.Passkey
	if settings == nil {
		return nil, fmt.Errorf("%w: no passkey settings", ErrMailPasskeyInvalid)
	}
	if args == nil || args.EntryId == (Id{}) {
		return nil, fmt.Errorf("%w: no entry", ErrMailPasskeyInvalid)
	}
	if err := mailPasskeyCheckRpId(args.RpId); err != nil {
		return nil, err
	}
	if len(args.UserHandle) == 0 || settings.UserHandleMaxByteCount < len(args.UserHandle) {
		return nil, fmt.Errorf("%w: a user handle of %d bytes", ErrMailPasskeyInvalid, len(args.UserHandle))
	}
	if settings.UserNameMaxByteCount < len(args.UserName) || !utf8.ValidString(args.UserName) {
		return nil, fmt.Errorf("%w: a user name out of shape", ErrMailPasskeyInvalid)
	}
	// a registration with fmt none signs nothing over the client data's hash, which is checked all the same, so a hash
	// out of shape refuses alike in both ceremonies
	clientDataJson, _, err := mailPasskeyClientData(&args.Client, mailPasskeyCreateType, args.RpId, settings)
	return clientDataJson, err
}

// The entry a new passkey goes into, and its version.
func (self *MailVault) entryForPasskey(ctx context.Context, args *MailPasskeyCreateArgs) (*protocol.VaultEntry, uint64, error) {
	entry, version, err := self.openEntry(ctx, args.EntryId)
	if err != nil {
		return nil, 0, mailPasskeyGone(args.Login, err)
	}
	switch {
	case !args.Login.is(entry):
		return nil, 0, ErrMailSecretChanged
	case !mailPasskeySiteHolds(entry, args.RpId):
		return nil, 0, ErrMailPasskeyRpMismatch
	case entry.GetPasskey() != nil && !args.Replace:
		return nil, 0, ErrMailPasskeyStands
	}
	if err := self.checkPasskeySite(ctx, entry, args.RpId); err != nil {
		return nil, 0, err
	}
	return entry, version, nil
}

// err of an entry that a prompt named and that is gone: the login changed while the prompt was open.
func mailPasskeyGone(login *MailSecretLogin, err error) error {
	if login != nil && (errors.Is(err, ErrMailVaultEntryAbsent) || errors.Is(err, ErrMailVaultEntryDeleted)) {
		return ErrMailSecretChanged
	}
	return err
}

// Signs for the entry's passkey (the file header's assert row). ErrMailVaultNotConsented on any device but the owner's
// consented ones, ErrMailVaultEntryAbsent or ErrMailVaultEntryDeleted for an entry that does not stand,
// ErrMailPasskeyAbsent where it holds no passkey or none the request allows, ErrMailPasskeyRpMismatch for another rp
// id or one the entry's site no longer holds, ErrMailPasskeyInvalid for a request out of shape, ErrMailSecretChanged
// for an entry that is not args.Login any more.
func (self *MailVault) PasskeyAssertion(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailPasskeyAssertion, error) {
	signing, err := self.passkeyToSign(ctx, args)
	if err != nil {
		return nil, err
	}
	passkey := signing.entry.GetPasskey()
	testHookSecret("vault_passkey_key", passkey.GetPrivateKey())
	testHookBarrier("mail.passkey.assert.sign", "")
	authenticatorData, signature, err := fill.Assert(passkey.GetPrivateKey(), args.RpId, signing.clientDataHash, args.Client.UserVerified)
	if err != nil {
		return nil, fmt.Errorf("%w: a passkey out of shape", ErrMailVaultEntryInvalid)
	}
	return &MailPasskeyAssertion{
		CredentialId:      signing.credentialId,
		AuthenticatorData: authenticatorData,
		ClientDataJson:    signing.clientDataJson,
		Signature:         signature,
		UserHandle:        bytes.Clone(passkey.GetUserHandle()),
	}, nil
}

// An assertion whose request was found right and whose passkey the entry holds.
type mailPasskeySigning struct {
	entry          *protocol.VaultEntry
	credentialId   Id
	clientDataJson []byte
	clientDataHash []byte
}

// Refuses an assertion the vault would not sign, and answers what it signs with.
func (self *MailVault) passkeyToSign(ctx context.Context, args *MailPasskeyAssertionArgs) (*mailPasskeySigning, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	settings := self.settings.Passkey
	if settings == nil {
		return nil, fmt.Errorf("%w: no passkey settings", ErrMailPasskeyInvalid)
	}
	if args == nil || args.EntryId == (Id{}) {
		return nil, fmt.Errorf("%w: no entry", ErrMailPasskeyInvalid)
	}
	if err := mailPasskeyCheckRpId(args.RpId); err != nil {
		return nil, err
	}
	if settings.AllowCredentialMaxCount < len(args.AllowCredentialIds) {
		return nil, fmt.Errorf("%w: %d credential ids", ErrMailPasskeyInvalid, len(args.AllowCredentialIds))
	}
	clientDataJson, clientDataHash, err := mailPasskeyClientData(&args.Client, mailPasskeyGetType, args.RpId, settings)
	if err != nil {
		return nil, err
	}
	entry, _, err := self.openEntry(ctx, args.EntryId)
	if err != nil {
		return nil, mailPasskeyGone(args.Login, err)
	}
	if !args.Login.is(entry) {
		return nil, ErrMailSecretChanged
	}
	passkey := entry.GetPasskey()
	if passkey == nil {
		return nil, ErrMailPasskeyAbsent
	}
	if passkey.GetRpId() != args.RpId || !mailPasskeySiteHolds(entry, args.RpId) {
		return nil, ErrMailPasskeyRpMismatch
	}
	if err := self.checkPasskeySite(ctx, entry, args.RpId); err != nil {
		return nil, err
	}
	credentialId, err := IdFromBytes(passkey.GetCredentialId())
	if err != nil {
		return nil, fmt.Errorf("%w: a passkey out of shape", ErrMailVaultEntryInvalid)
	}
	if 0 < len(args.AllowCredentialIds) && !mailPasskeyAllows(args.AllowCredentialIds, credentialId) {
		return nil, ErrMailPasskeyAbsent
	}
	return &mailPasskeySigning{entry: entry, credentialId: credentialId, clientDataJson: clientDataJson, clientDataHash: clientDataHash}, nil
}

// What a prompt names before CreatePasskey with args, having refused what CreatePasskey would: nothing is asked of a
// person that would then fail. Nothing is made.
func (self *MailVault) PasskeyCreationLogin(ctx context.Context, args *MailPasskeyCreateArgs) (*MailSecretLogin, error) {
	if _, err := self.checkPasskeyCreation(args); err != nil {
		return nil, err
	}
	entry, _, err := self.entryForPasskey(ctx, args)
	if err != nil {
		return nil, err
	}
	return mailSecretLoginOf(args.EntryId, entry), nil
}

// What a prompt names before PasskeyAssertion with args, as PasskeyCreationLogin does. Nothing is signed.
func (self *MailVault) PasskeyAssertionLogin(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailSecretLogin, error) {
	signing, err := self.passkeyToSign(ctx, args)
	if err != nil {
		return nil, err
	}
	return mailSecretLoginOf(args.EntryId, signing.entry), nil
}

// The entry's passkey made (MailVault.CreatePasskey) on this device's member's vault.
func (self *MailClient) CreatePasskey(ctx context.Context, args *MailPasskeyCreateArgs) (*MailPasskeyRegistration, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.CreatePasskey(ctx, args)
}

// The entry's passkey's assertion (MailVault.PasskeyAssertion) on this device's member's vault.
func (self *MailClient) PasskeyAssertion(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailPasskeyAssertion, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.PasskeyAssertion(ctx, args)
}

// MailVault.PasskeyCreationLogin on this device's member's vault.
func (self *MailClient) PasskeyCreationLogin(ctx context.Context, args *MailPasskeyCreateArgs) (*MailSecretLogin, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.PasskeyCreationLogin(ctx, args)
}

// MailVault.PasskeyAssertionLogin on this device's member's vault.
func (self *MailClient) PasskeyAssertionLogin(ctx context.Context, args *MailPasskeyAssertionArgs) (*MailSecretLogin, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.PasskeyAssertionLogin(ctx, args)
}

// entry as a vault read or write answers it: its passkey without the private key, which never leaves the core (the
// file header's secret row). The entry itself where it holds no passkey.
func mailVaultAnswerOf(entry *protocol.VaultEntry) *protocol.VaultEntry {
	if entry.GetPasskey() == nil {
		return entry
	}
	answer := proto.Clone(entry).(*protocol.VaultEntry)
	answer.Passkey.PrivateKey = nil
	return answer
}

// Whether rpId is the site of approval keys, or a name under it (fill.Approves).
func MailPasskeyApproves(rpId string) bool {
	return fill.Approves(rpId)
}

// ErrMailPasskeyInvalid unless rpId is a lowercase host name with a registrable domain, and for the site of approval keys,
// which Burner has on no device.
func mailPasskeyCheckRpId(rpId string) error {
	if fill.Approves(rpId) {
		return fmt.Errorf("%w: the site of approval keys", ErrMailPasskeyInvalid)
	}
	if !fill.CheckRpId(rpId) {
		return fmt.Errorf("%w: an rp id out of shape", ErrMailPasskeyInvalid)
	}
	return nil
}

// Whether entry's site holds rpId (the file header's site row).
func mailPasskeySiteHolds(entry *protocol.VaultEntry, rpId string) bool {
	return fill.HoldsRpId(entry.GetUrls(), rpId)
}

// The client data and its hash for a ceremony of ceremonyType at rpId (the file header's client row): the built
// client data and its SHA-256, or nil and the platform's hash.
func mailPasskeyClientData(client *MailPasskeyClient, ceremonyType string, rpId string, settings *MailPasskeySettings) ([]byte, []byte, error) {
	if client.Origin != "" || client.ClientDataHash == nil {
		if err := mailPasskeyCheckOrigin(client.Origin, rpId, settings); err != nil {
			return nil, nil, err
		}
	}
	if client.ClientDataHash != nil {
		if len(client.ClientDataHash) != sha256.Size || len(client.Challenge) != 0 {
			return nil, nil, fmt.Errorf("%w: a client data hash out of shape", ErrMailPasskeyInvalid)
		}
		return nil, bytes.Clone(client.ClientDataHash), nil
	}
	if len(client.Challenge) < max(1, settings.ChallengeMinByteCount) || settings.ChallengeMaxByteCount < len(client.Challenge) {
		return nil, nil, fmt.Errorf("%w: a challenge of %d bytes", ErrMailPasskeyInvalid, len(client.Challenge))
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	// WebAuthn §5.8.1.1's members in its order
	clientData := struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{Type: ceremonyType, Challenge: base64.RawURLEncoding.EncodeToString(client.Challenge), Origin: client.Origin}
	if err := encoder.Encode(clientData); err != nil {
		return nil, nil, fmt.Errorf("%w: the client data does not encode", ErrMailPasskeyInvalid)
	}
	clientDataJson := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	hash := sha256.Sum256(clientDataJson)
	return clientDataJson, hash[:], nil
}

// ErrMailPasskeyInvalid for an origin out of shape, ErrMailPasskeyRpMismatch for a web origin whose host is not rpId
// or a name under it (the file header's client row).
func mailPasskeyCheckOrigin(origin string, rpId string, settings *MailPasskeySettings) error {
	if origin == "" || settings.OriginMaxByteCount < len(origin) {
		return fmt.Errorf("%w: an origin out of shape", ErrMailPasskeyInvalid)
	}
	if hash, ok := strings.CutPrefix(origin, mailPasskeyAndroidOriginPrefix); ok {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(hash)
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("%w: an app origin out of shape", ErrMailPasskeyInvalid)
		}
		return nil
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || origin != "https://"+parsed.Host {
		return fmt.Errorf("%w: a web origin out of shape", ErrMailPasskeyInvalid)
	}
	host := parsed.Hostname()
	if host != dnsAsciiLower(host) {
		return fmt.Errorf("%w: a web origin out of shape", ErrMailPasskeyInvalid)
	}
	if port := parsed.Port(); port != "" && strings.Trim(port, "0123456789") != "" {
		return fmt.Errorf("%w: a web origin out of shape", ErrMailPasskeyInvalid)
	}
	if host != rpId && !strings.HasSuffix(host, "."+rpId) {
		return ErrMailPasskeyRpMismatch
	}
	return nil
}

// Whether allowed names credentialId.
func mailPasskeyAllows(allowed [][]byte, credentialId Id) bool {
	for _, allowedId := range allowed {
		if bytes.Equal(allowedId, credentialId[:]) {
			return true
		}
	}
	return false
}
