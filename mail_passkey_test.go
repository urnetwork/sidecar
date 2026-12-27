// AN-8's passkeys on T1 (sdk-ui-mail-passkeys): a registration and its assertions read back by Go's own parsers and
// verifier, the rp id held to the entry's site, consent, a deleted entry, a second device, a replacement only on the
// person's say, a racing write, a Put that keeps the passkey, the requests refused for their shape, and no byte of the
// private key in any answer, log line or error.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The test's relying party: shop.example, whose sign-in page is at login.shop.example.
const (
	testMailPasskeyRpId   = "shop.example"
	testMailPasskeyOrigin = "https://login.shop.example"
)

// A synthetic challenge of 32 bytes, distinct per seed.
func testMailPasskeyChallenge(seed string) []byte {
	challenge := sha256.Sum256([]byte("synthetic challenge " + seed))
	return challenge[:]
}

// A site entry for shop.example on device's vault.
func testMailPasskeyEntry(t *testing.T, device *mailVaultTestDevice) Id {
	t.Helper()
	entry, err := device.vault.PutVaultEntry(context.Background(), testMailVaultEntry("shop@otter-4821.acme.root.example", "a password"))
	if err != nil {
		t.Fatal(err)
	}
	entryId, _ := IdFromBytes(entry.GetEntryId())
	return entryId
}

// CreatePasskey's args for entryId at shop.example, its client data built from a challenge and the web origin.
func testMailPasskeyCreateArgs(entryId Id) *MailPasskeyCreateArgs {
	return &MailPasskeyCreateArgs{
		EntryId:    entryId,
		RpId:       testMailPasskeyRpId,
		UserHandle: []byte("synthetic user handle"),
		UserName:   "shopper",
		Client:     MailPasskeyClient{Challenge: testMailPasskeyChallenge("create"), Origin: testMailPasskeyOrigin, UserVerified: true},
	}
}

// PasskeyAssertion's args for entryId at shop.example.
func testMailPasskeyAssertionArgs(entryId Id) *MailPasskeyAssertionArgs {
	return &MailPasskeyAssertionArgs{
		EntryId: entryId,
		RpId:    testMailPasskeyRpId,
		Client:  MailPasskeyClient{Challenge: testMailPasskeyChallenge("get"), Origin: testMailPasskeyOrigin, UserVerified: true},
	}
}

// The private key the store holds for entryId, read from the stored entry as a fresh reader of the repo would.
func testMailPasskeyStoredKey(t *testing.T, store *mailVaultTestStore, entryId Id) []byte {
	t.Helper()
	file := store.file(MailVaultPath(entryId))
	if file == nil {
		t.Fatal("no stored entry")
	}
	entry := &protocol.VaultEntry{}
	if err := proto.Unmarshal(file.content, entry); err != nil {
		t.Fatal(err)
	}
	if len(entry.GetPasskey().GetPrivateKey()) != 32 {
		t.Fatalf("a stored key of %d bytes", len(entry.GetPasskey().GetPrivateKey()))
	}
	return entry.GetPasskey().GetPrivateKey()
}

// What a registration's attestation object holds once Go's parsers read it.
type testMailPasskeyParsed struct {
	flags        byte
	counter      uint32
	credentialId []byte
	publicKey    *ecdsa.PublicKey
}

// Reads registration as a relying party does (WebAuthn §7.1 steps 11 to 21 for fmt none), failing the test where it
// does not hold: the attestation object in CTAP2's canonical CBOR with fmt none and an empty statement, its
// authenticator data the registration's, the rp id's hash, a zero AAGUID, the credential id, and an ES256 COSE key
// equal to the SubjectPublicKeyInfo crypto/x509 parses.
func testMailPasskeyParseRegistration(t *testing.T, registration *MailPasskeyRegistration, rpId string) *testMailPasskeyParsed {
	t.Helper()
	object, err := presenceCborDecodeAll(registration.AttestationObject, 8)
	if err != nil || !object.hasTextKeysExactly("fmt", "attStmt", "authData") {
		t.Fatalf("the attestation object: %v", err)
	}
	format, _ := object.textKey("fmt")
	statement, _ := object.textKey("attStmt")
	authDataItem, _ := object.textKey("authData")
	if format.kind != presenceCborText || string(format.content) != "none" || statement.kind != presenceCborMap ||
		len(statement.keys) != 0 || authDataItem.kind != presenceCborBytes || !bytes.Equal(authDataItem.content, registration.AuthenticatorData) {
		t.Fatalf("fmt %q, statement %d keys, authData its own: %v", format.content, len(statement.keys), bytes.Equal(authDataItem.content, registration.AuthenticatorData))
	}
	authData := registration.AuthenticatorData
	rpIdHash := sha256.Sum256([]byte(rpId))
	if len(authData) < 37+16+2 || !bytes.Equal(authData[:32], rpIdHash[:]) {
		t.Fatal("the authenticator data's rp id hash")
	}
	parsed := &testMailPasskeyParsed{flags: authData[32], counter: binary.BigEndian.Uint32(authData[33:37])}
	if !bytes.Equal(authData[37:53], make([]byte, 16)) {
		t.Fatal("a nonzero AAGUID")
	}
	credentialIdSize := int(binary.BigEndian.Uint16(authData[53:55]))
	if credentialIdSize != 16 || len(authData) < 55+credentialIdSize {
		t.Fatalf("a credential id of %d bytes", credentialIdSize)
	}
	parsed.credentialId = authData[55 : 55+credentialIdSize]
	coseKey, rest, err := presenceCborDecode(authData[55+credentialIdSize:], 8)
	if err != nil || len(rest) != 0 || coseKey.kind != presenceCborMap || len(coseKey.keys) != 5 {
		t.Fatalf("the COSE key: %v, %d bytes after it", err, len(rest))
	}
	intOf := func(key int64) int64 {
		value, ok := coseKey.intKey(key)
		if !ok {
			t.Fatalf("no COSE key %d", key)
		}
		number, ok := value.int64Value()
		if !ok {
			t.Fatalf("COSE key %d is no integer", key)
		}
		return number
	}
	bytesOf := func(key int64) []byte {
		value, ok := coseKey.intKey(key)
		if !ok || value.kind != presenceCborBytes {
			t.Fatalf("COSE key %d is no byte string", key)
		}
		return value.content
	}
	if intOf(1) != 2 || intOf(3) != -7 || intOf(-1) != 1 {
		t.Fatalf("kty %d, alg %d, crv %d", intOf(1), intOf(3), intOf(-1))
	}
	spki, err := x509.ParsePKIXPublicKey(registration.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, ok := spki.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("a public key of type %T", spki)
	}
	point, err := publicKey.Bytes()
	if err != nil || !bytes.Equal(point, append(append([]byte{0x04}, bytesOf(-2)...), bytesOf(-3)...)) {
		t.Fatal("the COSE key is not the public key")
	}
	parsed.publicKey = publicKey
	if registration.PublicKeyAlgorithm != -7 {
		t.Fatalf("algorithm %d", registration.PublicKeyAlgorithm)
	}
	return parsed
}

// Fails the test unless assertion verifies under publicKey for rpId over clientDataHash, with Go's own verifier.
func testMailPasskeyVerify(t *testing.T, publicKey *ecdsa.PublicKey, assertion *MailPasskeyAssertion, rpId string, clientDataHash []byte) {
	t.Helper()
	rpIdHash := sha256.Sum256([]byte(rpId))
	if len(assertion.AuthenticatorData) != 37 || !bytes.Equal(assertion.AuthenticatorData[:32], rpIdHash[:]) {
		t.Fatalf("assertion authenticator data of %d bytes", len(assertion.AuthenticatorData))
	}
	digest := sha256.Sum256(append(bytes.Clone(assertion.AuthenticatorData), clientDataHash...))
	if !ecdsa.VerifyASN1(publicKey, digest[:], assertion.Signature) {
		t.Fatal("the assertion does not verify")
	}
}

// A registration reads back under Go's parsers with UP, UV, BE, BS and the attested credential, a zero counter and the
// client data WebAuthn's serialization writes; its assertion verifies under crypto/ecdsa over the client data the
// vault built, and over a hash the platform gave; a wrong challenge's signature does not verify.
func TestMailPasskeyRegistrationAndAssertionVerify(t *testing.T) {
	ctx := context.Background()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	args := testMailPasskeyCreateArgs(entryId)
	registration, err := device.vault.CreatePasskey(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	parsed := testMailPasskeyParseRegistration(t, registration, testMailPasskeyRpId)
	if parsed.flags != 0x01|0x04|0x08|0x10|0x40 || parsed.counter != 0 || !bytes.Equal(parsed.credentialId, registration.CredentialId[:]) {
		t.Fatalf("flags %#x, counter %d", parsed.flags, parsed.counter)
	}
	wantClientData := `{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(args.Client.Challenge) +
		`","origin":"https://login.shop.example","crossOrigin":false}`
	if string(registration.ClientDataJson) != wantClientData {
		t.Fatalf("client data %s", registration.ClientDataJson)
	}
	if registration.RpId != testMailPasskeyRpId || !bytes.Equal(registration.UserHandle, args.UserHandle) || !registration.Created.Equal(device.clock.now) {
		t.Fatalf("registration %q %q %v", registration.RpId, registration.UserHandle, registration.Created)
	}

	assertionArgs := testMailPasskeyAssertionArgs(entryId)
	assertion, err := device.vault.PasskeyAssertion(ctx, assertionArgs)
	if err != nil {
		t.Fatal(err)
	}
	if assertion.CredentialId != registration.CredentialId || !bytes.Equal(assertion.UserHandle, args.UserHandle) {
		t.Fatal("the assertion names another credential or user")
	}
	if flags := assertion.AuthenticatorData[32]; flags != 0x01|0x04|0x08|0x10 {
		t.Fatalf("assertion flags %#x", flags)
	}
	clientData := map[string]any{}
	if err := json.Unmarshal(assertion.ClientDataJson, &clientData); err != nil || clientData["type"] != "webauthn.get" ||
		clientData["challenge"] != base64.RawURLEncoding.EncodeToString(assertionArgs.Client.Challenge) ||
		clientData["origin"] != testMailPasskeyOrigin || clientData["crossOrigin"] != false {
		t.Fatalf("client data %s, %v", assertion.ClientDataJson, err)
	}
	clientDataHash := sha256.Sum256(assertion.ClientDataJson)
	testMailPasskeyVerify(t, parsed.publicKey, assertion, testMailPasskeyRpId, clientDataHash[:])
	otherHash := sha256.Sum256([]byte("another ceremony's client data"))
	digest := sha256.Sum256(append(bytes.Clone(assertion.AuthenticatorData), otherHash[:]...))
	if ecdsa.VerifyASN1(parsed.publicKey, digest[:], assertion.Signature) {
		t.Fatal("the signature verifies over another client data")
	}

	// the platform's hash, an unverified person, and an allow list naming the credential among others
	platformHash := sha256.Sum256([]byte(`{"type":"webauthn.get","challenge":"from a browser"}`))
	hashed, err := device.vault.PasskeyAssertion(ctx, &MailPasskeyAssertionArgs{
		EntryId: entryId, RpId: testMailPasskeyRpId, Client: MailPasskeyClient{ClientDataHash: platformHash[:]},
		AllowCredentialIds: [][]byte{bytes.Repeat([]byte{0x7f}, 16), registration.CredentialId[:]},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hashed.ClientDataJson != nil || hashed.AuthenticatorData[32] != 0x01|0x08|0x10 {
		t.Fatalf("client data %q, flags %#x", hashed.ClientDataJson, hashed.AuthenticatorData[32])
	}
	testMailPasskeyVerify(t, parsed.publicKey, hashed, testMailPasskeyRpId, platformHash[:])

	// an Android app's origin
	appOrigin := "android:apk-key-hash:" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	appAssertion, err := device.vault.PasskeyAssertion(ctx, &MailPasskeyAssertionArgs{
		EntryId: entryId, RpId: testMailPasskeyRpId, Client: MailPasskeyClient{Challenge: testMailPasskeyChallenge("app"), Origin: appOrigin},
	})
	if err != nil || !strings.Contains(string(appAssertion.ClientDataJson), `"origin":"`+appOrigin+`"`) {
		t.Fatalf("an app's assertion %s, %v", appAssertion.ClientDataJson, err)
	}
	appHash := sha256.Sum256(appAssertion.ClientDataJson)
	testMailPasskeyVerify(t, parsed.publicKey, appAssertion, testMailPasskeyRpId, appHash[:])
}

// An rp id the entry's site does not hold makes nothing; an origin that is not the rp id's either; an assertion for an
// rp id other than the passkey's, or once the entry's site no longer holds it, signs nothing; an allow list without
// the entry's credential signs nothing.
func TestMailPasskeyRefusesAWrongRpId(t *testing.T) {
	ctx := context.Background()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	for name, mutate := range map[string]func(args *MailPasskeyCreateArgs){
		"another site": func(args *MailPasskeyCreateArgs) {
			args.RpId = "other.example"
			args.Client.Origin = "https://other.example"
		},
		"an origin of another site": func(args *MailPasskeyCreateArgs) { args.Client.Origin = "https://other.example" },
		"an origin above the rp id": func(args *MailPasskeyCreateArgs) {
			args.RpId = "login.shop.example"
			args.Client.Origin = "https://shop.example"
		},
		"an origin that ends the same": func(args *MailPasskeyCreateArgs) { args.Client.Origin = "https://evilshop.example" },
	} {
		args := testMailPasskeyCreateArgs(entryId)
		mutate(args)
		writes := device.store.writeCount
		if _, err := device.vault.CreatePasskey(ctx, args); !errors.Is(err, ErrMailPasskeyRpMismatch) {
			t.Errorf("%s: %v", name, err)
		}
		if device.store.writeCount != writes {
			t.Errorf("%s: wrote", name)
		}
	}
	// a name under the site is the site's
	underArgs := testMailPasskeyCreateArgs(entryId)
	underArgs.RpId = "login.shop.example"
	if _, err := device.vault.CreatePasskey(ctx, underArgs); err != nil {
		t.Fatalf("an rp id under the site: %v", err)
	}
	assertionArgs := testMailPasskeyAssertionArgs(entryId)
	if _, err := device.vault.PasskeyAssertion(ctx, assertionArgs); !errors.Is(err, ErrMailPasskeyRpMismatch) {
		t.Fatalf("an assertion for the site above the passkey's rp id: %v", err)
	}
	assertionArgs.RpId = "login.shop.example"
	if _, err := device.vault.PasskeyAssertion(ctx, assertionArgs); err != nil {
		t.Fatalf("the passkey's own rp id: %v", err)
	}
	assertionArgs.AllowCredentialIds = [][]byte{bytes.Repeat([]byte{0x7f}, 16)}
	if _, err := device.vault.PasskeyAssertion(ctx, assertionArgs); !errors.Is(err, ErrMailPasskeyAbsent) {
		t.Fatalf("an allow list without the credential: %v", err)
	}
	assertionArgs.AllowCredentialIds = nil
	// the person moves the entry to another site
	if _, err := device.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		current.Urls = []string{"https://other.example"}
		return current, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.vault.PasskeyAssertion(ctx, assertionArgs); !errors.Is(err, ErrMailPasskeyRpMismatch) {
		t.Fatalf("an assertion after the site changed: %v", err)
	}
	// an entry whose urls name no host holds no site
	bare, err := device.vault.PutVaultEntry(ctx, &protocol.VaultEntry{Address: "news@heron-1207.acme.root.example", Title: "no site"})
	if err != nil {
		t.Fatal(err)
	}
	bareId, _ := IdFromBytes(bare.GetEntryId())
	if _, err := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(bareId)); !errors.Is(err, ErrMailPasskeyRpMismatch) {
		t.Fatalf("an entry with no site: %v", err)
	}
}

// A device that is not the owner's consented one, or a vault with no authority, makes and signs nothing and reaches
// no store; once consented, the same device signs.
func TestMailPasskeyRefusesADeviceWithoutConsent(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	owner := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, owner)
	if _, err := owner.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId)); err != nil {
		t.Fatal(err)
	}
	parked := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	parked.authority.set(testMailVaultOtherId, testMailVaultOwnerId, false)
	noAuthority := newMailVault(store, testMailVaultOwnerId, testMailVaultDeviceId, nil, owner.clock, nil, DefaultMailVaultSettings())
	reads, writes := store.readCount, store.writeCount
	for name, vault := range map[string]*MailVault{"unconsented": parked.vault, "no authority": noAuthority} {
		createArgs := testMailPasskeyCreateArgs(entryId)
		createArgs.Replace = true
		if _, err := vault.CreatePasskey(ctx, createArgs); !errors.Is(err, ErrMailVaultNotConsented) {
			t.Errorf("%s: create: %v", name, err)
		}
		if _, err := vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(entryId)); !errors.Is(err, ErrMailVaultNotConsented) {
			t.Errorf("%s: assert: %v", name, err)
		}
	}
	if store.readCount != reads || store.writeCount != writes {
		t.Fatalf("a refused device reached the store: %d reads, %d writes", store.readCount-reads, store.writeCount-writes)
	}
	parked.authority.set(testMailVaultOtherId, testMailVaultOwnerId, true)
	if _, err := parked.vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(entryId)); err != nil {
		t.Fatalf("once consented: %v", err)
	}
}

// A deleted entry signs nothing and takes no passkey, on the device that deleted it and on a fresh one.
func TestMailPasskeyDeletedEntrySignsNothing(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	if _, err := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId)); err != nil {
		t.Fatal(err)
	}
	if err := device.vault.DeleteVaultEntry(ctx, entryId); err != nil {
		t.Fatal(err)
	}
	fresh := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	for name, vault := range map[string]*MailVault{"the deleting device": device.vault, "a fresh device": fresh.vault} {
		if _, err := vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(entryId)); !errors.Is(err, ErrMailVaultEntryDeleted) {
			t.Errorf("%s: assert: %v", name, err)
		}
		createArgs := testMailPasskeyCreateArgs(entryId)
		createArgs.Replace = true
		if _, err := vault.CreatePasskey(ctx, createArgs); !errors.Is(err, ErrMailVaultEntryDeleted) {
			t.Errorf("%s: create: %v", name, err)
		}
	}
	if _, err := device.vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(evsTestId("an entry never made"))); !errors.Is(err, ErrMailVaultEntryAbsent) {
		t.Fatalf("an entry never made: %v", err)
	}
	// an entry with no passkey signs nothing either
	plain := testMailPasskeyEntry(t, device)
	if _, err := device.vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(plain)); !errors.Is(err, ErrMailPasskeyAbsent) {
		t.Fatalf("an entry with no passkey: %v", err)
	}
}

// A passkey the phone made signs on the owner's desktop, another consented device reading the same vault, under the
// public key of the phone's registration.
func TestMailPasskeyMadeOnOneDeviceSignsOnAnother(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	phone := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	desktop := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	entryId := testMailPasskeyEntry(t, phone)
	registration, err := phone.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId))
	if err != nil {
		t.Fatal(err)
	}
	parsed := testMailPasskeyParseRegistration(t, registration, testMailPasskeyRpId)
	assertion, err := desktop.vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(entryId))
	if err != nil {
		t.Fatal(err)
	}
	if assertion.CredentialId != registration.CredentialId {
		t.Fatal("the desktop signed with another credential")
	}
	clientDataHash := sha256.Sum256(assertion.ClientDataJson)
	testMailPasskeyVerify(t, parsed.publicKey, assertion, testMailPasskeyRpId, clientDataHash[:])
	// the desktop's read shows the passkey without its key
	entry, err := desktop.vault.VaultEntry(ctx, entryId)
	if err != nil || entry.GetPasskey() == nil || !bytes.Equal(entry.GetPasskey().GetCredentialId(), registration.CredentialId[:]) ||
		entry.GetPasskey().GetRpId() != testMailPasskeyRpId || entry.GetPasskey().GetUserName() != "shopper" ||
		len(entry.GetPasskey().GetPrivateKey()) != 0 {
		t.Fatalf("the desktop's entry %v, %v", entry.GetPasskey(), err)
	}
}

// A second passkey for the site replaces the first only on the person's say: without it the first stands and nothing
// is written; with it the new credential signs and the old one no longer does.
func TestMailPasskeyReplacesOnlyOnThePersonsSay(t *testing.T) {
	ctx := context.Background()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	first, err := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId))
	if err != nil {
		t.Fatal(err)
	}
	firstKey := testMailPasskeyStoredKey(t, device.store, entryId)
	writes := device.store.writeCount
	if _, err := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId)); !errors.Is(err, ErrMailPasskeyStands) {
		t.Fatalf("a second passkey unasked: %v", err)
	}
	if device.store.writeCount != writes || !bytes.Equal(testMailPasskeyStoredKey(t, device.store, entryId), firstKey) {
		t.Fatal("a refused second passkey wrote")
	}
	replaceArgs := testMailPasskeyCreateArgs(entryId)
	replaceArgs.Replace = true
	second, err := device.vault.CreatePasskey(ctx, replaceArgs)
	if err != nil {
		t.Fatal(err)
	}
	if second.CredentialId == first.CredentialId || bytes.Equal(testMailPasskeyStoredKey(t, device.store, entryId), firstKey) {
		t.Fatal("the replacement kept the first credential")
	}
	assertionArgs := testMailPasskeyAssertionArgs(entryId)
	assertionArgs.AllowCredentialIds = [][]byte{first.CredentialId[:]}
	if _, err := device.vault.PasskeyAssertion(ctx, assertionArgs); !errors.Is(err, ErrMailPasskeyAbsent) {
		t.Fatalf("the replaced credential signed: %v", err)
	}
	assertionArgs.AllowCredentialIds = nil
	assertion, err := device.vault.PasskeyAssertion(ctx, assertionArgs)
	if err != nil {
		t.Fatal(err)
	}
	parsed := testMailPasskeyParseRegistration(t, second, testMailPasskeyRpId)
	clientDataHash := sha256.Sum256(assertion.ClientDataJson)
	testMailPasskeyVerify(t, parsed.publicKey, assertion, testMailPasskeyRpId, clientDataHash[:])
}

// A Put or an update of the entry keeps the passkey the newest version holds, whatever the caller sends: a passkey
// the caller made up, or none.
func TestMailPasskeyPutKeepsThePasskey(t *testing.T) {
	ctx := context.Background()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	registration, err := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId))
	if err != nil {
		t.Fatal(err)
	}
	key := testMailPasskeyStoredKey(t, device.store, entryId)
	entry, err := device.vault.VaultEntry(ctx, entryId)
	if err != nil {
		t.Fatal(err)
	}
	forged := proto.Clone(entry).(*protocol.VaultEntry)
	forged.Notes = "an edit"
	forged.Passkey = &protocol.VaultPasskey{CredentialId: bytes.Repeat([]byte{1}, 16), RpId: "other.example", PrivateKey: bytes.Repeat([]byte{2}, 32)}
	written, err := device.vault.PutVaultEntry(ctx, forged)
	if err != nil {
		t.Fatal(err)
	}
	dropped := proto.Clone(written).(*protocol.VaultEntry)
	dropped.Passkey = nil
	dropped.Title = "another edit"
	if written, err = device.vault.PutVaultEntry(ctx, dropped); err != nil {
		t.Fatal(err)
	}
	title := "a third edit"
	if written, err = device.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		if len(current.GetPasskey().GetPrivateKey()) != 0 {
			t.Error("an update saw the private key")
		}
		current.Title = title
		current.Passkey = nil
		return current, nil
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written.GetPasskey().GetCredentialId(), registration.CredentialId[:]) || written.GetTitle() != title ||
		written.GetNotes() != "an edit" || !bytes.Equal(testMailPasskeyStoredKey(t, device.store, entryId), key) {
		t.Fatalf("the passkey after the edits: %v", written.GetPasskey())
	}
	if _, err := device.vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(entryId)); err != nil {
		t.Fatalf("the passkey after the edits signs: %v", err)
	}
}

// Another device's Used at landing between a creation's read and its write makes the creation read and apply again,
// with the same credential: both stand.
func TestMailPasskeyCreateOverARacingWriteKeepsBoth(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	phone := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	desktop := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	entryId := testMailPasskeyEntry(t, phone)
	store.beforeWrite = func() {
		if err := desktop.vault.NoteUsedAt(ctx, "shop@otter-4821.acme.root.example", "mail.shop.example", desktop.clock.now); err != nil {
			t.Errorf("the desktop's use: %v", err)
		}
	}
	writes := store.writeCount
	registration, err := phone.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId))
	if err != nil {
		t.Fatal(err)
	}
	if store.writeCount-writes != 3 {
		t.Fatalf("%d writes, not the use, the refused creation and the creation again", store.writeCount-writes)
	}
	entry, err := phone.vault.VaultEntry(ctx, entryId)
	if err != nil || len(entry.GetUsedAt()) != 1 || !bytes.Equal(entry.GetPasskey().GetCredentialId(), registration.CredentialId[:]) {
		t.Fatalf("after the race: used at %v, passkey %v, %v", entry.GetUsedAt(), entry.GetPasskey(), err)
	}
}

// Requests out of shape refuse before anything is read or written.
func TestMailPasskeyRefusesARequestOutOfShape(t *testing.T) {
	ctx := context.Background()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	hash := sha256.Sum256([]byte("client data"))
	for name, mutate := range map[string]func(args *MailPasskeyCreateArgs){
		"no entry":           func(args *MailPasskeyCreateArgs) { args.EntryId = Id{} },
		"no rp id":           func(args *MailPasskeyCreateArgs) { args.RpId = "" },
		"an uppercase rp id": func(args *MailPasskeyCreateArgs) { args.RpId = "Shop.example" },
		"a public suffix":    func(args *MailPasskeyCreateArgs) { args.RpId = "example" },
		"an address":         func(args *MailPasskeyCreateArgs) { args.RpId = "192.0.2.1" },
		"an approval key": func(args *MailPasskeyCreateArgs) {
			args.RpId, args.Client.Origin = "ur.io", "https://ur.io"
		},
		"an approval key of a name under it": func(args *MailPasskeyCreateArgs) {
			args.RpId, args.Client.Origin = "sidecar.ur.io", "https://sidecar.ur.io"
		},
		"no user handle":             func(args *MailPasskeyCreateArgs) { args.UserHandle = nil },
		"a long user handle":         func(args *MailPasskeyCreateArgs) { args.UserHandle = make([]byte, 65) },
		"a user name not UTF-8":      func(args *MailPasskeyCreateArgs) { args.UserName = "\xff" },
		"a short challenge":          func(args *MailPasskeyCreateArgs) { args.Client.Challenge = make([]byte, 15) },
		"no origin":                  func(args *MailPasskeyCreateArgs) { args.Client.Origin = "" },
		"an http origin":             func(args *MailPasskeyCreateArgs) { args.Client.Origin = "http://shop.example" },
		"an origin with a path":      func(args *MailPasskeyCreateArgs) { args.Client.Origin = "https://shop.example/login" },
		"an uppercase origin":        func(args *MailPasskeyCreateArgs) { args.Client.Origin = "https://SHOP.example" },
		"an app origin out of shape": func(args *MailPasskeyCreateArgs) { args.Client.Origin = "android:apk-key-hash:short" },
		"a hash beside a challenge":  func(args *MailPasskeyCreateArgs) { args.Client.ClientDataHash = hash[:] },
		"a hash of the wrong size":   func(args *MailPasskeyCreateArgs) { args.Client = MailPasskeyClient{ClientDataHash: hash[:16]} },
		"a hash beside a wrong origin": func(args *MailPasskeyCreateArgs) {
			args.Client = MailPasskeyClient{ClientDataHash: hash[:], Origin: "ftp://shop.example"}
		},
	} {
		args := testMailPasskeyCreateArgs(entryId)
		mutate(args)
		reads, writes := device.store.readCount, device.store.writeCount
		if _, err := device.vault.CreatePasskey(ctx, args); !errors.Is(err, ErrMailPasskeyInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if device.store.readCount != reads || device.store.writeCount != writes {
			t.Errorf("%s: reached the store", name)
		}
	}
	approval := testMailPasskeyAssertionArgs(entryId)
	approval.RpId, approval.Client.Origin = "ur.io", "https://ur.io"
	if _, err := device.vault.PasskeyAssertion(ctx, approval); !errors.Is(err, ErrMailPasskeyInvalid) {
		t.Errorf("a signature by an approval key: %v", err)
	}
	tooMany := testMailPasskeyAssertionArgs(entryId)
	tooMany.AllowCredentialIds = make([][]byte, 65)
	if _, err := device.vault.PasskeyAssertion(ctx, tooMany); !errors.Is(err, ErrMailPasskeyInvalid) {
		t.Errorf("65 credential ids: %v", err)
	}
	unsettled := newMailVaultTestDevice(t, device.store, testMailVaultDeviceId, func(settings *MailVaultSettings) { settings.Passkey = nil })
	if _, err := unsettled.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId)); !errors.Is(err, ErrMailPasskeyInvalid) {
		t.Errorf("no passkey settings: %v", err)
	}
	// a platform's hash with its origin checked
	hashed := testMailPasskeyCreateArgs(entryId)
	hashed.Client = MailPasskeyClient{ClientDataHash: hash[:], Origin: testMailPasskeyOrigin}
	if registration, err := device.vault.CreatePasskey(ctx, hashed); err != nil || registration.ClientDataJson != nil {
		t.Fatalf("a creation over the platform's hash: %v", err)
	}
}

// No byte of the private key reaches an answer, a read of the vault, a log line or an error, in any spelling.
func TestMailPasskeyKeyReachesNoAnswer(t *testing.T) {
	ctx := context.Background()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	registration, err := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId))
	if err != nil {
		t.Fatal(err)
	}
	key := testMailPasskeyStoredKey(t, store, entryId)
	assertion, err := device.vault.PasskeyAssertion(ctx, testMailPasskeyAssertionArgs(entryId))
	if err != nil {
		t.Fatal(err)
	}
	answers := []any{registration, assertion}
	entry, err := device.vault.VaultEntry(ctx, entryId)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := device.vault.VaultEntries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	put, err := device.vault.PutVaultEntry(ctx, proto.Clone(entry).(*protocol.VaultEntry))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := device.vault.UpdateVaultEntry(ctx, entryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		current.Notes = "an edit"
		return current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, read := range append([]*protocol.VaultEntry{entry, put, updated}, entries...) {
		encoded, err := proto.Marshal(read)
		if err != nil {
			t.Fatal(err)
		}
		answers = append(answers, encoded, read.String())
	}
	_, refusal := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId))
	text := device.log.text() + "\n" + refusal.Error()
	for _, answer := range answers {
		encoded, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		text += "\n" + string(encoded) + "\n" + fmt.Sprintf("%v %+v %x", answer, answer, answer)
	}
	for _, spelling := range []string{
		string(key), hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key),
		base64.StdEncoding.EncodeToString(key)[:20], hex.EncodeToString(key)[:20],
	} {
		if strings.Contains(text, spelling) {
			t.Fatalf("the private key reached an answer, a log line or an error")
		}
	}
	for _, answer := range answers {
		if raw, ok := answer.([]byte); ok && bytes.Contains(raw, key) {
			t.Fatal("the private key is in an encoded answer")
		}
	}
	if len(entry.GetPasskey().GetCredentialId()) != 16 {
		t.Fatal("the read lost the passkey's public part")
	}
}

// The login a prompt names comes before each ceremony, which it refuses for what the ceremony would, and the ceremony
// refuses an entry that is not that login any more: renamed, its passkey another's, or gone.
func TestMailPasskeyTakesTheLoginAPromptNamed(t *testing.T) {
	ctx := context.Background()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	entryId := testMailPasskeyEntry(t, device)
	create, assert := testMailPasskeyCreateArgs(entryId), testMailPasskeyAssertionArgs(entryId)

	if _, err := device.vault.PasskeyAssertionLogin(ctx, assert); !errors.Is(err, ErrMailPasskeyAbsent) {
		t.Fatalf("a sign-in with no passkey: %v", err)
	}
	other := testMailPasskeyCreateArgs(entryId)
	other.RpId = "other.example"
	if _, err := device.vault.PasskeyCreationLogin(ctx, other); err == nil {
		t.Fatal("a passkey for another site has a prompt")
	}
	login, err := device.vault.PasskeyCreationLogin(ctx, create)
	if err != nil || login.EntryId != entryId || login.PasskeySite != "" {
		t.Fatalf("the creation's login %+v, %v", login, err)
	}
	create.Login = login
	if _, err := device.vault.CreatePasskey(ctx, create); err != nil {
		t.Fatal(err)
	}
	if _, err := device.vault.PasskeyCreationLogin(ctx, testMailPasskeyCreateArgs(entryId)); !errors.Is(err, ErrMailPasskeyStands) {
		t.Fatalf("a second passkey without the person's say: %v", err)
	}

	signing, err := device.vault.PasskeyAssertionLogin(ctx, assert)
	if err != nil || signing.PasskeySite != testMailPasskeyRpId || signing.PasskeyAccount != create.UserName {
		t.Fatalf("the sign-in's login %+v, %v", signing, err)
	}
	assert.Login = signing
	if _, err := device.vault.PasskeyAssertion(ctx, assert); err != nil {
		t.Fatal(err)
	}
	// the passkey is another one by the time the person answered
	create.Login, create.Replace = nil, true
	if _, err := device.vault.CreatePasskey(ctx, create); err != nil {
		t.Fatal(err)
	}
	if _, err := device.vault.PasskeyAssertion(ctx, assert); !errors.Is(err, ErrMailSecretChanged) {
		t.Fatalf("a sign-in with another passkey than the prompt's: %v", err)
	}
	assert.Login = nil
	if assert.Login, err = device.vault.PasskeyAssertionLogin(ctx, assert); err != nil {
		t.Fatal(err)
	}
	if create.Login, err = device.vault.PasskeyCreationLogin(ctx, create); err != nil {
		t.Fatal(err)
	}
	if err := device.vault.DeleteVaultEntry(ctx, entryId); err != nil {
		t.Fatal(err)
	}
	if _, err := device.vault.PasskeyAssertion(ctx, assert); !errors.Is(err, ErrMailSecretChanged) {
		t.Errorf("a sign-in of a login that is gone: %v", err)
	}
	if _, err := device.vault.CreatePasskey(ctx, create); !errors.Is(err, ErrMailSecretChanged) {
		t.Errorf("a passkey for a login that is gone: %v", err)
	}
}

// The unlock for one login makes and signs for no other, not even one with the same names.
func TestMailPasskeyUnlockForOneLoginIsNoOthers(t *testing.T) {
	ctx := context.Background()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	first, second := testMailPasskeyEntry(t, device), testMailPasskeyEntry(t, device)
	login, err := device.vault.PasskeyCreationLogin(ctx, testMailPasskeyCreateArgs(first))
	if err != nil {
		t.Fatal(err)
	}
	args := testMailPasskeyCreateArgs(second)
	args.Login = login
	if _, err := device.vault.CreatePasskey(ctx, args); !errors.Is(err, ErrMailSecretChanged) {
		t.Fatalf("another login's passkey made under the first's unlock: %v", err)
	}
	for _, entryId := range []Id{first, second} {
		if _, err := device.vault.CreatePasskey(ctx, testMailPasskeyCreateArgs(entryId)); err != nil {
			t.Fatal(err)
		}
	}
	signing := testMailPasskeyAssertionArgs(second)
	if signing.Login, err = device.vault.PasskeyAssertionLogin(ctx, testMailPasskeyAssertionArgs(first)); err != nil {
		t.Fatal(err)
	}
	if _, err := device.vault.PasskeyAssertion(ctx, signing); !errors.Is(err, ErrMailSecretChanged) {
		t.Fatalf("another login's sign-in under the first's unlock: %v", err)
	}
}
