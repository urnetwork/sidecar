// §7.9's Delegations on the test network: a Delegation's shape and signers, its key's admissions with exactly its tags
// and its max_admits for life, its end and its key's drops (FS-18's log cases), and FS-102's copied whole bundle: a
// compromise revocation of an agent it admitted ending it, a removed agent leaving it admitting until a DelegationRevoke
// with since_n parks the thief's agent, max_admits holding across a fold, and a repost of the same revocation bytes
// landing once. A Delegation's key is the double key its bundle's seed makes (§6.9; owner decision 821): a Delegation
// or an admission that dropped or swapped a half is refused, as is one past its Delegation's not_after, and a reader
// holding only the key's hash takes the key from Signed.public_key. Every refusal holds at a new device and a rows-only
// gate as at a long-running reader.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One Delegation of the test network: its id, its key and what it declared. An agent's Delegation's key is the double
// key (§6.9) its bundle's 32-byte signing seed makes; a forwarding Delegation's (config_forwarding_test.go) is the
// Ed25519 key its row names until that kind of key switches, signing in the seam's form, which no reader takes from a
// Delegation (owner decision 821).
type testConfigDelegation struct {
	id         []byte
	seed       []byte
	signingKey *bridge.SigningKey
	key        ed25519.PrivateKey
	tagIds     []Id
	notAfter   int64
}

// The double key a Delegation's signing seed makes (§6.9), the seed from label.
func testConfigDelegationKey(t testing.TB, label string) ([]byte, *bridge.SigningKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("config test delegation key " + label))
	key, err := bridge.NewSigningKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return seed[:], key
}

// A Delegation's statement by signer at the tip: its tags, max_admits and not_after, its keys from label, and the
// Delegation it declares but for its id, which the log gives it.
func (self *testConfigNet) delegationStatement(label string, tagIds []Id, maxAdmits uint32, notAfter int64) (*protocol.Delegation, *testConfigDelegation) {
	seed, key := testConfigDelegationKey(self.t, "delegation "+label)
	delegation := &protocol.Delegation{
		Header:               self.header(),
		Pubkey:               key.PublicKey(),
		ReaderXwingPublicKey: bytes.Repeat([]byte{0x5a}, configXwingPublicKeyByteCount),
		MaxAdmits:            maxAdmits,
		NotAfter:             notAfter,
	}
	for _, tagId := range tagIds {
		delegation.TagIds = append(delegation.TagIds, tagId.Bytes())
	}
	return delegation, &testConfigDelegation{seed: seed, signingKey: key, tagIds: tagIds, notAfter: notAfter}
}

// Declares a Delegation, signed by signer, failing the test unless it takes effect.
func (self *testConfigNet) delegate(signer testConfigDevice, label string, tagIds []Id, maxAdmits uint32, notAfter int64) *testConfigDelegation {
	self.t.Helper()
	statement, delegation := self.delegationStatement(label, tagIds, maxAdmits, notAfter)
	verdict := self.mustPost(signer, bridge.SignedType_SIGNED_DELEGATION, statement)
	delegation.id = bytes.Clone(verdict.StatementId[:])
	return delegation
}

// body as a Signed by the Delegation's key, as §6.9's Signers name it: signer_id its delegation_id, key_id its key's
// hash (bridge.SigningKeyHash), which its row holds, and no key carried; a double key's signature holds both halves.
// Unencoded, for a test to change first.
func (self *testConfigNet) signedByDelegation(delegation *testConfigDelegation, signedType bridge.SignedType, body proto.Message) *bridge.Signed {
	self.t.Helper()
	bodyBytes := testConfigMarshal(self.t, body)
	purpose, _ := ConfigStatementPurpose(signedType)
	var publicKey, signature []byte
	if delegation.signingKey != nil {
		var err error
		if signature, err = delegation.signingKey.Sign(purpose, signedType, bodyBytes); err != nil {
			self.t.Fatal(err)
		}
		publicKey = delegation.signingKey.PublicKey()
	} else {
		// a forwarding Delegation's key, through the seam: the double key of its seed
		seamKey, err := bridge.TestSigningKeyFromSeed(delegation.key.Seed())
		if err != nil {
			self.t.Fatal(err)
		}
		publicKey, signature = seamKey.PublicKey(), seamKey.Sign(purpose, signedType, bodyBytes)
	}
	keyHash := bridge.SigningKeyHash(publicKey)
	return &bridge.Signed{
		Body:      bodyBytes,
		SignerId:  bytes.Clone(delegation.id),
		KeyId:     keyHash[:],
		Signature: signature,
		Type:      uint32(signedType),
	}
}

// body signed by the Delegation's key, as a Signed's bytes (signedByDelegation).
func (self *testConfigNet) signByDelegation(delegation *testConfigDelegation, signedType bridge.SignedType, body proto.Message) []byte {
	self.t.Helper()
	return testConfigMarshal(self.t, self.signedByDelegation(delegation, signedType, body))
}

// Signs by the Delegation's key, sequences and applies.
func (self *testConfigNet) postByDelegation(delegation *testConfigDelegation, signedType bridge.SignedType, body proto.Message) ConfigVerdict {
	self.t.Helper()
	return self.push(self.makeEntry(bridge.AuthEntryKindStatement, self.signByDelegation(delegation, signedType, body)))
}

// An agent's SidecarAdmit carrying the Delegation's tags, ephemeral or not, with notAfter.
func (self *testConfigNet) agentAdmission(delegation *testConfigDelegation, agent testConfigDevice, ephemeral bool, notAfter int64) *protocol.SidecarAdmit {
	return self.admission(agent, delegation.tagIds, ephemeral, notAfter, 0)
}

// Every kind of reader of the log as it stands, beside the net's own: another long-running reader, and a new device
// and a rows-only gate each started at the newest base from what the net's reader retains.
func (self *testConfigNet) everyReader() []*ConfigLog {
	self.t.Helper()
	retained := self.log.Retained()
	restored, err := RestoreConfigLog(testConfigLogSettings(), retained, self.source)
	if err != nil {
		self.t.Fatal(err)
	}
	gate, err := RestoreConfigLogRowsOnly(testConfigLogSettings(), retained, self.rowsOnlySource(), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return []*ConfigLog{self.newReader(), restored, gate}
}

// everyReader's readers, each running a log of its own settings(): a test whose readers must not find a key another
// reader kept gives each its own store there, as each device has its own.
func (self *testConfigNet) everyReaderOf(settings func() *ConfigLogSettings) []*ConfigLog {
	self.t.Helper()
	retained := self.log.Retained()
	restored, err := RestoreConfigLog(settings(), retained, self.source)
	if err != nil {
		self.t.Fatal(err)
	}
	gate, err := RestoreConfigLogRowsOnly(settings(), retained, self.rowsOnlySource(), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	reader, err := NewConfigLog(settings(), self.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, entryBytes := range self.entries {
		if _, err := reader.Apply(entryBytes, self.source); err != nil {
			self.t.Fatal(err)
		}
	}
	return []*ConfigLog{reader, restored, gate}
}

// Whether every reader holds the net's verdict at each position after the newest base, and its state.
func (self *testConfigNet) everyReaderAgrees() {
	self.t.Helper()
	self.readersAgree(self.everyReader())
}

// Whether each of readers holds the net's verdict at each position after the newest base, and its state.
func (self *testConfigNet) readersAgree(readers []*ConfigLog) {
	self.t.Helper()
	from := self.log.State().Base().GetVersion() + 1
	for i, reader := range readers {
		for n := from; n <= self.n; n += 1 {
			want, got := self.log.keptEntry(n), reader.keptEntry(n)
			if want == nil || got == nil {
				self.t.Fatalf("reader %d: no verdict at %d", i, n)
			}
			if want.verdict.Accepted() != got.verdict.Accepted() ||
				testConfigRefusalClass(want.verdict.Refusal) != testConfigRefusalClass(got.verdict.Refusal) {
				self.t.Errorf("reader %d at %d: %v, the net's reader %v", i, n, got.verdict.Refusal, want.verdict.Refusal)
			}
		}
		testConfigStatesEqual(self.t, reader.State(), self.log.State())
	}
}

// A network whose owner owns tags ci and deploy, so its devices may delegate them.
func newTestConfigTagNet(t *testing.T) (*testConfigNet, Id, Id) {
	net := newTestConfigNet(t)
	ci, deploy := testConfigId("tag ci"), testConfigId("tag deploy")
	net.withTagOwner(ci, net.ownerMemberId)
	net.withTagOwner(deploy, net.ownerMemberId)
	return net, ci, deploy
}

// A Delegation's shape: tags, keys, max_admits and a not_after within 90 days; an Owner's, Admin's or Network admin's
// device that owns each tag; a device, never a Delegation, so a Delegation never re-delegates.
func TestADelegationsShapeAndSigners(t *testing.T) {
	net, ci, deploy := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	member, first := net.consentedMember("m")
	net.withTagOwner(testConfigId("tag m"), member)

	cases := []struct {
		name   string
		edit   func(delegation *protocol.Delegation)
		signer testConfigDevice
		want   error
	}{
		{name: "no tag", edit: func(delegation *protocol.Delegation) { delegation.TagIds = nil }, signer: net.owner, want: ErrConfigRule},
		{name: "a short signing key", edit: func(delegation *protocol.Delegation) { delegation.Pubkey = delegation.Pubkey[:31] }, signer: net.owner, want: ErrConfigRule},
		{name: "a short reader key", edit: func(delegation *protocol.Delegation) {
			delegation.ReaderXwingPublicKey = delegation.ReaderXwingPublicKey[:32]
		}, signer: net.owner, want: ErrConfigRule},
		{name: "no admits", edit: func(delegation *protocol.Delegation) { delegation.MaxAdmits = 0 }, signer: net.owner, want: ErrConfigRule},
		{name: "a past not_after", edit: func(delegation *protocol.Delegation) { delegation.NotAfter = net.timeMs }, signer: net.owner, want: ErrConfigRule},
		{name: "past 90 days", edit: func(delegation *protocol.Delegation) { delegation.NotAfter = net.timeMs + 91*day }, signer: net.owner, want: ErrConfigRule},
		{name: "a repeated tag", edit: func(delegation *protocol.Delegation) { delegation.TagIds = append(delegation.TagIds, ci.Bytes()) }, signer: net.owner, want: ErrConfigRule},
		{name: "a tag its signer does not own", edit: func(delegation *protocol.Delegation) {
			delegation.TagIds = [][]byte{testConfigId("tag nobody's").Bytes()}
		}, signer: net.owner, want: ErrConfigAuthority},
		{name: "a plain member's device", edit: func(delegation *protocol.Delegation) { delegation.TagIds = [][]byte{testConfigId("tag m").Bytes()} }, signer: first, want: ErrConfigAuthority},
	}
	for _, c := range cases {
		statement, _ := net.delegationStatement(c.name, []Id{ci}, 2, net.timeMs+30*day)
		c.edit(statement)
		verdict := net.post(c.signer, bridge.SignedType_SIGNED_DELEGATION, statement)
		if verdict.Accepted() || !errors.Is(verdict.Refusal, c.want) {
			t.Errorf("%s: %v, want %v", c.name, verdict.Refusal, c.want)
		}
	}

	delegation := net.delegate(net.owner, "d", []Id{ci, deploy}, 2, net.timeMs+30*day)
	row := net.log.State().Delegation(delegation.id)
	if row == nil || row.GetAt() != net.n || !bytes.Equal(row.GetSigner(), net.owner.sidecarId.Bytes()) || row.GetMaxAdmits() != 2 ||
		len(row.GetTagAtoms()) != 2 || row.GetEndedAt() != 0 || row.GetAdmissions() != 0 {
		t.Fatalf("the Delegation's row: %v", row)
	}
	// the row holds the double key's hash, and the log finds the whole key by it (QD-1729)
	if !bytes.Equal(row.GetPubkeySha256(), testSigningKeyHash(delegation.signingKey.PublicKey())) ||
		!bytes.Equal(net.log.State().DelegationKey(delegation.id), delegation.signingKey.PublicKey()) {
		t.Errorf("the Delegation's key: pubkey_sha256 %x", row.GetPubkeySha256())
	}
	// its key declares nothing
	again, _ := net.delegationStatement("re-delegated", []Id{ci}, 1, net.timeMs+day)
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_DELEGATION, again); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigSigner) {
		t.Errorf("a re-delegation: %v", verdict.Refusal)
	}
	// nor does a key that is not its own
	_, forgedKey := testConfigDelegationKey(t, "forged")
	forged := &testConfigDelegation{id: delegation.id, signingKey: forgedKey, tagIds: delegation.tagIds}
	agent := net.device("forged agent", Id{})
	if verdict := net.postByDelegation(forged, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(forged, agent, true, net.timeMs+day)); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigSigner) {
		t.Errorf("another key: %v", verdict.Refusal)
	}
	net.everyReaderAgrees()
}

func TestDelegationChecksItsConfiguredMaximumLifetime(t *testing.T) {
	settings := testConfigLogSettings()
	settings.DelegationMaxLifetime = 2 * time.Hour
	net := newTestConfigNetWith(t, "delegation lifetime", settings)
	tag := testConfigId("lifetime test tag")
	net.withTagOwner(tag, net.ownerMemberId)

	for _, extra := range []time.Duration{time.Millisecond, 0} {
		entryTime := net.timeMs + time.Second.Milliseconds()
		statement, _ := net.delegationStatement("lifetime", []Id{tag}, 1, entryTime+(settings.DelegationMaxLifetime+extra).Milliseconds())
		verdict := net.post(net.owner, bridge.SignedType_SIGNED_DELEGATION, statement)
		if extra == 0 {
			if !verdict.Accepted() {
				t.Fatalf("the configured lifetime was refused: %v", verdict.Refusal)
			}
		} else if !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Fatalf("a lifetime over the configured bound was not refused: %v", verdict.Refusal)
		}
	}
}

// Owner decision 821: a Delegation's key is double and what it signs passes only whole. A Delegation naming one half of
// its key, the 32-byte Ed25519 key or the 1,952-byte ML-DSA-65 key, or a key a byte long or short, is refused; so is an
// admission by its key whose signature dropped a half, holds a half another key made or a spoiled half, or is another
// key's whole; one in the seam's single form, an Ed25519 signature by the seed's own key, whatever key_id it names; one
// whose key_id is the key's plain SHA-256, the seam's; and one carrying a key that is not the row's. Every reader
// refuses each, a new device and a rows-only gate included, and the same admission whole then lands once.
func TestAHalfDroppedDelegationIsRefused(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)

	for _, c := range []struct {
		name string
		edit func(statement *protocol.Delegation)
	}{
		{name: "its Ed25519 half alone", edit: func(statement *protocol.Delegation) { statement.Pubkey = statement.Pubkey[:ed25519.PublicKeySize] }},
		{name: "its ML-DSA-65 half alone", edit: func(statement *protocol.Delegation) { statement.Pubkey = statement.Pubkey[ed25519.PublicKeySize:] }},
		{name: "a byte short", edit: func(statement *protocol.Delegation) {
			statement.Pubkey = statement.Pubkey[:bridge.SigningPublicKeySize-1]
		}},
		{name: "a byte long", edit: func(statement *protocol.Delegation) { statement.Pubkey = append(statement.Pubkey, 0) }},
	} {
		statement, _ := net.delegationStatement("a half-dropped key: "+c.name, []Id{ci}, 2, net.timeMs+30*day)
		c.edit(statement)
		verdict := net.post(net.owner, bridge.SignedType_SIGNED_DELEGATION, statement)
		if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Errorf("a Delegation naming %s: %v", c.name, verdict.Refusal)
		}
	}

	delegation := net.delegate(net.owner, "d", []Id{ci}, 3, net.timeMs+30*day)
	publicKey := delegation.signingKey.PublicKey()
	_, otherKey := testConfigDelegationKey(t, "another Delegation's")
	// the seed's single Ed25519 key, as the seam signed with it before the switches: a raw key nothing signs with now
	singleKey := ed25519.NewKeyFromSeed(delegation.seed)
	agent := net.device("agent", Id{})
	purpose, _ := ConfigStatementPurpose(bridge.SignedType_SIGNED_SIDECAR_ADMIT)
	singleSignature := func(signed *bridge.Signed) []byte {
		return ed25519.Sign(singleKey, bridge.SignedBytes(purpose, bridge.SignedType_SIGNED_SIDECAR_ADMIT, signed.GetBody()))
	}
	otherSignature := func(signed *bridge.Signed) []byte {
		signature, err := otherKey.Sign(purpose, bridge.SignedType_SIGNED_SIDECAR_ADMIT, signed.GetBody())
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	spoiled := func(signed *bridge.Signed, index int) []byte {
		signature := bytes.Clone(signed.GetSignature())
		signature[index] ^= 0x01
		return signature
	}
	plainSha256 := sha256.Sum256(publicKey)
	singleKeyHash := bridge.SigningPublicKeyHash(singleKey.Public().(ed25519.PublicKey))
	for _, c := range []struct {
		name string
		edit func(signed *bridge.Signed)
	}{
		{name: "the Ed25519 half alone", edit: func(signed *bridge.Signed) { signed.Signature = signed.Signature[:ed25519.SignatureSize] }},
		{name: "the ML-DSA-65 half alone", edit: func(signed *bridge.Signed) { signed.Signature = signed.Signature[ed25519.SignatureSize:] }},
		{name: "the Ed25519 half another key's", edit: func(signed *bridge.Signed) {
			signed.Signature = append(otherSignature(signed)[:ed25519.SignatureSize], signed.Signature[ed25519.SignatureSize:]...)
		}},
		{name: "the ML-DSA-65 half another key's", edit: func(signed *bridge.Signed) {
			signed.Signature = append(bytes.Clone(signed.Signature[:ed25519.SignatureSize]), otherSignature(signed)[ed25519.SignatureSize:]...)
		}},
		{name: "the Ed25519 half spoiled", edit: func(signed *bridge.Signed) { signed.Signature = spoiled(signed, 3) }},
		{name: "the ML-DSA-65 half spoiled", edit: func(signed *bridge.Signed) { signed.Signature = spoiled(signed, ed25519.SignatureSize+100) }},
		{name: "another key's whole signature", edit: func(signed *bridge.Signed) { signed.Signature = otherSignature(signed) }},
		{name: "the seed's single Ed25519 signature under its own key_id", edit: func(signed *bridge.Signed) {
			signed.Signature = singleSignature(signed)
			signed.KeyId = singleKeyHash[:]
		}},
		{name: "the seed's single Ed25519 signature under the row's key_id", edit: func(signed *bridge.Signed) {
			signed.Signature = singleSignature(signed)
		}},
		{name: "key_id the key's plain SHA-256", edit: func(signed *bridge.Signed) { signed.KeyId = plainSha256[:] }},
		{name: "a carried key that is another's", edit: func(signed *bridge.Signed) { signed.PublicKey = otherKey.PublicKey() }},
		{name: "a carried key's Ed25519 half alone", edit: func(signed *bridge.Signed) { signed.PublicKey = publicKey[:ed25519.PublicKeySize] }},
	} {
		signed := net.signedByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, false, delegation.notAfter))
		c.edit(signed)
		verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, testConfigMarshal(t, signed)))
		if verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigSigner) {
			t.Errorf("an admission with %s: %v", c.name, verdict.Refusal)
		}
	}
	if net.log.State().SidecarRow(agent.sidecarId) != nil || net.log.State().Delegation(delegation.id).GetAdmissions() != 0 {
		t.Fatal("a refused admission admitted the agent")
	}

	whole := net.signedByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, false, delegation.notAfter))
	if len(whole.GetSignature()) != bridge.SigningSignatureSize || len(whole.GetKeyId()) != bridge.SigningKeyHashSize {
		t.Fatalf("a signature of %d bytes under a key_id of %d", len(whole.GetSignature()), len(whole.GetKeyId()))
	}
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, testConfigMarshal(t, whole))); !verdict.Accepted() {
		t.Fatalf("the whole admission: %v", verdict.Refusal)
	}
	if row := net.log.State().SidecarRow(agent.sidecarId); row == nil || !bytes.Equal(row.GetDelegationId(), delegation.id) ||
		net.log.State().Delegation(delegation.id).GetAdmissions() != 1 {
		t.Errorf("the agent's row: %v", row)
	}
	net.everyReaderAgrees()
}

func TestADelegationAdmissionRefusesWebAuthnEvidence(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "runner", []Id{ci}, 1, net.timeMs+day)
	agent := net.device("runner", Id{})
	admit := net.agentAdmission(delegation, agent, false, delegation.notAfter)
	signed := net.signedByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	signed.PublicKey = delegation.signingKey.PublicKey()
	signed.Webauthn = &bridge.WebAuthnEvidence{KeyId: bytes.Repeat([]byte{0x31}, bridge.SigningKeyHashSize)}
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, testConfigMarshal(t, signed))); !errors.Is(verdict.Refusal, bridge.ErrSignedEvidence) {
		t.Fatalf("a Delegation admission with WebAuthn evidence: %v", verdict.Refusal)
	}
	net.everyReaderAgrees()
}

// §6.9's "the key" for a Delegation: a reader whose rows name a Delegation by its key's hash alone, its store never
// having held the key, refuses an admission that carries none as having no key, and takes one whose Signed.public_key
// is the key, held to the row's hash and kept, so the next admission needs none; a carried key of another hash is
// refused. Every reader, each with a store of its own, gives each entry the same verdict.
func TestADelegationsKeyRidesInSignedWhereAReaderHoldsOnlyItsHash(t *testing.T) {
	day := int64(24 * 60 * 60 * 1000)
	// each reader its own store, so none finds the key by another's having kept it
	ownStore := func() *ConfigLogSettings {
		settings := testConfigLogSettings()
		settings.SigningKeys = testRowsKeysStore(t, nil)
		return settings
	}
	net := newTestConfigNetWith(t, "delegation key carried", ownStore())
	ci := testConfigId("tag ci")
	net.withTagOwner(ci, net.ownerMemberId)

	seed, key := testConfigDelegationKey(t, "a Delegation only rows name")
	delegationId := sha256.Sum256(append([]byte("a Delegation only rows name "), seed...))
	delegation := &testConfigDelegation{id: delegationId[:], seed: seed, signingKey: key, tagIds: []Id{ci}, notAfter: net.timeMs + 30*day}
	state := net.log.State()
	rows := state.Rows()
	rows.Delegations = append(rows.Delegations, &bridge.DelegationRow{
		DelegationId:         bytes.Clone(delegation.id),
		Signer:               net.owner.sidecarId.Bytes(),
		At:                   net.n,
		TagAtoms:             [][]byte{ci.Bytes()},
		NotAfter:             delegation.notAfter,
		PubkeySha256:         testSigningKeyHash(key.PublicKey()),
		ReaderXwingPublicKey: bytes.Repeat([]byte{0x5a}, configXwingPublicKeyByteCount),
		MaxAdmits:            3,
	})
	if verdict := net.pushBase(net.owner, rows, net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if found := net.log.State().DelegationKey(delegation.id); found != nil {
		t.Fatalf("a key no statement carried: %x", found)
	}

	first, second, third := net.device("agent 1", Id{}), net.device("agent 2", Id{}), net.device("agent 3", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, first, false, delegation.notAfter)); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigSigner) {
		t.Errorf("an admission carrying no key the reader holds: %v", verdict.Refusal)
	}
	carrying, err := newDelegationSidecarAdmit(&sidecarDelegationAdmitArgs{
		networkId: net.networkId,
		identity:  &SidecarIdentity{SidecarId: first.sidecarId, IdentityPublicKey: first.publicKey()},
		bundle: &AuthKeyBundle{
			DelegationId:          bytes.Clone(delegation.id),
			DelegationSigningSeed: bytes.Clone(seed),
			TagIds:                [][]byte{ci.Bytes()},
		},
		delegation:          net.log.State().Delegation(delegation.id),
		at:                  net.log.State().Pin(),
		statementNotAfterMs: net.timeMs + day,
		random:              bytes.NewReader(countingBytes(1, configNonceByteCount)),
	})
	if err != nil {
		t.Fatalf("creating the bundle's self-admission: %v", err)
	}
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, testConfigMarshal(t, carrying))); !verdict.Accepted() {
		t.Fatalf("an admission carrying its key: %v", verdict.Refusal)
	}
	if found := net.log.State().DelegationKey(delegation.id); !bytes.Equal(found, key.PublicKey()) {
		t.Fatal("the carried key was not kept")
	}
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, second, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatalf("the next admission, carrying none: %v", verdict.Refusal)
	}
	// a carried key whose hash is not the row's is refused, though the store holds the row's
	_, otherKey := testConfigDelegationKey(t, "not the row's")
	forged := net.signedByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, third, false, delegation.notAfter))
	forged.PublicKey = otherKey.PublicKey()
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, testConfigMarshal(t, forged))); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigSigner) {
		t.Errorf("a carried key that is not the row's: %v", verdict.Refusal)
	}
	if admissions := net.log.State().Delegation(delegation.id).GetAdmissions(); admissions != 2 {
		t.Errorf("%d admissions", admissions)
	}
	net.readersAgree(net.everyReaderOf(ownStore))
}

// FS-18's expiry: a Delegation's key admits until its not_after and no later. At its not_after an admission and a
// confirmation by its key are refused by every reader, a new device included, though their double signatures pass; the
// not_after ends nothing (D-TEAM-30), so the Delegation has not ended and the agent it admitted before keeps its row.
func TestADelegationPastItsNotAfterAdmitsNothing(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "d", []Id{ci}, 5, net.timeMs+2*day)
	agent := net.device("agent", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)

	// the next entry's time is its not_after exactly
	net.timeMs = delegation.notAfter - 1000
	late := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, net.device("late agent", Id{}), true, net.timeMs+60*60*1000))
	if late.Accepted() || !errors.Is(late.Refusal, ErrConfigAuthority) {
		t.Errorf("an admission at the Delegation's not_after: %v", late.Refusal)
	}
	confirm := net.postByDelegation(delegation, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: agent.sidecarId.Bytes()})
	if confirm.Accepted() || !errors.Is(confirm.Refusal, ErrConfigAuthority) {
		t.Errorf("a confirmation at the Delegation's not_after: %v", confirm.Refusal)
	}
	state := net.log.State()
	if _, ended := state.DelegationEnded(delegation.id); ended {
		t.Error("its not_after ended the Delegation, which only a revocation or a cascade does")
	}
	if row := state.SidecarRow(agent.sidecarId); row == nil || row.GetRevokedAt() != 0 || state.Delegation(delegation.id).GetAdmissions() != 1 {
		t.Errorf("the agent admitted before: %v", row)
	}
	net.everyReaderAgrees()
}

// FS-18: a Delegation's key admits only agents carrying exactly its tags and, unless ephemeral, a not_after no earlier
// than its own, up to max_admits; every reader, a new device included, refuses the rest.
func TestADelegationAdmitsExactlyItsTagsUpToMaxAdmits(t *testing.T) {
	net, ci, deploy := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "d", []Id{ci}, 2, net.timeMs+30*day)
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)

	refused := []struct {
		name  string
		admit *protocol.SidecarAdmit
		want  error
	}{
		{name: "other tags", admit: net.admission(net.device("other tags", Id{}), []Id{deploy}, false, delegation.notAfter, 0), want: ErrConfigRule},
		{name: "more tags", admit: net.admission(net.device("more tags", Id{}), []Id{ci, deploy}, false, delegation.notAfter, 0), want: ErrConfigRule},
		{name: "untagged", admit: net.admission(net.device("untagged", net.ownerMemberId), nil, false, 0, 0), want: ErrConfigRule},
		{name: "an early not_after", admit: net.agentAdmission(delegation, net.device("early", Id{}), false, delegation.notAfter-1), want: ErrConfigRule},
	}
	for _, c := range refused {
		if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, c.admit); verdict.Accepted() || !errors.Is(verdict.Refusal, c.want) {
			t.Errorf("%s: %v, want %v", c.name, verdict.Refusal, c.want)
		}
	}
	agent := net.device("agent", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	worker := net.device("worker", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, worker, true, net.timeMs+60*60*1000)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	third := net.agentAdmission(delegation, net.device("third", Id{}), true, net.timeMs+60*60*1000)
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, third); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigAuthority) {
		t.Errorf("a third admission of two: %v", verdict.Refusal)
	}

	state := net.log.State()
	row := state.SidecarRow(agent.sidecarId)
	if !bytes.Equal(row.GetDelegationId(), delegation.id) || !bytes.Equal(row.GetSponsor(), net.ownerMemberId.Bytes()) ||
		len(row.GetAdmissionSigners()) != 1 || !bytes.Equal(row.GetAdmissionSigners()[0], delegation.id) {
		t.Errorf("the agent's row: %v", row)
	}
	if state.Delegation(delegation.id).GetAdmissions() != 2 {
		t.Errorf("%d admissions", state.Delegation(delegation.id).GetAdmissions())
	}
	net.everyReaderAgrees()
}

// FS-102 (1) and (5): a copied whole bundle. A, an agent D admitted, revoked for compromise from a since_n after C's
// admission, ends D there and parks the agent D admitted after since_n until an AdmissionConfirm; B, which the thief
// admits with the copied signing seed, is refused by every reader, a new device included, as is D's confirmation; C
// reads on; and a repost of the revocation's same bytes lands nothing more, D ending once.
func TestACompromiseRevocationOfAnAgentEndsItsDelegation(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "d", []Id{ci}, 10, net.timeMs+30*day)
	agentA, agentC, agentE := net.device("agent a", Id{}), net.device("agent c", Id{}), net.device("agent e", Id{})
	for _, agent := range []testConfigDevice{agentA, agentC} {
		if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, false, delegation.notAfter)); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	sinceN := net.n + 1
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agentE, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}

	compromise := net.revocation(agentA, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE)
	compromise.SinceN = sinceN
	revokedBytes := net.sign(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, compromise)
	revoked := net.push(net.makeEntry(bridge.AuthEntryKindStatement, revokedBytes))
	if !revoked.Accepted() {
		t.Fatal(revoked.Refusal)
	}
	position := revoked.Pin.GetVersion()
	state := net.log.State()
	if at, ended := state.DelegationEnded(delegation.id); !ended || at != position {
		t.Errorf("D ended at %d (%v), the revocation at %d", at, ended, position)
	}
	if at, dropped := state.DelegationKeyDropped(delegation.id); !dropped || at != position {
		t.Errorf("D's key dropped at %d (%v)", at, dropped)
	}
	if state.SidecarRow(agentA.sidecarId).GetRevokedAt() != position || !state.Parked(agentE.sidecarId) || state.Parked(agentC.sidecarId) {
		t.Errorf("A revoked at %d, E parked %v, C parked %v", state.SidecarRow(agentA.sidecarId).GetRevokedAt(), state.Parked(agentE.sidecarId), state.Parked(agentC.sidecarId))
	}

	// (5): the same bytes again are the entry that landed, which api answers a retry with
	statementId, err := StatementId(revokedBytes)
	if err != nil {
		t.Fatal(err)
	}
	if verdict := net.log.Check(revokedBytes, net.timeMs+1000); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigReplay) {
		t.Errorf("a repost: %v", verdict.Refusal)
	}
	if pin, found := net.log.FindStatement(statementId); !found || pin.GetVersion() != position {
		t.Errorf("the retry finds %v", pin)
	}

	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	agentB := net.device("agent b", Id{})
	thief := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agentB, false, delegation.notAfter))
	if thief.Accepted() || !errors.Is(thief.Refusal, ErrConfigAuthority) {
		t.Errorf("the thief's admission: %v", thief.Refusal)
	}
	confirmByD := net.postByDelegation(delegation, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: agentE.sidecarId.Bytes()})
	if confirmByD.Accepted() {
		t.Error("an ended Delegation confirmed its agent")
	}
	lift := net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: agentE.sidecarId.Bytes()})
	row := net.log.State().SidecarRow(agentE.sidecarId)
	confirmations := row.GetConfirmations()
	if row.GetParkedAt() != 0 || len(confirmations) != 1 || !confirmations[0].GetLiftedPark() || confirmations[0].GetAt() != lift.Pin.GetVersion() {
		t.Errorf("the lift: parked at %d, confirmations %v", row.GetParkedAt(), confirmations)
	}
	if _, ended := net.log.State().DelegationEnded(delegation.id); !ended || net.log.State().Delegation(delegation.id).GetEndedAt() != position {
		t.Error("D ended twice")
	}
	net.everyReaderAgrees()
}

// FS-102 (2): A revoked as removed instead drops D's key and leaves D admitting, so B's admission lands; a later
// DelegationRevoke with a since_n before B's admission parks B, ends D, refuses every admission after it and keeps B
// parked against an AdmissionConfirm by D's copied key, while an admin's lifts it.
func TestARemovedAgentLeavesItsDelegationAdmittingUntilARevokeWithSinceN(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "d", []Id{ci}, 10, net.timeMs+30*day)
	agentA, agentB := net.device("agent a", Id{}), net.device("agent b", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agentA, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	removed := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(agentA, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if at, dropped := net.log.State().DelegationKeyDropped(delegation.id); !dropped || at != removed.Pin.GetVersion() {
		t.Errorf("D's key dropped at %d (%v)", at, dropped)
	}
	if _, ended := net.log.State().DelegationEnded(delegation.id); ended {
		t.Error("a removal ended D")
	}
	sinceN := net.n + 1
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agentB, false, delegation.notAfter)); !verdict.Accepted() {
		t.Fatalf("D admits on after its key dropped: %v", verdict.Refusal)
	}

	revoke := &protocol.DelegationRevoke{Header: net.header(), DelegationId: delegation.id, SinceN: net.n + 1}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, revoke, ErrConfigRule)
	member, first := net.consentedMember("m")
	revoke = &protocol.DelegationRevoke{Header: net.header(), DelegationId: delegation.id, SinceN: sinceN}
	net.mustRefuse(first, bridge.SignedType_SIGNED_DELEGATION_REVOKE, revoke, ErrConfigAuthority)
	_ = member
	revoke = &protocol.DelegationRevoke{Header: net.header(), DelegationId: delegation.id, SinceN: sinceN}
	ended := net.mustPost(net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, revoke)
	state := net.log.State()
	if at, isEnded := state.DelegationEnded(delegation.id); !isEnded || at != ended.Pin.GetVersion() {
		t.Errorf("D ended at %d (%v)", at, isEnded)
	}
	if !state.Parked(agentB.sidecarId) || state.SidecarRow(agentA.sidecarId).GetParkedAt() != 0 {
		t.Error("the revocation parked the wrong agents")
	}
	if !state.CascadeVoids(agentB.sidecarId.Bytes(), state.SidecarRow(agentB.sidecarId).GetAdmittedAt()) {
		t.Error("the thief's agent's span is not held")
	}

	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	late := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, net.device("late", Id{}), false, delegation.notAfter))
	if late.Accepted() || !errors.Is(late.Refusal, ErrConfigAuthority) {
		t.Errorf("an admission after the end: %v", late.Refusal)
	}
	confirmByD := net.postByDelegation(delegation, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: agentB.sidecarId.Bytes()})
	if confirmByD.Accepted() || !net.log.State().Parked(agentB.sidecarId) {
		t.Errorf("D's copied key lifted B's park: %v", confirmByD.Refusal)
	}
	// a repeat ends nothing twice
	net.mustPost(net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, &protocol.DelegationRevoke{Header: net.header(), DelegationId: delegation.id})
	if net.log.State().Delegation(delegation.id).GetEndedAt() != ended.Pin.GetVersion() {
		t.Error("a repeated revocation moved D's end")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMISSION_CONFIRM, &protocol.AdmissionConfirm{Header: net.header(), SidecarId: agentB.sidecarId.Bytes()})
	if net.log.State().Parked(agentB.sidecarId) {
		t.Error("an admin's confirmation left B parked")
	}
	net.everyReaderAgrees()
}

// FS-102 (4): ten admissions, a fold and every earlier agent's not_after later, an eleventh SidecarAdmit by D's key is
// still refused: rows keep the count for the Delegation's life.
func TestMaxAdmitsHoldForTheDelegationsLife(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "d", []Id{ci}, 10, net.timeMs+30*day)
	for i := range 10 {
		agent := net.device("agent "+string(rune('a'+i)), Id{})
		if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, true, net.timeMs+60*60*1000)); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	net.timeMs += 2 * day
	eleventh := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, net.device("eleventh", Id{}), true, net.timeMs+60*60*1000))
	if eleventh.Accepted() || !errors.Is(eleventh.Refusal, ErrConfigAuthority) {
		t.Errorf("an eleventh admission: %v", eleventh.Refusal)
	}
	net.everyReaderAgrees()
}

// FS-18: a lost or removed revocation of an already reaped covered agent drops D's key; the reap alone did not.
func TestALostRevocationOfAReapedAgentDropsItsDelegationsKey(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	day := int64(24 * 60 * 60 * 1000)
	delegation := net.delegate(net.owner, "d", []Id{ci}, 2, net.timeMs+30*day)
	agent := net.device("agent", Id{})
	if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, true, net.timeMs+60*60*1000)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if verdict := net.tick(&bridge.ApiTick{ReapedSidecarIds: [][]byte{agent.sidecarId.Bytes()}}); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if _, dropped := net.log.State().DelegationKeyDropped(delegation.id); dropped {
		t.Error("a reap dropped D's key")
	}
	lost := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(agent, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if at, dropped := net.log.State().DelegationKeyDropped(delegation.id); !dropped || at != lost.Pin.GetVersion() {
		t.Errorf("D's key dropped at %d (%v)", at, dropped)
	}
	net.everyReaderAgrees()
}
