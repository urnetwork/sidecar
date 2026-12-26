//go:build !sidecar_http && !ios_extension

// The browser that the page's presence tests answer from, and what they start with, on the native legs and in the page's
// own Worker (js).

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The protected page's origin is §16.6's (record_presence_test.go's testPresenceOrigin); its relying party id, and
// the origins of other pages under it, which a browser would report for a frame or a same-site page.
func testPresenceRpId() string {
	return strings.TrimPrefix(testPresenceOrigin, "https://")
}

func testPresenceSubdomainOrigin(name string) string {
	return "https://" + name + "." + testPresenceRpId()
}

// A browser's authenticator as the protected page reaches it: credentials by id, client data from the document of
// origin (another origin for gets where getOrigin is set), and crossOrigin and topOrigin as a frame's would carry.
type testPageBrowser struct {
	t         *testing.T
	origin    string
	getOrigin string
	// the curve a create's key is on, P-256 unless set
	curve       elliptic.Curve
	crossOrigin bool
	topOrigin   string
	// what each answer's challenge is replaced with, nil to keep it
	challenge   []byte
	credentials map[string]*ecdsa.PrivateKey
	operations  []string
}

func newTestPageBrowser(t *testing.T) *testPageBrowser {
	return &testPageBrowser{t: t, origin: testPresenceKeyOrigin, credentials: map[string]*ecdsa.PrivateKey{}}
}

func (self *testPageBrowser) clientData(kind string, origin string, challenge []byte) []byte {
	if self.challenge != nil {
		challenge = self.challenge
	}
	data := fmt.Appendf(nil, `{"type":%q,"challenge":%q,"origin":%q,"crossOrigin":%t`,
		kind, base64.RawURLEncoding.EncodeToString(challenge), origin, self.crossOrigin)
	if self.topOrigin != "" {
		data = fmt.Appendf(data, `,"topOrigin":%q`, self.topOrigin)
	}
	return append(data, '}')
}

// The browser's answer to ceremony, as the page passes it on.
func (self *testPageBrowser) answer(ceremony *PagePresenceCeremony) PagePresenceAnswer {
	self.t.Helper()
	self.operations = append(self.operations, ceremony.Operation)
	if ceremony.Operation == PagePresenceCreate {
		curve := self.curve
		if curve == nil {
			curve = elliptic.P256()
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			self.t.Fatal(err)
		}
		credentialId := make([]byte, 32)
		if _, err := rand.Read(credentialId); err != nil {
			self.t.Fatal(err)
		}
		spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			self.t.Fatal(err)
		}
		self.credentials[hex.EncodeToString(credentialId)] = key
		return PagePresenceAnswer{CredentialId: credentialId, PublicKeySpki: spki,
			ClientDataJson: self.clientData("webauthn.create", self.origin, ceremony.Challenge)}
	}
	key := self.credentials[hex.EncodeToString(ceremony.CredentialId)]
	if key == nil {
		self.t.Fatalf("the ceremony asks a credential this browser does not hold")
	}
	origin := self.origin
	if self.getOrigin != "" {
		origin = self.getOrigin
	}
	rpIdHash := sha256.Sum256([]byte(testPresenceRpId()))
	// UP and UV, and a synced credential's counter, 0
	authenticatorData := binary.BigEndian.AppendUint32(append(rpIdHash[:], 0x01|0x04), 0)
	clientData := self.clientData("webauthn.get", origin, ceremony.Challenge)
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(authenticatorData), clientDataHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		self.t.Fatal(err)
	}
	return PagePresenceAnswer{CredentialId: bytes.Clone(ceremony.CredentialId), ClientDataJson: clientData,
		AuthenticatorData: authenticatorData, Signature: signature}
}

// Answers each ceremony of step until the session ends, as the page does on the person's clicks.
func (self *testPageBrowser) complete(channel *PageApprovalChannel, step *PagePresenceStep) (*PagePresenceStep, error) {
	self.t.Helper()
	var err error
	for step != nil && step.Ceremony != nil {
		step, err = channel.AnswerPresence(self.t.Context(), step.SessionId, self.answer(step.Ceremony))
	}
	return step, err
}

// The key origin's sealed store of a network.
func newTestPagePresenceStore(t *testing.T) SidecarStore {
	t.Helper()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	if _, err := instance.createKeychain(networkId); err != nil {
		t.Fatal(err)
	}
	return instance.Store(&networkId)
}

// The approver world's page channel with the browser's presence on, its device admitted as the browser it is.
func newTestPresencePageChannel(t *testing.T, world *testApproverWorld) *PageApprovalChannel {
	t.Helper()
	world.authority.stateLock.Lock()
	world.authority.sidecars[world.sidecar.currentIdentity().SidecarId].Row.Capabilities = configCapabilityBrowser
	world.authority.stateLock.Unlock()
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(channel.Close)
	if err := channel.EnablePresence(newTestPagePresenceStore(t)); err != nil {
		t.Fatal(err)
	}
	return channel
}

// The card of approvalId on the page.
func testPageCard(t *testing.T, channel *PageApprovalChannel, approvalId Id) PageApprovalItem {
	t.Helper()
	view, err := channel.Pending(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range view.Items {
		if item.Id == approvalId.String() {
			return item
		}
	}
	t.Fatalf("no card of %s in %+v", approvalId, view.Items)
	return PageApprovalItem{}
}

// Enrolls the browser's key through the page and lands its KeyRegister as the log would, answering its row.
func enrollTestPageKey(t *testing.T, world *testApproverWorld, channel *PageApprovalChannel, browser *testPageBrowser) *bridge.KeyRow {
	t.Helper()
	before := len(postedStatements(t, world.sidecar))
	status, err := channel.PresenceStatus(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	step, err := channel.EnrollPresence(t.Context(), status.Confirmation)
	if err != nil {
		t.Fatal(err)
	}
	if step, err = browser.complete(channel, step); err != nil || !step.Done || step.Pending {
		t.Fatalf("enrollment: %+v %v", step, err)
	}
	posted := postedStatements(t, world.sidecar)[before:]
	if len(posted) != 1 || posted[0].GetType() != uint32(bridge.SignedType_SIGNED_KEY_REGISTER) {
		t.Fatalf("%d statements posted", len(posted))
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(posted[0].GetBody(), register); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBrowserPresenceRegistration(register, posted[0]); err != nil {
		t.Fatalf("the key's own proof: %v", err)
	}
	row := &bridge.KeyRow{KeyId: register.GetKeyId(), MemberId: register.GetMemberId(), Alg: register.GetAlg(),
		PublicKey: register.GetPublicKey(), Purpose: register.GetPurpose(), NotAfter: register.GetNotAfter(),
		Signer: world.sidecar.currentIdentity().SidecarId.Bytes(), At: 3}
	world.authority.stateLock.Lock()
	world.authority.liveKeys = append(world.authority.liveKeys, row)
	world.authority.stateLock.Unlock()
	return row
}
