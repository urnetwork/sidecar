//go:build !js && !ios && !android && !sdk_mobile_bind

// page-member-presence's root half of §16.6's browser profile (CO-48): presence_provider.go's registration takes a key a
// browser made in the protected top-level page, its assertion's client data JSON as a browser writes it and its
// attestation none (QD-1035); it refuses a key whose proof a frame or page of another origin asserted, whatever top
// origin the client data names, signing nothing and taking the new key off the authenticator; and the registration
// builds on the sidecar_page leg, never on the sidecar_http leg or in the iOS network extension. The daemon's
// presence fixtures (daemon_presence_test.go) supply the member device and the act's delta route.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"go/build"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A browser's authenticator: testPresenceProvider's keys, each assertion's client data JSON written as a browser
// writes it, from the document of origin, with crossOrigin and, for a frame, the top origin the browser reports, and a
// key a browser adds so that no reader compares the JSON with a template.
type testBrowserPresenceProvider struct {
	*testPresenceProvider
	origin      string
	crossOrigin bool
	topOrigin   string
}

func (self *testBrowserPresenceProvider) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.assertCount += 1
	key, ok := self.keyIdKeys[hex.EncodeToString(keyId)]
	if !ok {
		return nil, errors.New("no such key")
	}
	// §16.6's relying party id, the host of its origin
	rpIdHash := sha256.Sum256([]byte(strings.TrimPrefix(testPresenceOrigin, "https://")))
	// UP and UV, and a synced credential's signature counter, which stays 0
	authenticatorData := append(rpIdHash[:], 0x01|0x04)
	authenticatorData = binary.BigEndian.AppendUint32(authenticatorData, 0)
	challenge := sha256.Sum256(message)
	clientDataJson := fmt.Appendf(
		nil,
		`{"type":"webauthn.get","challenge":%q,"origin":%q,"crossOrigin":%t`,
		base64.RawURLEncoding.EncodeToString(challenge[:]),
		self.origin,
		self.crossOrigin,
	)
	if self.topOrigin != "" {
		clientDataJson = fmt.Appendf(clientDataJson, `,"topOrigin":%q`, self.topOrigin)
	}
	clientDataJson = append(clientDataJson, `,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"}`...)
	clientDataHash := sha256.Sum256(clientDataJson)
	digest := sha256.Sum256(append(bytes.Clone(authenticatorData), clientDataHash[:]...))
	return &bridge.WebAuthnEvidence{
		KeyId:             bytes.Clone(keyId),
		AuthenticatorData: authenticatorData,
		ClientDataJson:    clientDataJson,
		Signature:         key.signDigest(self.t, digest[:]),
	}, nil
}

// The world's own device is admitted as a browser.
func (self *testPresenceWorld) markBrowser() {
	self.authority.stateLock.Lock()
	defer self.authority.stateLock.Unlock()
	self.authority.sidecars[self.sidecarId].Row.Capabilities = configCapabilityBrowser
}

// A key that the key origin made registers on the person's confirmation: its KeyRegister carries no attestation, the key's
// own proof with the client data exactly as the browser wrote it, and verifies.
func TestBrowserKeyRegistersFromTheKeyOrigin(t *testing.T) {
	world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	world.markBrowser()
	provider := &testBrowserPresenceProvider{testPresenceProvider: world.provider, origin: testPresenceKeyOrigin, crossOrigin: true, topOrigin: testPresenceOrigin}
	key, err := world.sidecar.RegisterPresenceKey(t.Context(), provider, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	posted := postedStatements(t, world.sidecar)
	if len(posted) != 1 || posted[0].GetType() != uint32(bridge.SignedType_SIGNED_KEY_REGISTER) {
		t.Fatalf("%d statements posted", len(posted))
	}
	register := &protocol.KeyRegister{}
	if err := proto.Unmarshal(posted[0].GetBody(), register); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBrowserPresenceRegistration(register, posted[0]); err != nil {
		t.Errorf("the key's own proof: %v", err)
	}
	if len(register.GetAttestation()) != 0 || key.Label != PresenceLabelAsserted {
		t.Errorf("attestation %d bytes, label %d", len(register.GetAttestation()), key.Label)
	}
	if !bytes.Contains(register.GetKeyWebauthn().GetClientDataJson(), []byte(`"other_keys_can_be_added_here"`)) ||
		!bytes.Equal(register.GetKeyId(), key.KeyId) || register.GetAlg() != bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256 {
		t.Errorf("the KeyRegister: %+v", register)
	}
	if registerCount, assertCount := provider.counts(); registerCount != 1 || assertCount != 1 || len(provider.removed) != 0 ||
		!provider.Holds(key.KeyId) {
		t.Errorf("%d made, %d asserted, %d removed", registerCount, assertCount, len(provider.removed))
	}
}

// A browser's proof asserted by ur.io's page, in the key origin's frame under another site, or in a page of another
// ur.io origin, signs nothing, and neither does one of an app's or a computer's device from the key origin. The new key is
// taken off the authenticator.
func TestBrowserKeyFromAnotherOriginRegistersNothing(t *testing.T) {
	previewOrigin := strings.Replace(testPresenceOrigin, "https://", "https://preview.", 1)
	for _, c := range []struct {
		isBrowser bool
		*testBrowserPresenceProvider
	}{
		{isBrowser: true, testBrowserPresenceProvider: &testBrowserPresenceProvider{origin: testPresenceOrigin}},
		{isBrowser: true, testBrowserPresenceProvider: &testBrowserPresenceProvider{origin: testPresenceKeyOrigin, crossOrigin: true, topOrigin: "https://phish.example"}},
		{isBrowser: true, testBrowserPresenceProvider: &testBrowserPresenceProvider{origin: previewOrigin}},
		{isBrowser: false, testBrowserPresenceProvider: &testBrowserPresenceProvider{origin: testPresenceKeyOrigin, crossOrigin: true, topOrigin: testPresenceOrigin}},
		{isBrowser: false, testBrowserPresenceProvider: &testBrowserPresenceProvider{origin: previewOrigin}},
	} {
		world := newTestPresenceWorld(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
		if c.isBrowser {
			world.markBrowser()
		}
		browser := c.testBrowserPresenceProvider
		browser.testPresenceProvider = world.provider
		_, err := world.sidecar.RegisterPresenceKey(t.Context(), browser, SidecarActConfirmed, nil)
		if !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s: %v", browser.origin, err)
		}
		if len(postedStatements(t, world.sidecar)) != 0 {
			t.Errorf("%s: a statement was signed", browser.origin)
		}
		if registerCount, _ := browser.counts(); registerCount != 1 || len(browser.removed) != 1 || browser.Holds(browser.removed[0]) {
			t.Errorf("%s: %d made, %d removed", browser.origin, registerCount, len(browser.removed))
		}
	}
}

// The registration builds where the protected page's Worker runs and on the host, never on the sidecar_http leg or in
// the iOS network extension; the daemon's prompt stays on the host.
func TestPresenceRegistrationBuildsOnThePageLeg(t *testing.T) {
	pageLeg := build.Default
	pageLeg.GOOS, pageLeg.GOARCH, pageLeg.CgoEnabled, pageLeg.BuildTags = "js", "wasm", false, []string{"sidecar_page"}
	httpLeg := sidecarHttpBuildContext()
	extensionLeg := build.Default
	extensionLeg.GOOS, extensionLeg.GOARCH, extensionLeg.CgoEnabled, extensionLeg.BuildTags = "ios", "arm64", false, []string{"ios_extension"}
	hostLeg := build.Default
	for _, leg := range []struct {
		name         string
		buildContext build.Context
		file         string
		builds       bool
	}{
		{name: "sidecar_page", buildContext: pageLeg, file: "presence_provider.go", builds: true},
		{name: "sidecar_page", buildContext: pageLeg, file: "daemon_presence.go", builds: false},
		{name: "sidecar_http", buildContext: httpLeg, file: "presence_provider.go", builds: false},
		{name: "ios_extension", buildContext: extensionLeg, file: "presence_provider.go", builds: false},
		{name: "host", buildContext: hostLeg, file: "presence_provider.go", builds: true},
		{name: "host", buildContext: hostLeg, file: "daemon_presence.go", builds: true},
	} {
		matched, err := leg.buildContext.MatchFile(".", leg.file)
		if err != nil {
			t.Fatal(err)
		}
		if matched != leg.builds {
			t.Errorf("%s on the %s leg: %t", leg.file, leg.name, matched)
		}
	}
}
