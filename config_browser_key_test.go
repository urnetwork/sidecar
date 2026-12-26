//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where a passkey can have been asked for, and whether what comes of it counts for a browser and for an app's device.
type testAskedPlace struct {
	name      string
	assertion *testPresenceAssertion
	inBrowser bool
	// for an app's or a computer's device: a new key's proof, and a countersignature
	proves, countersigns bool
}

func testAskedPlaces() []testAskedPlace {
	at := func(origin string, topOrigin string) *testPresenceAssertion {
		assertion := testGoodPresenceAssertion()
		assertion.origin, assertion.topOrigin = origin, topOrigin
		return assertion
	}
	return []testAskedPlace{
		{name: "ur.io's page", assertion: at(testPresenceOrigin, ""), proves: true, countersigns: true},
		{name: "an Android app", assertion: at(bridge.WebAuthnAndroidOrigins()[0], ""), proves: true, countersigns: true},
		{name: "the key origin's frame under another site", assertion: at(testPresenceKeyOrigin, "https://phish.example")},
		{name: "ur.io's page under another site", assertion: at(testPresenceOrigin, "https://phish.example")},
		{name: "the key origin's frame", assertion: testKeyOriginAssertion(), inBrowser: true, countersigns: true},
		{name: "the key origin's window", assertion: at(testPresenceKeyOrigin, ""), inBrowser: true, countersigns: true},
	}
}

// A member's laptop, and a browser of theirs that the log knows as one.
func newTestBrowserNet(t *testing.T) (net *testConfigNet, laptop testConfigDevice, browser testConfigDevice) {
	t.Helper()
	net = newTestConfigNet(t)
	member, laptop := net.consentedMember("m")
	browser = net.device("browser", member)
	net.admitDevice(laptop, browser, configCapabilityBrowser)
	return net, laptop, browser
}

// The log takes a browser's passkey only where the key origin asked for its proof, and an app's as before. A long-running
// reader, a new device, a rows-only gate and the reader of an export agree, also over a log whose store wrote down what
// they refuse.
func TestABrowsersPasskeyIsTakenFromTheKeyOriginAlone(t *testing.T) {
	net, laptop, browser := newTestBrowserNet(t)
	taken, refused := []*testPresenceKey{}, []*testPresenceKey{}
	for _, device := range []testConfigDevice{browser, laptop} {
		isBrowser := device.sidecarId == browser.sidecarId
		for _, place := range testAskedPlaces() {
			key := newTestPresenceKey(t, device.sidecarId.String()+place.name, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
			body := net.presenceRegisterBodyAsked(place.assertion, device.memberId, key, key, net.timeMs+testConfigHourMs, nil)
			signed := testConfigActStatement(t, net.signRaw(device, bridge.SignedType_SIGNED_KEY_REGISTER, body))
			if previous := net.presenceKeys[device.sidecarId]; previous != nil {
				previous.countersign(t, testKeyOriginAssertion(), device.sidecarId.Bytes(), []*testPresenceActStatement{signed})
			}
			verdict := net.pushSigned(signed.signed)
			want := place.proves
			if isBrowser {
				want = place.inBrowser
			}
			if verdict.Accepted() != want || !want && !errors.Is(verdict.Refusal, ErrConfigRule) {
				t.Errorf("a key made at %s, in a browser %t: %v", place.name, isBrowser, verdict.Refusal)
			}
			if !verdict.Accepted() {
				refused = append(refused, key)
				continue
			}
			taken = append(taken, key)
			if net.presenceKeys == nil {
				net.presenceKeys = map[Id]*testPresenceKey{}
			}
			net.presenceKeys[device.sidecarId] = key
		}
	}
	// a platform key doesn't say where it was asked
	platform := newTestPresenceKey(t, "platform", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	signed := testConfigActStatement(t, net.signRaw(browser, bridge.SignedType_SIGNED_KEY_REGISTER,
		net.presenceRegisterBody(browser.memberId, platform, platform, net.timeMs+testConfigHourMs)))
	net.presenceKeys[browser.sidecarId].countersign(t, testKeyOriginAssertion(), browser.sidecarId.Bytes(), []*testPresenceActStatement{signed})
	if verdict := net.pushSigned(signed.signed); !errors.Is(verdict.Refusal, ErrConfigRule) {
		t.Errorf("a platform key in a browser: %v", verdict.Refusal)
	}
	refused = append(refused, platform)
	net.everyReaderAgrees()

	cluster := newMemoryBlobCluster()
	put := func(key string, body []byte) {
		t.Helper()
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
	for i, entry := range net.entries {
		put(ConfigEntryKey(net.networkId, uint64(i)+1), entry)
	}
	for digest, rows := range net.source.rows {
		put(ConfigRowsKey(net.networkId, digest[:]), rows)
	}
	tip, state, err := storageExportLog(t.Context(), net.networkId, cluster)
	if err != nil || tip.GetVersion() != net.n {
		t.Fatalf("the exported log ends at %d, %v", tip.GetVersion(), err)
	}
	for _, key := range taken {
		if state.RegisteredKey(key.keyId) == nil {
			t.Error("a key that the log took is missing in its export")
		}
	}
	for _, key := range refused {
		if state.RegisteredKey(key.keyId) != nil {
			t.Error("a key that the log refused stands in its export")
		}
	}
}
