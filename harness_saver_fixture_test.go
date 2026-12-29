//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person at the passkey window of a page that saves.
type testHarnessSaver struct {
	t *testing.T
	// the browser's key, nil for none
	key *testPresenceKey
	// what happens while the window is open, before the answer
	open func(ctx context.Context)
	// what the key signs in place of what it was asked, nil for that
	message []byte
	// the person's answer in place of the key's, nil for that
	answer SidecarPresenceCheck
	// the saves asked for, by name, and the providers accepted with them
	asked   []HarnessSave
	accepts []string
	seen    [][]byte
	// the lines beside each, as the key origin's sheet gets them: by the bytes that are signed
	facts [][]*ApprovalLine
}

func (self *testHarnessSaver) on(core *Sidecar) {
	core.SetHarnessSavePresence(func(ctx context.Context, step *HarnessSaveStep) SidecarPresenceCheck {
		if self.key == nil {
			return nil
		}
		return func(message []byte) (*bridge.WebAuthnEvidence, error) {
			self.asked = append(self.asked, step.Save)
			self.accepts = append(self.accepts, step.Accepts)
			self.seen = append(self.seen, message)
			self.facts = append(self.facts, core.presenceSigns.factsOf(message))
			if self.open != nil {
				self.open(ctx)
			}
			if self.answer != nil {
				return self.answer(message)
			}
			if self.message != nil {
				message = self.message
			}
			if self.key.webAuthn() {
				evidence, signature := self.key.assert(self.t, testKeyOriginAssertion(), message)
				evidence.KeyId, evidence.Signature = self.key.keyId, signature
				return evidence, nil
			}
			digest := sha256.Sum256(message)
			return &bridge.WebAuthnEvidence{KeyId: self.key.keyId, Signature: self.key.signDigest(self.t, digest[:])}, nil
		}
	})
}

// Has the device's member hold a live presence key and answer with it what the device saves.
func (self *testMemberConfigCore) saver(t *testing.T) *testHarnessSaver {
	t.Helper()
	return self.saverWith(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
}

// The same with a key of alg: a passkey's is KEY_ALG_WEBAUTHN_ES256.
func (self *testMemberConfigCore) saverWith(t *testing.T, alg bridge.KeyAlg) *testHarnessSaver {
	t.Helper()
	key := newTestPresenceKey(t, "harness saves", alg)
	self.config.registerPresenceKey(self.config.owner, key)
	// another device's push stands on the log as it is now too, or its pin would fall behind this device's own pushes
	pin := self.config.log.Pin()
	self.vault.authVersion, self.vault.authChain = pin.GetVersion(), pin.GetChain()
	saver := &testHarnessSaver{t: t, key: key}
	saver.on(self.core)
	return saver
}

// The lines as text, each value on its own: "2 role: role_admin" of the second thing.
func testFactTexts(facts []*ApprovalLine) []string {
	texts := []string{}
	for _, line := range facts {
		values := []string{}
		for _, value := range line.Values {
			switch value.Kind {
			case ApprovalValueWord:
				values = append(values, value.Id)
			case ApprovalValueCount, ApprovalValueTime, ApprovalValueAmount:
				values = append(values, fmt.Sprint(value.Number))
			default:
				values = append(values, value.Text)
			}
		}
		text := line.Id + ": " + strings.Join(values, " | ")
		if line.Entry != 0 {
			text = fmt.Sprintf("%d %s", line.Entry, text)
		}
		texts = append(texts, text)
	}
	return texts
}
