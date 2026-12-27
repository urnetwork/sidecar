//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A key that lets devices in, made from a browser (identity_preapproval_browser.go).

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person's key confirms the role, the count, the days and the name before the server is asked for anything, and what
// this device signs says exactly that, whatever the page answers. A no asks nobody and signs nothing, and a key whose
// statement can't be signed is ended at the server.
func TestABrowserMakesAKeyThatLetsDevicesIn(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	key := newTestPresenceKey(t, "a browser's key", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	if verdict := world.net.registerPresenceKey(world.laptop, key); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	saver := &testHarnessSaver{t: t, key: key}
	saver.on(world.sidecar)
	now := world.clock.Now()
	ask := &AuthKeyAsk{Name: "CI runners", TagId: world.ci, Role: "tag:ci", MaxUses: 3, ExpireDays: 2}
	requests, ended := 0, []Id{}
	mint := func(minted *AuthKeyMinted) func(ctx context.Context) (*AuthKeyMinted, error) {
		return func(ctx context.Context) (*AuthKeyMinted, error) {
			requests += 1
			if len(saver.asked) == 0 {
				t.Error("the server is asked before the person")
			}
			return minted, nil
		}
	}
	end := func(ctx context.Context, authKeyId Id) error {
		ended = append(ended, authKeyId)
		return nil
	}

	saver.answer = func(message []byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person said no") }
	if made, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), ask, mint(nil), end, nil); made != nil || !errors.Is(err, ErrSidecarActPresence) || requests != 0 {
		t.Fatalf("after a no: %v, %v, %d requests", made, err, requests)
	}
	saver.answer = nil

	bearer := testAuthKeyBearer()
	made, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), ask, mint(&AuthKeyMinted{AuthKeyId: Id{4}, AuthKey: bearer, NotAfter: now.Add(80 * 24 * time.Hour)}), end, nil)
	if err != nil {
		t.Fatal(err)
	}
	facts := testFactTexts(saver.facts[len(saver.facts)-1])
	for _, want := range []string{"act: auth_key_lets_in", "tag: tag:ci", "key_devices: 3", "days_valid: 2", "key_name: CI runners"} {
		if !slices.Contains(facts, want) {
			t.Errorf("the person confirms %q, without %q", facts, want)
		}
	}
	if saver.asked[len(saver.asked)-1] != HarnessSaveTeamAuthKey {
		t.Errorf("asked for %v", saver.asked)
	}
	authKey, err := ParseAuthKey(made.AuthKey, nil)
	if err != nil || authKey.Bearer() != bearer || made.AuthKeyId != (Id{4}) || len(ended) != 0 {
		t.Fatalf("made %v, ended %v: %v", made.AuthKeyId, ended, err)
	}
	row := world.net.log.State().Delegation(authKey.Bundle().DelegationId)
	if latest := now.Add(2 * 24 * time.Hour).UnixMilli(); row == nil || row.GetMaxAdmits() != 3 || row.GetNotAfter() != latest || made.NotAfter.UnixMilli() != latest {
		t.Errorf("the statement says %v, and the person confirmed until %d", row, latest)
	}

	// what the page answers is no key: nothing is signed, and the server's is ended
	position := world.net.n
	if made, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), ask, mint(&AuthKeyMinted{AuthKeyId: Id{5}, AuthKey: made.AuthKey}), end, nil); made != nil || !errors.Is(err, ErrPreApprovalRefused) ||
		!slices.Equal(ended, []Id{{5}}) || world.net.n != position {
		t.Errorf("a key that has a bundle already: %v, %v, ended %v", made, err, ended)
	}

	for name, edit := range map[string]func(ask *AuthKeyAsk){
		"no role":        func(ask *AuthKeyAsk) { ask.TagId = Id{} },
		"no device":      func(ask *AuthKeyAsk) { ask.MaxUses = 0 },
		"too many days":  func(ask *AuthKeyAsk) { ask.ExpireDays = 91 },
		"another's role": func(ask *AuthKeyAsk) { ask.TagId = testConfigId("tag nobody's") },
	} {
		asked, before := *ask, len(saver.asked)
		edit(&asked)
		if err := world.sidecar.CheckAuthKeyAsk(&asked); !errors.Is(err, ErrPreApprovalRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), &asked, mint(nil), end, nil); err == nil || len(saver.asked) != before {
			t.Errorf("%s: the person is asked for it: %v", name, err)
		}
	}
	if err := world.sidecar.CheckAuthKeyAsk(&AuthKeyAsk{Name: "two\nlines", TagId: world.ci, Role: "tag:ci", MaxUses: 1, ExpireDays: 1}); !errors.Is(err, ErrConfigAuthKeyNameInvalid) {
		t.Errorf("a name of two lines: %v", err)
	}
}
