//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A key that lets devices in, made from a browser (identity_preapproval_browser.go).

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person's key signs what lets the devices in, once and before the server is asked for anything, and the statement says
// what they chose, whatever the page answers. A no asks nobody and signs nothing. Where no key comes of it, the statement is
// taken back and the server's key is ended.
func TestABrowserMakesAKeyThatLetsDevicesIn(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	key := newTestPresenceKey(t, "a browser's key", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	// the browser signs by the log that it follows, where its person's key stands for it
	purpose, _ := ConfigStatementPurpose(bridge.SignedType_SIGNED_KEY_REGISTER)
	register, err := world.sidecar.Sign(purpose, bridge.SignedType_SIGNED_KEY_REGISTER,
		world.net.presenceRegisterBodyAsked(testGoodPresenceAssertion(), world.net.ownerMemberId, key, key, world.net.timeMs+testConfigHourMs, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if verdict := world.net.pushSigned(register); !verdict.Accepted() {
		t.Fatalf("the browser's key: %v", verdict.Refusal)
	}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: world.net.networkId}, clock: world.clock}
	client.configLog.Store(world.net.log)
	// it holds the network's access policy, which is where the page has the role from and the question its lines
	head, err := testConfigHead(t, world.net).WithFile(ConfigHeadTagsPath, testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{{Name: "ci", AtomId: world.ci.Bytes()}}}))
	if err != nil {
		t.Fatal(err)
	}
	base := world.net.log.State().Base()
	client.localHead.Store(&configClientLocalHead{version: base.GetConfigVersion(), chain: [sha256.Size]byte(base.GetConfigHeadSha256()), head: head})
	t.Cleanup(world.sidecar.setAuthority(&ConfigAuthority{client: client}))
	saver := &testHarnessSaver{t: t, key: key}
	saver.on(world.sidecar)
	check := (*world.sidecar.savePresence.Load())(t.Context(), &HarnessSaveStep{Save: HarnessSaveTeamAuthKey})
	now := world.clock.Now()
	ask := &AuthKeyAsk{Name: "CI runners", TagId: world.ci, Role: "tag:ci", MaxUses: 3, ExpireDays: 2}
	requests, ended, errPage := 0, []Id{}, errors.New("the page has no answer")
	mint := func(minted *AuthKeyMinted) func(ctx context.Context) (*AuthKeyMinted, error) {
		return func(ctx context.Context) (*AuthKeyMinted, error) {
			requests += 1
			if len(saver.asked) == 0 || world.api.postCount() == 0 {
				t.Error("the server is asked before the statement is signed")
			}
			if minted == nil {
				return nil, errPage
			}
			return minted, nil
		}
	}
	end := func(ctx context.Context, authKeyId Id) error {
		ended = append(ended, authKeyId)
		return nil
	}

	saver.answer = func(message []byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person said no") }
	if made, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), ask, mint(nil), end, check); made != nil || !errors.Is(err, ErrSidecarActPresence) || requests != 0 || world.api.postCount() != 0 {
		t.Fatalf("after a no: %v, %v, %d requests", made, err, requests)
	}
	if made, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), ask, mint(nil), end, nil); made != nil || !errors.Is(err, ErrSidecarActPresence) || requests != 0 || world.api.postCount() != 0 {
		t.Fatalf("with nobody to ask: %v, %v, %d requests", made, err, requests)
	}
	saver.answer, saver.asked = nil, nil

	bearer := testAuthKeyBearer()
	made, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), ask, mint(&AuthKeyMinted{AuthKeyId: Id{4}, AuthKey: bearer, NotAfter: now.Add(80 * 24 * time.Hour)}), end, check)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saver.asked, []HarnessSave{HarnessSaveTeamAuthKey}) {
		t.Errorf("asked for %v", saver.asked)
	}
	// the sheet is the key origin's own, where nothing else says who comes in and which network they join: without the core's
	// lines it asks nobody (owner decision 1463)
	said := testFactTexts(saver.facts[len(saver.facts)-1])
	for _, line := range []string{"act: auth_key_lets_in", "tag: tag:ci", "key_devices: 3", fmt.Sprintf("until: %d", now.Add(2*24*time.Hour).UnixMilli()), "key_name: CI runners", "network: " + world.net.networkId.String()} {
		if !slices.Contains(said, line) {
			t.Errorf("the question doesn't say %q: %q", line, said)
		}
	}
	authKey, err := ParseAuthKey(made.AuthKey, nil)
	if err != nil || authKey.Bearer() != bearer || made.AuthKeyId != (Id{4}) || len(ended) != 0 {
		t.Fatalf("made %v, ended %v: %v", made.AuthKeyId, ended, err)
	}
	row := world.net.log.State().Delegation(authKey.Bundle().DelegationId)
	if latest := now.Add(2 * 24 * time.Hour).UnixMilli(); row == nil || row.GetMaxAdmits() != 3 || row.GetNotAfter() != latest || made.NotAfter.UnixMilli() != latest {
		t.Errorf("the statement says %v, and the person confirmed until %d", row, latest)
	}

	// what the page answers is no key, or it answers nothing: no statement that was signed for it lets anybody in
	live := func() int {
		count := 0
		for _, row := range world.net.log.State().DelegationStates() {
			if row.EndedAt == 0 {
				count += 1
			}
		}
		return count
	}
	if made, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), ask, mint(&AuthKeyMinted{AuthKeyId: Id{5}, AuthKey: made.AuthKey}), end, check); made != nil || !errors.Is(err, ErrPreApprovalRefused) ||
		!slices.Equal(ended, []Id{{5}}) || live() != 1 {
		t.Errorf("a key that has a bundle already: %v, %v, ended %v, %d let devices in", made, err, ended, live())
	}
	ctx, leave := context.WithCancel(t.Context())
	left := func(ctx context.Context) (*AuthKeyMinted, error) {
		leave()
		return nil, errPage
	}
	if made, err := world.sidecar.MakePreApprovedAuthKey(ctx, ask, left, end, check); made != nil || !errors.Is(err, errPage) || len(ended) != 1 || live() != 1 {
		t.Errorf("a page that left: %v, %v, ended %v, %d let devices in", made, err, ended, live())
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
		if _, err := world.sidecar.MakePreApprovedAuthKey(t.Context(), &asked, mint(nil), end, check); err == nil || len(saver.asked) != before {
			t.Errorf("%s: the person is asked for it: %v", name, err)
		}
	}
	if err := world.sidecar.CheckAuthKeyAsk(&AuthKeyAsk{Name: "two\nlines", TagId: world.ci, Role: "tag:ci", MaxUses: 1, ExpireDays: 1}); !errors.Is(err, ErrConfigAuthKeyNameInvalid) {
		t.Errorf("a name of two lines: %v", err)
	}
}
