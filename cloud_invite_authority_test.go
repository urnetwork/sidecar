//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A tagged network indexer and a member's own device have distinct invite authority (QD-2030).

package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// The wizard obtains exactly the two required indexer tags through the explicit administrator, never the
// client mint. A separate member invite remains untagged.
func TestCloudInviteTaggedIndexerUsesAdministrator(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	key, err := (&testCloudMinter{}).MintCloudInvite(t.Context(), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Erase()
	runner := &testCloudAdminRunner{answer: `{"auth_key":"` + key.Bearer() + `"}`}
	world.wizard.args.Minter = NewCloudAdminInviteMinter(runner)
	run := &cloudCreateRun{wizard: world.wizard}
	enclaveId := NewEnclaveId()
	record := &CloudStackRecord{Kind: CloudKindIndexerEnclave, EnclaveId: &enclaveId}
	if err := run.mintInvite(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	defer run.invite.erase()
	if len(runner.commands) != 1 || runner.commands[0].Path != "/network/auth-keys" {
		t.Fatal("no tagged administrator command")
	}
	var body struct {
		MaxUses         int      `json:"max_uses"`
		DurationSeconds int      `json:"duration_seconds"`
		Tags            []string `json:"tags"`
		PreApproved     bool     `json:"pre_approved"`
	}
	all, own := EnclaveTagAtom(), EnclaveIdTagAtom(enclaveId)
	want := []string{hex.EncodeToString(all[:]), hex.EncodeToString(own[:])}
	if json.Unmarshal(runner.commands[0].Body, &body) != nil || body.MaxUses != 1 || body.DurationSeconds != 900 ||
		body.PreApproved || !slices.Equal(body.Tags, want) {
		t.Fatal("the indexer key lacks its precise authority")
	}
}

// Retain an explicit host minter. A device with no administrator authority cannot mint a tagged key.
func TestCloudInvitePreservesHostAuthority(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	wizard, err := world.sidecar.NewCloudWizardOn(&CloudWizardHostArgs{Minter: world.minter})
	if err != nil || wizard.args.Minter != world.minter {
		t.Fatal("the host's explicit minter was lost")
	}
	defaultWizard, err := world.sidecar.NewCloudWizardOn(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := defaultWizard.args.Minter.(CloudIndexerInviteMinter); ok {
		t.Fatal("a device mint acquired administrator authority")
	}
}

// Both minters refuse a duration beyond the whole-second interval before asking for a key.
func TestCloudInviteLifetimeBeforeMint(t *testing.T) {
	runner := &testCloudAdminRunner{}
	for _, lifetime := range []time.Duration{0, 299 * time.Second, 300*time.Second + time.Millisecond, 901 * time.Second} {
		for _, minter := range []CloudInviteMinter{&cloudDeviceInviteMinter{}, NewCloudAdminInviteMinter(runner)} {
			if key, err := minter.MintCloudInvite(t.Context(), lifetime); key != nil || CloudErrorCode(err) != CloudCodeInvalid {
				t.Fatalf("a lifetime of %s reached the mint", lifetime)
			}
		}
	}
	if len(runner.commands) != 0 || !cloudInviteLifetimeValid(300*time.Second) || !cloudInviteLifetimeValid(900*time.Second) {
		t.Fatal("incorrect cloud invite lifetime bounds")
	}
}
