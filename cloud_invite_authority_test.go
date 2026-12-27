//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A tagged network indexer and a member's own device have distinct invite authority (QD-2030).

package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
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

// Retain an explicit host minter, tagged keys included. A device has no administrator authority: whatever its wizard makes,
// it asks the one invite route with its own proof, names no tag, use count or preapproval there, and names the enclave for
// the network's indexer enclave alone (owner decision 1628).
func TestCloudInvitePreservesHostAuthority(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	wizard, err := world.sidecar.NewCloudWizardOn(&CloudWizardHostArgs{Minter: world.minter})
	if err != nil || wizard.args.Minter != world.minter {
		t.Fatal("the host's explicit minter was lost")
	}
	enclaveId := NewEnclaveId()
	record := func(kind string) *CloudStackRecord {
		return &CloudStackRecord{Kind: kind, EnclaveId: &enclaveId}
	}
	if err := (&cloudCreateRun{wizard: wizard}).mintInvite(t.Context(), record(CloudKindIndexerEnclave)); CloudErrorCode(err) != CloudCodeNotOffered || world.minter.count() != 0 {
		t.Fatalf("a host's minter with no authority for tags was passed over: %v", err)
	}

	key, err := (&testCloudMinter{}).MintCloudInvite(t.Context(), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Erase()
	for kind, fields := range map[string][]string{
		CloudKindIndexer:        {"duration_seconds"},
		CloudKindAgentsEnclave:  {"duration_seconds"},
		CloudKindIndexerEnclave: {"duration_seconds", "enclave_id"},
	} {
		transport := answerWith(http.StatusOK, `{"auth_key":"`+key.Bearer()+`"}`)
		api := newTestSidecarApi(t, transport)
		api.SetByJwt(testCloudDeviceToken(world.sidecar.currentIdentity()))
		publicKey := installTestDpopSigner(t, api)
		world.sidecar.sidecarApi = api
		wizard, err := world.sidecar.NewCloudWizardOn(nil)
		if err != nil {
			t.Fatal(err)
		}
		run := &cloudCreateRun{wizard: wizard}
		if err := run.mintInvite(t.Context(), record(kind)); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		run.invite.erase()
		request, body := transport.onlyRequest(t)
		if request.Method != "POST" || request.URL.String() != "https://api.example/sidecar/cloud-invite" {
			t.Fatalf("%s: a device asked %s %s for its key", kind, request.Method, request.URL)
		}
		checkTestDpopHeader(t, request, publicKey, "POST", request.URL.String(), strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		sent := map[string]any{}
		if err := json.Unmarshal(body, &sent); err != nil || !slices.Equal(slices.Sorted(maps.Keys(sent)), fields) || sent["duration_seconds"] != float64(900) {
			t.Fatalf("%s: the device sent %s", kind, body)
		}
		if named, ok := sent["enclave_id"]; ok && named != enclaveId.String() {
			t.Fatalf("%s: the device named the enclave %v", kind, named)
		}
	}
}

// The device's minter asks for no key of an enclave without an id, and the server's no is told without what it answered.
func TestCloudInviteOfAnEnclaveIsRefused(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	transport := answerWith(http.StatusForbidden, "This device cannot invite that enclave.")
	api := newTestSidecarApi(t, transport)
	api.SetByJwt(testCloudDeviceToken(world.sidecar.currentIdentity()))
	installTestDpopSigner(t, api)
	world.sidecar.sidecarApi = api
	minter := &cloudDeviceInviteMinter{sidecar: world.sidecar}
	if key, err := minter.MintCloudIndexerInvite(t.Context(), 15*time.Minute, Id{}); key != nil || CloudErrorCode(err) != CloudCodeInvalid || transport.requestCount() != 0 {
		t.Fatalf("a key of no enclave: %v, %d requests", err, transport.requestCount())
	}
	for _, lifetime := range []time.Duration{0, 299 * time.Second, 901 * time.Second} {
		if key, err := minter.MintCloudIndexerInvite(t.Context(), lifetime, NewEnclaveId()); key != nil || CloudErrorCode(err) != CloudCodeInvalid || transport.requestCount() != 0 {
			t.Fatalf("a key for %s: %v, %d requests", lifetime, err, transport.requestCount())
		}
	}
	if key, err := minter.MintCloudIndexerInvite(t.Context(), 15*time.Minute, NewEnclaveId()); key != nil || CloudErrorCode(err) != CloudCodeDenied {
		t.Fatalf("a refused key: %v", err)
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
