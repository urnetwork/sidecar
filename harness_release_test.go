//go:build !ios_extension && !sidecar_http && !js

// Exercise the sponsor's settings and approval card against a signed
// member admission and a synthetic, immutable version history.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// The only bytes available are in the sponsor's own history. The test
// gate records the exact spend and can revoke its evidence after review.
type testHarnessRelease struct {
	*testHarnessHold
	net         *testEnclaveNet
	release     *HarnessRelease
	request     *StoredApprovalRequest
	key         []byte
	beforeSpend func()
	decisions   int
}

// Give an authority, config and one running guest the same sponsor.
func newTestHarnessRelease(t *testing.T) *testHarnessRelease {
	t.Helper()
	net := newTestEnclaveNet(t)
	guest := net.incarnation("running guest")
	device := net.sponsorDevice.sidecarId
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Released = nil
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, file.EnclaveId))
	_, args := testEnclaveBootstrap(t)
	args.NetworkId = net.log.State().NetworkId()
	args.SidecarId = device
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	file.Incarnations[0].Bootstrap = bootstrap
	file.Incarnations[0].SidecarId = &guest.sidecarId
	world := newTestEnclaveStoreWorld()
	world.authority.members[device] = net.member
	world.authority.consented[device] = true
	world.authority.approvalCapable[device] = true
	world.authority.vaults[net.member] = world.vaultId
	world.vault.writer = device
	store := world.storeOf(t, device)
	empty, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	written, err := store.Write(t.Context(), empty, file)
	if err != nil {
		t.Fatal(err)
	}
	host := &testHarnessRelease{testHarnessHold: newTestHarnessHold(), net: net, key: bytes.Repeat([]byte{0x42}, sha256.Size)}
	host.view.SponsorId = net.member
	host.view.EnclaveId = file.EnclaveId
	host.view.DeviceId = guest.sidecarId
	host.view.Incarnation = file.Incarnations[0].Incarnation
	host.view.Settings = written
	host.proof.SponsorId = net.member
	host.proof.TaintReasons = []RunTaintReason{RunTaintUntrustedData}
	host.release = &HarnessRelease{host: host, store: store, state: func() (*ConfigState, error) { return net.log.State(), nil },
		installed: func() bool { return true }, identity: func() Id { return device }, nowMs: func() int64 { return net.timeMs },
		authorize: host.authorize}
	return host
}

// Only the verified guest has a source on this device.
func (self *testHarnessRelease) ReleaseSource(ctx context.Context, id Id) (*HarnessReleaseSource, error) {
	if id != self.view.EnclaveId {
		return nil, ErrHarnessHoldUnavailable
	}
	return &HarnessReleaseSource{Hold: self.hold, Paths: []HarnessHoldPath{self.path}}, nil
}

// Supply the outstanding sponsor request to the production renderer.
func (self *testHarnessRelease) DecideRelease(ctx context.Context, canonical []byte, runId Id, agentId Id) (*bridge.Signed, error) {
	self.decisions++
	if self.request == nil || !bytes.Equal(self.request.Action.Bytes, canonical) || runId != self.proof.RunId || agentId != self.proof.AgentId {
		return nil, ErrSidecarGateDenied
	}
	card := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: self.request, Disclosures: self})
	if !card.Whole() || !strings.Contains(card.Text(), "held text") || !strings.Contains(card.Text(), self.proof.WriterId.String()) {
		return nil, ErrSidecarGateDenied
	}
	if self.beforeSpend != nil {
		self.beforeSpend()
	}
	return &bridge.Signed{}, nil
}

// Read from the sponsor's pending review only.
func (self *testHarnessRelease) approvalReleaseVersions(request *StoredApprovalRequest) ([]*approvalReleaseVersion, error) {
	return self.release.approvalReleaseVersions(request)
}

// No enclave-create disclosures belong on a release card.
func (self *testHarnessRelease) ApprovalDisclosureLine(id string) (string, error) {
	return "", ErrHarnessHoldUnavailable
}

// The gate double supplies a separate synthetic spend for the same action.
func (self *testHarnessRelease) authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if decision == nil || !bytes.Equal(action.Canonical, self.request.Action.Bytes) {
		return ErrSidecarGateDenied
	}
	id := testConfigId("approval")
	payload := sha256.Sum256(action.Canonical)
	body, err := proto.Marshal(&protocol.ApprovalDecision{ApprovalId: id.Bytes(), ApproverMemberId: self.view.SponsorId.Bytes(),
		RequesterSidecarId: self.release.identity().Bytes(), PayloadSha256: payload[:], Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1})
	if err != nil {
		return err
	}
	stored, err := proto.Marshal(&bridge.Signed{Body: body})
	if err != nil {
		return err
	}
	spend := &ApprovalSpend{ApprovalId: id, Action: action.Canonical, Decisions: [][]byte{stored}}
	effectRef, err := action.Effect.Run(withApprovalSpend(ctx, spend), self.key)
	action.Outcome = approvalOutcomeOfRun(effectRef, err, false)
	return nil
}

// Make the original request exactly as the release inventory names it.
func (self *testHarnessRelease) review(t *testing.T) (*HarnessReleaseList, []string) {
	t.Helper()
	list, err := self.release.Held(t.Context(), self.view.EnclaveId)
	if err != nil || len(list.Held) != 1 || len(self.read) != 0 {
		t.Fatalf("held metadata %+v, reads %v, %v", list, self.read, err)
	}
	public, err := json.Marshal(list)
	if err != nil || strings.Contains(string(public), "held text") {
		t.Fatal("disclosed bytes in a listing", err)
	}
	refs := []string{list.Held[0].Ref}
	prepared, err := self.release.prepare(t.Context(), list.EnclaveId, refs)
	if err != nil {
		t.Fatal(err)
	}
	request := testRecordRequest(t, prepared.action.Bytes)
	request.AgentId = self.proof.AgentId.Bytes()
	request.RunId = self.proof.RunId.Bytes()
	request.RequesterSidecarId = self.release.identity().Bytes()
	self.request, err = ParseStoredApprovalRequest(testRecordStored(t, request))
	if err != nil {
		t.Fatal(err)
	}
	return list, refs
}

// Only the exact approved tuple appears, and the pending text vanishes.
func TestHarnessReleaseExactVersion(t *testing.T) {
	test := newTestHarnessRelease(t)
	list, refs := test.review(t)
	if err := test.release.Release(t.Context(), list, refs, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if test.decisions != 1 || !slices.Equal(test.read, []uint64{2, 2, 2}) {
		t.Fatal(test.decisions, test.read)
	}
	card := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: test.request, Disclosures: test})
	if card.Whole() || strings.Contains(card.Text(), "held text") {
		t.Fatal("retained the release text")
	}
	outcome, err := test.release.lookup(t.Context(), test.request.Action.Bytes, test.key)
	if err != nil || outcome.State != ApprovalOutcomeDone {
		t.Fatal(outcome, err)
	}
	test.key[0] ^= 1
	outcome, err = test.release.lookup(t.Context(), test.request.Action.Bytes, test.key)
	if err != nil || outcome.State != ApprovalOutcomeUncertain {
		t.Fatal("another gate key recovered this release", outcome, err)
	}
	read, err := test.release.store.Read(t.Context(), list.EnclaveId)
	if err != nil || len(read.File.Released) != 1 {
		t.Fatal(read, err)
	}
	test.view.Settings = read
	remaining, err := test.release.Held(t.Context(), list.EnclaveId)
	if err != nil || len(remaining.Held) != 0 {
		t.Fatal(remaining, err)
	}
}

// Reject stale, empty, repeated and mixed selections before any spend.
// Losing evidence after review must still leave all versions held.
func TestHarnessReleaseRequiresCurrentEvidence(t *testing.T) {
	test := newTestHarnessRelease(t)
	list, refs := test.review(t)
	second := *list.Held[0]
	second.Path, second.RunId = "notes/other.md", testConfigId("another run")
	second.Ref = second.HarnessHoldVersion.Ref()
	list.Held = append(list.Held, &second)
	for _, bad := range [][]string{nil, {refs[0], refs[0]}, {"missing"}, {refs[0], second.Ref}} {
		if err := test.release.Release(t.Context(), list, bad, SidecarActConfirmed); !errors.Is(err, ErrHarnessHoldUnavailable) {
			t.Fatalf("%v accepted, %v", bad, err)
		}
	}
	list.Held = list.Held[:1]
	list.Held[0].PushId = testConfigId("replaced")
	if err := test.release.Release(t.Context(), list, refs, SidecarActConfirmed); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatal("accepted a changed push", err)
	}
	list.Held[0].PushId = test.proof.PushId
	test.wrongPush = true
	if err := test.release.Release(t.Context(), list, refs, SidecarActConfirmed); err == nil || test.decisions != 0 {
		t.Fatal("accepted bytes from another push", err)
	}
	test.wrongPush = false
	test.beforeSpend = func() { test.view.DialsServices = !test.view.DialsServices }
	if err := test.release.Release(t.Context(), list, refs, SidecarActConfirmed); !errors.Is(err, ErrSidecarEffectNotDone) ||
		!errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatal("released after service reach changed", err)
	}
	test.view.DialsServices = !test.view.DialsServices
	// another device of the sponsor's changes who receives what is released, and the person is told so
	test.beforeSpend = func() { test.net.admitDevice(test.net.owner, test.net.device("tablet", test.net.member), 0) }
	if err := test.release.Release(t.Context(), list, refs, SidecarActConfirmed); !errors.Is(err, ErrSidecarEffectNotDone) ||
		!errors.Is(err, ErrEnclaveSettingsConflict) || !strings.Contains(err.Error(), harnessYesDevices) {
		t.Fatal("released after the sponsor's devices changed", err)
	}
	read, err := test.release.store.Read(t.Context(), list.EnclaveId)
	if err != nil || len(read.File.Released) != 0 || test.decisions != 2 {
		t.Fatal("released without a current approval", err)
	}
	// a repo made meanwhile says nothing of the release, so the same decision releases
	test.beforeSpend = func() { test.net.secretRepo(test.net.sponsorDevice, "made while asked") }
	if err := test.release.Release(t.Context(), list, refs, SidecarActConfirmed); err != nil {
		t.Fatal("a repo made meanwhile ended the decision", err)
	}
	if read, err := test.release.store.Read(t.Context(), list.EnclaveId); err != nil || len(read.File.Released) != 1 {
		t.Fatal("the version was not released", err)
	}
}
