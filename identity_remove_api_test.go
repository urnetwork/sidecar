package sidecar

// STORAGE-814 T16: a Community revocation removes the subject's client at api in the same act (§7.10's Community
// paragraph, D-TEAM-38, QD-1568). The holder is away (the network store's holder is another device, unreachable), so
// the config posts stay pending while remove-client {signed} lands at once; a lost answer keeps pending-remove/<id>
// across a kill and the next PostPendingStatements posts the same bytes; `unpaired` never posts; Pro and Team keep
// today's path.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// POST /network/remove-client {signed} as a test scripts it, in front of the scripted delta route.
type removeTestApi struct {
	delta     *testDeltaApi
	stateLock sync.Mutex
	removes   [][]byte
	// "remove" or "delta", each post in turn
	order []string
	// "ok", "lost" or "refused"; ok when it runs out
	answers []string
}

func (self *removeTestApi) RoundTrip(request *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(request.URL.Path, "/network/remove-client") {
		self.stateLock.Lock()
		self.order = append(self.order, "delta")
		self.stateLock.Unlock()
		return self.delta.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return nil, err
	}
	wire := &sidecarRemoveClientSignedWire{}
	if err := json.Unmarshal(body, wire); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.removes = append(self.removes, wire.Signed)
	self.order = append(self.order, "remove")
	answer := "ok"
	if 0 < len(self.answers) {
		answer = self.answers[0]
		self.answers = self.answers[1:]
	}
	self.stateLock.Unlock()
	reply := map[string]any{}
	switch answer {
	case "lost":
		return nil, errors.New("the answer was lost")
	case "refused":
		reply["error"] = map[string]string{"message": "Invalid client."}
	}
	encoded, _ := json.Marshal(reply)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}, nil
}

func (self *removeTestApi) removesSoFar() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([][]byte{}, self.removes...)
}

// The revoke world with remove-client scripted, and, when community, the network on Community with its store's holder
// another device this one cannot reach.
func newRemoveTestWorld(t *testing.T, community bool) (*revokeTestWorld, *removeTestApi) {
	t.Helper()
	world := newRevokeTestWorld(t)
	removeApi := &removeTestApi{delta: world.deltaApi}
	api, err := newSidecarApi(world.sidecar.settings, removeApi, world.sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-remove-tests")
	world.sidecar.sidecarApi = api
	if community {
		holderId := NewId()
		world.sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &holderId, "the holder", true })
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if mode := world.sidecar.StorageMode(); mode != StorageModeNetwork {
			t.Fatalf("the mode: %s", mode)
		}
	}
	return world, removeApi
}

// The SidecarRevoke of a decoded Signed, failing on anything else.
func removeTestRevoke(t *testing.T, signedBytes []byte) *bridge.SidecarRevoke {
	t.Helper()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
		t.Fatalf("not a SidecarRevoke: %v", err)
	}
	revoke := &bridge.SidecarRevoke{}
	postedBody(t, signed, revoke)
	return revoke
}

// Signs one statement through an act of the person's.
func removeTestRunAct(t *testing.T, world *revokeTestWorld, signedType bridge.SignedType, statement proto.Message) error {
	t.Helper()
	act, err := world.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if err := act.Add(signedType, statement); err != nil {
		t.Fatal(err)
	}
	_, err = act.Run(context.Background(), nil)
	return err
}

// A revocation on Community with the holder away: remove-client takes the signed SidecarRevoke at once, the same
// bytes the config post carries, while that post stays pending for the holder; no pending-remove record stays.
func TestRemoveAtApiLandsWithTheHolderAway(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	ctx := context.Background()
	plan, err := world.sidecar.PreviewDeviceRevoke(ctx, world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := world.sidecar.RevokeDevicePlan(ctx, plan.PlanId, nil, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrSidecarActPending) || revocation == nil || !revocation.Pending {
		t.Fatalf("the holder away: %+v, %v", revocation, err)
	}
	removes := removeApi.removesSoFar()
	if len(removes) != 1 {
		t.Fatalf("%d removals at api", len(removes))
	}
	if revoke := removeTestRevoke(t, removes[0]); !bytes.Equal(revoke.GetSidecarId(), world.otherId.Bytes()) {
		t.Fatalf("the removal names %x", revoke.GetSidecarId())
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d config posts reached api on Community", len(posts))
	}
	pendings, err := world.sidecar.pendingStatements()
	if err != nil || len(pendings) != 1 || !bytes.Equal(pendings[0].signed, removes[0]) {
		t.Fatalf("the config post pending for the holder: %d, %v", len(pendings), err)
	}
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals still pending: %v", len(left), err)
	}
	// the holder still away: the retry posts no removal twice
	if err := world.sidecar.PostPendingStatements(ctx); err == nil {
		t.Fatal("the holder answered")
	}
	if removes := removeApi.removesSoFar(); len(removes) != 1 {
		t.Fatalf("%d removals after the retry", len(removes))
	}
}

// A lost answer keeps pending-remove/<id>; a kill, and the daemon's next PostPendingStatements on a new Sidecar over
// the same keychain posts the same bytes, ahead of the config post, and drops the record once api answers.
func TestPendingRemoveSurvivesAKill(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	ctx := context.Background()
	removeApi.answers = []string{"lost"}
	plan, err := world.sidecar.PreviewDeviceRevoke(ctx, world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.sidecar.RevokeDevicePlan(ctx, plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the holder away: %v", err)
	}
	kept, err := world.sidecar.pendingRemoves()
	if err != nil || len(kept) != 1 {
		t.Fatalf("%d removals kept: %v", len(kept), err)
	}

	// the kill: a new Sidecar over the same keychain, api answering now, and the holder still away
	secrets := world.sidecar.currentCoreSecrets()
	restarted := newSidecarBase(nil, cheapKeychainSettings())
	restarted.clock = world.clock
	if !restarted.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	if err := restarted.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	api, err := newSidecarApi(restarted.settings, removeApi, world.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-after-the-kill")
	restarted.sidecarApi = api
	// the restarted Sidecar has no limits from api yet; whatever its store, the removal goes to api first
	removeApi.stateLock.Lock()
	removeApi.order = nil
	removeApi.stateLock.Unlock()
	restarted.PostPendingStatements(ctx)
	removeApi.stateLock.Lock()
	order := append([]string{}, removeApi.order...)
	removeApi.stateLock.Unlock()
	if len(order) == 0 || order[0] != "remove" {
		t.Fatalf("the posts' order: %v", order)
	}
	removes := removeApi.removesSoFar()
	if len(removes) != 2 || !bytes.Equal(removes[0], removes[1]) || !bytes.Equal(removes[1], kept[0].signed) {
		t.Fatalf("%d removals, the retry of other bytes", len(removes))
	}
	if left, err := restarted.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals pending once api answered: %v", len(left), err)
	}
	if removeTestRevoke(t, removes[1]).GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST {
		t.Fatal("the removal's reason")
	}
}

// api's refusal is an answer: the record is dropped and never posted again.
func TestPendingRemoveRefusedIsDropped(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	removeApi.answers = []string{"refused"}
	revoke := &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
	if err := removeTestRunAct(t, world, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the holder away: %v", err)
	}
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals pending after api refused: %v", len(left), err)
	}
	world.sidecar.PostPendingStatements(context.Background())
	if removes := removeApi.removesSoFar(); len(removes) != 1 {
		t.Fatalf("%d removals", len(removes))
	}
}

// An unpairing leaves the device a client (D-ACL-29): it keeps no record and never posts to remove-client.
func TestRemoveAtApiUnpairedNeverPosts(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	revoke := &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED}
	if err := removeTestRunAct(t, world, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the holder away: %v", err)
	}
	world.sidecar.PostPendingStatements(context.Background())
	if removes := removeApi.removesSoFar(); len(removes) != 0 {
		t.Fatalf("an unpairing posted %d removals", len(removes))
	}
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals kept for an unpairing: %v", len(left), err)
	}
	// nor inside a proposal
	if sidecarRemovesAtApi(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, removeTestProposal(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)) {
		t.Fatal("an unpairing's proposal removes at api")
	}
}

// A MemberRevoke, and a SidecarRevoke inside an AuthorityProposal, each remove at api; a statement that revokes nothing
// does not.
func TestRemoveAtApiMemberRevokeAndProposal(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	memberRevoke := &bridge.MemberRevoke{MemberId: world.memberId.Bytes()}
	if err := removeTestRunAct(t, world, bridge.SignedType_SIGNED_MEMBER_REVOKE, memberRevoke); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the holder away: %v", err)
	}
	removes := removeApi.removesSoFar()
	if len(removes) != 1 {
		t.Fatalf("%d removals for a MemberRevoke", len(removes))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(removes[0], signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_MEMBER_REVOKE {
		t.Fatalf("the removal: %v", err)
	}
	revoke := &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
	if !sidecarRemovesAtApi(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, removeTestProposal(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)) {
		t.Fatal("a proposal's SidecarRevoke does not remove at api")
	}
	if sidecarRemovesAtApi(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, removeTestProposal(t, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{})) {
		t.Fatal("a proposal's KeyRevoke removes at api")
	}
}

// Pro and Team keep today's path: the revocation goes to api's log, and nothing goes to remove-client.
func TestRemoveAtApiProKeepsTodaysPath(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, false)
	ctx := context.Background()
	plan, err := world.sidecar.PreviewDeviceRevoke(ctx, world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.sidecar.RevokeDevicePlan(ctx, plan.PlanId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if removes := removeApi.removesSoFar(); len(removes) != 0 {
		t.Fatalf("%d removals on Pro", len(removes))
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 1 {
		t.Fatalf("%d config posts on Pro", len(posts))
	}
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals kept on Pro: %v", len(left), err)
	}
}

// An AuthorityProposal's bytes carrying statement, with a header.
func removeTestProposal(t *testing.T, signedType bridge.SignedType, statement proto.Message) []byte {
	t.Helper()
	statementBytes, err := proto.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(&protocol.AuthorityProposal{StatementType: uint32(signedType), Statement: statementBytes})
	if err != nil {
		t.Fatal(err)
	}
	return body
}
