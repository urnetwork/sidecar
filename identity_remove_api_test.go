//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// STORAGE-814 T16: a Community revocation removes the subject's client at api in the same act (§7.10's Community
// paragraph, D-TEAM-38, QD-1568). The holder is away (the network store's holder is another device, unreachable), so
// the config posts stay pending while remove-client {signed} lands at once; a lost answer keeps pending-remove/<id>
// across a kill and the daemon's repost at the next generation's start posts the same bytes; api's answer, a removal
// or a refusal, drops the record, while a lost answer, a 401 or a 503 keeps it for the retry loop, which goes round on
// the Sidecar's clock, one loop at a time, until api answers; a stale revocation is re-checked before its removal as
// before its config post; a statement the act did not keep takes its removal back; `unpaired` never posts; Pro and
// Team keep today's path.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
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
	// the devices each post named as admitted
	admitted [][]Id
	// "remove" or "delta", each post in turn
	order []string
	// "ok", "lost", "refused" (in the 200), "auth_key" and "no_subject" (refused with that code), "unauthorized" (a 401)
	// or "unavailable" (a 503); ok when it runs out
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
	self.admitted = append(self.admitted, wire.Admitted)
	self.order = append(self.order, "remove")
	answer := "ok"
	if 0 < len(self.answers) {
		answer = self.answers[0]
		self.answers = self.answers[1:]
	}
	self.stateLock.Unlock()
	status := http.StatusOK
	reply := map[string]any{}
	switch answer {
	case "lost":
		return nil, errors.New("the answer was lost")
	case "refused":
		reply["error"] = map[string]string{"message": "Invalid client."}
	case "auth_key", "no_subject":
		reply["error"] = map[string]string{"message": "Refused.", "code": map[string]string{"auth_key": "caller_auth_key", "no_subject": "no_subject"}[answer]}
	case "unauthorized":
		status = http.StatusUnauthorized
	case "unavailable":
		status = http.StatusServiceUnavailable
	}
	encoded, _ := json.Marshal(reply)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}, nil
}

func (self *removeTestApi) removesSoFar() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([][]byte{}, self.removes...)
}

// Scripts remove-client in front of deltaApi as sidecar's api and, when community, puts its network on Community with
// its store's holder another device this one cannot reach.
func newRemoveTestApi(t *testing.T, sidecar *Sidecar, deltaApi *testDeltaApi, community bool) *removeTestApi {
	t.Helper()
	removeApi := &removeTestApi{delta: deltaApi}
	api, err := newSidecarApi(sidecar.settings, removeApi, sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-remove-tests")
	sidecar.sidecarApi = api
	if community {
		holderId := NewId()
		sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &holderId, "the holder", true })
		sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if mode := sidecar.StorageMode(); mode != StorageModeNetwork {
			t.Fatalf("the mode: %s", mode)
		}
	}
	return removeApi
}

// The revoke world with remove-client scripted, and, when community, the network on Community with its store's holder
// another device this one cannot reach.
func newRemoveTestWorld(t *testing.T, community bool) (*revokeTestWorld, *removeTestApi) {
	t.Helper()
	world := newRevokeTestWorld(t)
	return world, newRemoveTestApi(t, world.sidecar, world.deltaApi, community)
}

// The retry loop's interval in these tests, which no other wait of the Sidecar's asks for.
const removeTestRetryInterval = 17 * time.Second

// How long a retry test waits for what it expects before it fails, so a broken loop fails with a message instead of
// hanging. No outcome depends on it.
var removeTestAwaitTimeout = testScaled(30 * time.Second)

// The Sidecar's clock as the retry tests move it: the identity test clock's time, each wait of the retry interval, or
// of it doubled, armed where the test sees it and fired when the test says, and every other wait never firing, as the
// identity test clock's.
type removeTestClock struct {
	*identityTestClock
	armed chan time.Duration
	fire  chan time.Time
}

func newRemoveTestClock(clock *identityTestClock) *removeTestClock {
	return &removeTestClock{identityTestClock: clock, armed: make(chan time.Duration, 16), fire: make(chan time.Time)}
}

func (self *removeTestClock) After(timeout time.Duration) <-chan time.Time {
	if timeout <= 0 || timeout%removeTestRetryInterval != 0 {
		return self.identityTestClock.After(timeout)
	}
	self.armed <- timeout
	return self.fire
}

// Waits for the retry loop to arm its wait.
func (self *removeTestClock) awaitArmed(t *testing.T, what string) {
	t.Helper()
	select {
	case <-self.armed:
	case <-time.After(removeTestAwaitTimeout):
		t.Fatalf("the retry loop armed no wait %s", what)
	}
}

// Fires the armed wait, which the loop takes as it goes round.
func (self *removeTestClock) fireArmed(t *testing.T, what string) {
	t.Helper()
	select {
	case self.fire <- self.Now():
	case <-time.After(removeTestAwaitTimeout):
		t.Fatalf("the retry loop took no fire for %s", what)
	}
}

// The core namespace with the Put of its failAt'th pending statement record failing, as a keychain write fails.
type removeTestSecrets struct {
	SidecarSecrets
	stateLock sync.Mutex
	failAt    int
	puts      int
}

func (self *removeTestSecrets) Put(name string, value []byte) error {
	if strings.HasPrefix(name, sidecarPendingStatementPrefix) {
		self.stateLock.Lock()
		self.puts += 1
		fail := self.puts == self.failAt
		self.stateLock.Unlock()
		if fail {
			return fmt.Errorf("%w: a synthetic keychain write that failed", ErrSidecarStoreFailed)
		}
	}
	return self.SidecarSecrets.Put(name, value)
}

// Puts secrets in place of sidecar's core namespace.
func removeTestUseSecrets(sidecar *Sidecar, secrets SidecarSecrets) {
	sidecar.stateLock.Lock()
	defer sidecar.stateLock.Unlock()
	sidecar.coreSecrets = secrets
}

// The running retry loop's end, closed as it ends; nil while none runs.
func removeTestRetrying(sidecar *Sidecar) <-chan struct{} {
	sidecar.apiRemovalRetry.stateLock.Lock()
	defer sidecar.apiRemovalRetry.stateLock.Unlock()
	if sidecar.apiRemovalRetry.running == nil {
		return nil
	}
	return sidecar.apiRemovalRetry.running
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

// A lost answer keeps pending-remove/<id>; a kill, and the daemon's repost at its next generation's start on a new
// Sidecar over the same keychain, as sidecar_generation.go runs it (the pending statements read, then
// postPendingStatements), posts the same bytes, ahead of the config post, and drops the record once api answers.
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
	startPendings, err := restarted.pendingStatements()
	if err != nil || len(startPendings) != 1 {
		t.Fatalf("%d statements pending at the start: %v", len(startPendings), err)
	}
	restarted.postPendingStatements(ctx, startPendings)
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

// A sign-out of this device's own that is refused takes its removal at api along, for the log still admits the device. One
// that the log holds as removed already has its removal go.
func TestARefusedSignOutTakesItsRemovalAlong(t *testing.T) {
	for _, one := range []struct {
		revoked bool
		removes int
	}{{revoked: false, removes: 0}, {revoked: true, removes: 1}} {
		world, removeApi := newRemoveTestWorld(t, true)
		ctx := context.Background()
		revoke := &bridge.SidecarRevoke{SidecarId: world.selfId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED}
		if err := removeTestRunAct(t, world, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("the holder away: %v", err)
		}
		if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 1 || len(removeApi.removesSoFar()) != 0 {
			t.Fatalf("%d removals wait for the sign-out: %v", len(left), err)
		}
		if one.revoked {
			world.authority.edit(func() { world.authority.sidecars[world.selfId].Row.RevokedAt = 9 })
		}
		pendings, err := world.sidecar.pendingSignOuts(world.selfId)
		if err != nil || len(pendings) != 1 {
			t.Fatalf("%d sign-outs pending: %v", len(pendings), err)
		}
		pendings[0].notAfterMs = 1
		if _, err := world.sidecar.postPendingStatement(ctx, pendings[0]); !errors.Is(err, ErrSidecarActRefused) {
			t.Fatalf("past its not_after: %v", err)
		}
		if _, err := world.sidecar.postKeptRemoves(ctx, world.sidecar.pendingRemoves); err != nil {
			t.Fatal(err)
		}
		if removes := removeApi.removesSoFar(); len(removes) != one.removes {
			t.Errorf("held as removed %v: %d removals went", one.revoked, len(removes))
		}
	}
}

// Our servers' refusal to sign the device's app out is told with the removal, and one that leaves nothing signed in isn't.
func TestRemoveAtApiTellsThatTheAppIsStillSignedIn(t *testing.T) {
	for answer, still := range map[string]bool{"ok": false, "auth_key": true, "refused": true, "no_subject": false, "lost": false} {
		world, removeApi := newRemoveTestWorld(t, true)
		removeApi.answers = []string{answer}
		plan, err := world.sidecar.PreviewDeviceRevoke(context.Background(), world.otherId, DeviceRevokeLost, time.Time{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if plan.SignOut != DeviceSignOutUnless {
			t.Errorf("%s: with no log at hand the plan of a person's device says %q", answer, plan.SignOut)
		}
		revocation, err := world.sidecar.RevokeDevicePlan(context.Background(), plan.PlanId, nil, SidecarActConfirmed, nil)
		if !errors.Is(err, ErrSidecarActPending) || revocation == nil || revocation.StillSignedIn != still {
			t.Errorf("%s: %+v, %v", answer, revocation, err)
		}
		if reply, err := NewDaemonDevicesRevokeReply(revocation, err); err != nil || reply.StillSignedIn != still {
			t.Errorf("%s: the reply %+v, %v", answer, reply, err)
		}
	}
}

// The revoke world's authority over a verified state, as a config follower's is.
type removeTestStateAuthority struct {
	*revokeTestAuthority
	state *ConfigState
}

func (self *removeTestStateAuthority) configVerifiedState() *ConfigState {
	return self.state
}

// A removal as lost names the member's own devices that stand in the log without the removed one, itself or as what a
// proposal carries: the device that took its place, and never one that nobody let in, that is out or held back, an
// ephemeral or tagged one, another member's or the removed one itself. No other removal names any, nor one with no log.
func TestRemoveAtApiNamesTheDevicesThatStay(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	next := NewId()
	row := func(change func(row *bridge.SidecarRow)) *bridge.SidecarRow {
		row := &bridge.SidecarRow{AdmittedAt: 2, MemberId: world.memberId.Bytes()}
		if change != nil {
			change(row)
		}
		return row
	}
	state := &ConfigState{sidecars: map[Id]*bridge.SidecarRow{
		world.selfId: row(nil), world.otherId: row(nil), next: row(nil),
		NewId(): row(func(row *bridge.SidecarRow) { row.RevokedAt = 5 }),
		NewId(): row(func(row *bridge.SidecarRow) { row.ParkedAt = 5 }),
		NewId(): row(func(row *bridge.SidecarRow) { row.Ephemeral = true }),
		NewId(): row(func(row *bridge.SidecarRow) { row.TagIds = [][]byte{{1}} }),
		NewId(): row(func(row *bridge.SidecarRow) { row.MemberId = NewId().Bytes() }),
	}}
	stay := []Id{world.selfId, next}
	slices.SortFunc(stay, Id.Cmp)

	revoke := func(reason bridge.SidecarRevokeReason) proto.Message {
		return &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: reason}
	}
	post := func(signedType bridge.SignedType, body []byte) []Id {
		t.Helper()
		signed, err := proto.Marshal(&bridge.Signed{Type: uint32(signedType), Body: body, SignerId: world.selfId.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		if err := world.sidecar.postPendingRemove(context.Background(), &sidecarPendingRemove{id: "synthetic", signed: signed}); err != nil {
			t.Fatal(err)
		}
		removeApi.stateLock.Lock()
		defer removeApi.stateLock.Unlock()
		admitted := slices.Clone(removeApi.admitted[len(removeApi.admitted)-1])
		slices.SortFunc(admitted, Id.Cmp)
		return admitted
	}
	marshalled := func(message proto.Message) []byte {
		t.Helper()
		body, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	lost := marshalled(revoke(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))

	if admitted := post(bridge.SignedType_SIGNED_SIDECAR_REVOKE, lost); len(admitted) != 0 {
		t.Errorf("with no verified log: %v", admitted)
	}
	world.sidecar.setAuthority(&removeTestStateAuthority{revokeTestAuthority: world.authority, state: state})
	if admitted := post(bridge.SignedType_SIGNED_SIDECAR_REVOKE, lost); !slices.Equal(admitted, stay) {
		t.Errorf("a lost device: %v, want %v", admitted, stay)
	}
	if admitted := post(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, marshalled(&protocol.AuthorityProposal{
		StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE), Statement: lost,
	})); !slices.Equal(admitted, stay) {
		t.Errorf("a proposal of it: %v, want %v", admitted, stay)
	}
	for _, reason := range []bridge.SidecarRevokeReason{bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED} {
		if admitted := post(bridge.SignedType_SIGNED_SIDECAR_REVOKE, marshalled(revoke(reason))); len(admitted) != 0 {
			t.Errorf("%s: %v", reason, admitted)
		}
	}
	if admitted := post(bridge.SignedType_SIGNED_MEMBER_REVOKE, marshalled(&bridge.MemberRevoke{MemberId: world.memberId.Bytes()})); len(admitted) != 0 {
		t.Errorf("a member's removal: %v", admitted)
	}
}

// Only a person's own device lives on a sign-in that its removal ends.
func TestConfigRowSignsOut(t *testing.T) {
	memberId := NewId().Bytes()
	for name, one := range map[string]struct {
		row      *bridge.SidecarRow
		signsOut bool
	}{
		"a person's device":           {&bridge.SidecarRow{MemberId: memberId}, true},
		"a server":                    {&bridge.SidecarRow{TagIds: [][]byte{{1}}}, false},
		"a quick burner":              {&bridge.SidecarRow{MemberId: memberId, Ephemeral: true}, false},
		"one that an auth key let in": {&bridge.SidecarRow{MemberId: memberId, DelegationId: []byte{1}}, false},
		"no row":                      {nil, false},
	} {
		if signsOut := configRowSignsOut(one.row); signsOut != one.signsOut {
			t.Errorf("%s: %v", name, signsOut)
		}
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

// A 401 refused this device's token, not the removal, and a 503 is no answer either: each keeps the record, and the
// repost api answers drops it, the same bytes each time.
func TestPendingRemoveUnansweredStays(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	ctx := context.Background()
	removeApi.answers = []string{"unauthorized", "unavailable"}
	revoke := &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
	if err := removeTestRunAct(t, world, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the holder away: %v", err)
	}
	for _, after := range []string{"a 401", "a 503"} {
		if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 1 {
			t.Fatalf("after %s: %d removals pending, %v", after, len(left), err)
		}
		world.sidecar.PostPendingStatements(ctx)
	}
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals pending once api answered: %v", len(left), err)
	}
	removes := removeApi.removesSoFar()
	if len(removes) != 3 || !bytes.Equal(removes[0], removes[1]) || !bytes.Equal(removes[1], removes[2]) {
		t.Fatalf("%d removals, or a retry of other bytes", len(removes))
	}
}

// What drops a record: api's answer about the removal, a refusal in a 200 or a 4xx but 401, 408 and 429. A lost
// answer, a 401 (this device's token), a 408, a 429 and a 5xx keep it.
func TestPendingRemoveAnsweredStatuses(t *testing.T) {
	for _, test := range []struct {
		err      error
		answered bool
	}{
		{err: &SidecarApiError{Status: http.StatusOK, Code: "forbidden"}, answered: true},
		{err: &SidecarApiError{Status: http.StatusBadRequest}, answered: true},
		{err: &SidecarApiError{Status: http.StatusForbidden}, answered: true},
		{err: &SidecarApiError{Status: http.StatusNotFound}, answered: true},
		{err: fmt.Errorf("sidecar api: %w", &SidecarApiError{Status: http.StatusForbidden}), answered: true},
		{err: &SidecarApiError{Status: http.StatusUnauthorized, Code: SidecarApiCodeSessionRevoked}, answered: false},
		{err: &SidecarApiError{Status: http.StatusRequestTimeout}, answered: false},
		{err: &SidecarApiError{Status: http.StatusTooManyRequests}, answered: false},
		{err: &SidecarApiError{Status: http.StatusInternalServerError}, answered: false},
		{err: &SidecarApiError{Status: http.StatusServiceUnavailable}, answered: false},
		{err: errors.New("the answer was lost"), answered: false},
		{err: context.DeadlineExceeded, answered: false},
	} {
		if answered := sidecarRemoveAnswered(test.err); answered != test.answered {
			t.Errorf("%v: answered %t", test.err, answered)
		}
	}
}

// The retry loop goes on the Sidecar's clock: a removal api left unanswered goes again each PendingRemoveRetryInterval
// until api answers, one loop at a time however often it is asked for, and the loop ends once none stays.
func TestPendingRemoveRetriesUntilApiAnswers(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	clock := newRemoveTestClock(world.clock)
	world.sidecar.clock = clock
	world.sidecar.settings.PendingRemoveRetryInterval = removeTestRetryInterval
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	world.sidecar.ctx, world.sidecar.cancel = ctx, cancel
	removeApi.answers = []string{"lost", "unavailable", "ok"}
	revoke := &bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
	if err := removeTestRunAct(t, world, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the holder away: %v", err)
	}
	retrying := removeTestRetrying(world.sidecar)
	if retrying == nil {
		t.Fatal("no retry loop for a lost answer")
	}
	clock.awaitArmed(t, "after the lost answer")
	// asked again while it runs, as by a removal another post left: still the one loop, which goes round once more
	world.sidecar.retryPendingRemoves()
	if removeTestRetrying(world.sidecar) != retrying {
		t.Fatal("a second retry loop")
	}
	clock.fireArmed(t, "the first retry")
	clock.awaitArmed(t, "after a 503")
	if removes := removeApi.removesSoFar(); len(removes) != 2 {
		t.Fatalf("%d removals by the first retry", len(removes))
	}
	clock.fireArmed(t, "the second retry")
	// api answered, and the round asked for above finds nothing left
	clock.awaitArmed(t, "for the round asked for")
	if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
		t.Fatalf("%d removals pending once api answered: %v", len(left), err)
	}
	clock.fireArmed(t, "the round asked for")
	select {
	case <-retrying:
	case <-time.After(removeTestAwaitTimeout):
		t.Fatal("the retry loop did not end with nothing left")
	}
	if removeTestRetrying(world.sidecar) != nil {
		t.Fatal("a retry loop still runs")
	}
	removes := removeApi.removesSoFar()
	if len(removes) != 3 || !bytes.Equal(removes[0], removes[1]) || !bytes.Equal(removes[1], removes[2]) {
		t.Fatalf("%d removals, or a retry of other bytes", len(removes))
	}
}

// §7.10's stale revocation on Community keeps its removal too, re-checked before the removal goes as before its config
// post (D-TEAM-29): a Worker still stale is removed at api at once, the holder away; one that ran again by then
// has neither its removal nor its revocation posted, and no removal stays.
func TestRemoveAtApiStaleRevocationIsRechecked(t *testing.T) {
	for _, back := range []bool{false, true} {
		world := newTestStaleWorld(t, true)
		removeApi := newRemoveTestApi(t, world.sidecar, world.deltaApi, true)
		worker := world.admitWorker()
		world.view.set(worker, true)
		if back {
			// the removal's re-check, the view's second answer, finds the Worker resynced (KF5)
			world.view.changeAt[2] = func() {
				world.view.set(worker, false)
			}
		}
		act, revocations := world.admissionAct(t)
		if len(revocations.Revoked) != 1 || revocations.Revoked[0] != worker {
			t.Fatalf("revoked %v", revocations.Revoked)
		}
		if _, err := act.Run(t.Context(), nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("the holder away: %v", err)
		}
		removes := removeApi.removesSoFar()
		if back {
			if len(removes) != 0 {
				t.Fatalf("a Worker that ran again was removed at api: %d removals", len(removes))
			}
		} else {
			if len(removes) != 1 {
				t.Fatalf("%d removals of a stale Worker", len(removes))
			}
			if signedType, sidecarId := testPostedStatement(t, removes[0]); signedType != bridge.SignedType_SIGNED_SIDECAR_REVOKE || sidecarId != worker {
				t.Fatalf("the removal: %s of %s", signedType, sidecarId)
			}
		}
		if left, err := world.sidecar.pendingRemoves(); err != nil || len(left) != 0 {
			t.Fatalf("%d removals still pending: %v", len(left), err)
		}
		// the admission waits for the holder, and the revocation with it unless its re-check dropped it
		want := 2
		if back {
			want = 1
		}
		if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != want {
			t.Fatalf("%d statements pending for the holder: %v", len(pendings), err)
		}
	}
}

// A statement that does not keep fails the act and takes back its removal and those of the statements after it, never
// kept: no removal goes to api for a revocation the act did not keep, while the one whose statement was kept goes with
// it at the next repost.
func TestPendingRemoveTakenBackWithItsStatement(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	ctx := context.Background()
	kept := world.otherId
	unkept := NewId()
	secrets := world.sidecar.currentCoreSecrets()
	removeTestUseSecrets(world.sidecar, &removeTestSecrets{SidecarSecrets: secrets, failAt: 2})
	act, err := world.sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	for _, sidecarId := range []Id{kept, unkept} {
		revoke := &bridge.SidecarRevoke{SidecarId: sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := act.Run(ctx, nil); !errors.Is(err, ErrSidecarStoreFailed) || errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a statement that did not keep: %v", err)
	}
	if removes := removeApi.removesSoFar(); len(removes) != 0 {
		t.Fatalf("an act that failed posted %d removals", len(removes))
	}
	removeTestUseSecrets(world.sidecar, secrets)
	left, err := world.sidecar.pendingRemoves()
	if err != nil || len(left) != 1 {
		t.Fatalf("%d removals kept: %v", len(left), err)
	}
	if subject := removeTestRevoke(t, left[0].signed).GetSidecarId(); !bytes.Equal(subject, kept.Bytes()) {
		t.Fatalf("the removal kept names %x", subject)
	}
	world.sidecar.PostPendingStatements(ctx)
	removes := removeApi.removesSoFar()
	if len(removes) != 1 || !bytes.Equal(removeTestRevoke(t, removes[0]).GetSidecarId(), kept.Bytes()) {
		t.Fatalf("%d removals after the repost, or one of the statement never kept", len(removes))
	}
}

// A record holds its kind and, for a stale revocation, its Worker and member, then the Signed's bytes; bytes no version
// of identity_remove_api.go writes are refused, never posted.
func TestPendingRemoveRecordRoundTrip(t *testing.T) {
	signed := []byte{0x0a, 0x03, 0x01, 0x02, 0x03}
	stale := &sidecarStaleRevocation{workerId: NewId(), memberId: NewId()}
	for _, remove := range []*sidecarPendingRemove{{id: "plain", signed: signed}, {id: "stale", signed: signed, stale: stale}} {
		decoded, err := decodeSidecarPendingRemove(remove.id, remove.encode())
		if err != nil {
			t.Fatalf("%s: %v", remove.id, err)
		}
		if decoded.id != remove.id || !bytes.Equal(decoded.signed, signed) {
			t.Fatalf("%s: decoded %s and %x", remove.id, decoded.id, decoded.signed)
		}
		if (decoded.stale == nil) != (remove.stale == nil) || (decoded.stale != nil && *decoded.stale != *remove.stale) {
			t.Fatalf("%s: the stale revocation %+v", remove.id, decoded.stale)
		}
	}
	plain := (&sidecarPendingRemove{id: "plain", signed: signed}).encode()
	staleRecord := (&sidecarPendingRemove{id: "stale", signed: signed, stale: stale}).encode()
	for name, record := range map[string][]byte{
		"empty":           nil,
		"version":         append([]byte{sidecarPendingRemoveVersion + 1}, plain[1:]...),
		"kind":            append([]byte{sidecarPendingRemoveVersion, 9}, plain[sidecarPendingRemoveHeaderLength:]...),
		"no signed":       plain[:sidecarPendingRemoveHeaderLength],
		"a short stale":   staleRecord[:sidecarPendingRemoveStaleHeaderLength-1],
		"stale no signed": staleRecord[:sidecarPendingRemoveStaleHeaderLength],
	} {
		if _, err := decodeSidecarPendingRemove("bad", record); !errors.Is(err, ErrSidecarStoreFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A revocation can have landed in the holder's log while its independent API removal is still pending.
func TestQueuedRevocationsWaitForAnUnansweredApiRemoval(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	removeApi.answers = []string{"lost"}
	if err := world.sidecar.keepPendingRemove(&sidecarPendingRemove{
		id: NewId().String(), signed: []byte("synthetic removal"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.postQueuedRevocations(t.Context()); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("queue guard with the client removal pending: %v", err)
	}
	if err := world.sidecar.postQueuedRevocations(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(removeApi.removesSoFar()) != 2 {
		t.Fatal("the pending removal was not resolved before delivery resumed")
	}
}

// A lost phone's removal whose post's answer is lost goes again with nobody asking and the device staying up, each wait
// twice the one before, until api answers: the same bytes, once more after they landed at most. The loop then ends, and
// a statement kept alone, which its caller posts, is never taken along.
func TestARevocationWhosePostWasLostGoesAgainOnItsOwn(t *testing.T) {
	world, _ := newRemoveTestWorld(t, false)
	clock := newRemoveTestClock(world.clock)
	world.sidecar.clock = clock
	world.sidecar.settings.PendingStatementRetryInterval = removeTestRetryInterval
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	world.sidecar.ctx, world.sidecar.cancel = ctx, cancel
	alone := &sidecarPendingStatement{signed: removeTestAloneStatement(t, world), notAfterMs: clock.Now().Add(time.Hour).UnixMilli()}
	if err := world.sidecar.keepPendingStatement(alone); err != nil {
		t.Fatal(err)
	}
	world.deltaApi.answers = []string{"lost", "lost", "lost", "ok"}
	plan, err := world.sidecar.PreviewDeviceRevoke(ctx, world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := world.sidecar.RevokeDevicePlan(ctx, plan.PlanId, nil, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrSidecarActPending) || revocation == nil || !revocation.Pending {
		t.Fatalf("the answer lost: %+v, %v", revocation, err)
	}
	loop := &world.sidecar.pendingStatementRetry
	loop.stateLock.Lock()
	running := loop.running
	loop.stateLock.Unlock()
	if running == nil {
		t.Fatal("the removal stays pending and nothing sends it again")
	}
	for round, want := range []time.Duration{removeTestRetryInterval, 2 * removeTestRetryInterval, 4 * removeTestRetryInterval} {
		select {
		case wait := <-clock.armed:
			if wait != want {
				t.Fatalf("round %d waits %s, want %s", round, wait, want)
			}
		case <-time.After(removeTestAwaitTimeout):
			t.Fatalf("round %d armed no wait", round)
		}
		if posts := world.deltaApi.postsSoFar(); len(posts) != round+1 {
			t.Fatalf("%d posts before round %d", len(posts), round)
		}
		clock.fireArmed(t, fmt.Sprintf("round %d", round))
	}
	select {
	case <-running:
	case <-time.After(removeTestAwaitTimeout):
		t.Fatal("the loop goes on with nothing left")
	}
	posts := world.deltaApi.postsSoFar()
	if len(posts) != 4 {
		t.Fatalf("%d posts, want the act's and three of the loop", len(posts))
	}
	for _, post := range posts {
		if !bytes.Equal(post, posts[0]) || bytes.Equal(post, alone.signed) {
			t.Fatal("a retry of other bytes")
		}
	}
	left, err := world.sidecar.pendingStatements()
	if err != nil || len(left) != 1 || !bytes.Equal(left[0].signed, alone.signed) {
		t.Fatalf("%d statements pending once the removal landed: %v", len(left), err)
	}
}

// A synthetic Signed no act made.
func removeTestAloneStatement(t *testing.T, world *revokeTestWorld) []byte {
	t.Helper()
	signed, err := proto.Marshal(&bridge.Signed{
		Body: []byte("a statement kept alone"), SignerId: world.selfId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_OWNER_CONFIRM),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// Settings that leave the removal's times out take the defaults' own, so the two never differ.
func TestRemovalTimesLeftOutAreTheDefaults(t *testing.T) {
	defaults := DefaultSidecarSettings()
	left := &SidecarSettings{}
	if left.pendingRemoveRetryInterval() != defaults.PendingRemoveRetryInterval || defaults.PendingRemoveRetryInterval <= 0 {
		t.Errorf("a pending removal goes again after %s, by default %s", left.pendingRemoveRetryInterval(), defaults.PendingRemoveRetryInterval)
	}
	if left.replacedRemoveTimeout() != defaults.ReplacedRemoveTimeout || defaults.ReplacedRemoveTimeout <= 0 {
		t.Errorf("a replaced client's removal has %s, by default %s", left.replacedRemoveTimeout(), defaults.ReplacedRemoveTimeout)
	}
}
