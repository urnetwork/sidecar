//go:build !sidecar_http && !ios_extension

// Gates' Community rule (D-ACL-26, owner decision 816): a network whose log is in a local store reads AclGateLocalStore
// at the cache, costs no load per check, and is replaced by a loaded state at an adoption; api's local_store marker
// counts only with the tier fact; the direct source answers local only where LocalStore is set; and the view answers
// every method on membership alone while halts, quota and the caller's hard denies stand, a Pro twin with the same
// rows refusing.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A gate source that answers ErrAclGateLocalStore for the networks marked local, else the test source's log.
type aclGateLocalTestSource struct {
	*aclGateTestSource
	localLock sync.Mutex
	local     map[Id]bool
}

func (self *aclGateLocalTestSource) setLocal(networkId Id, local bool) {
	self.localLock.Lock()
	defer self.localLock.Unlock()
	self.local[networkId] = local
}

func (self *aclGateLocalTestSource) isLocal(networkId Id) bool {
	self.localLock.Lock()
	defer self.localLock.Unlock()
	return self.local[networkId]
}

func (self *aclGateLocalTestSource) Genesis(ctx context.Context, networkId Id) ([]byte, error) {
	if self.isLocal(networkId) {
		return nil, ErrAclGateLocalStore
	}
	return self.aclGateTestSource.Genesis(ctx, networkId)
}

func (self *aclGateLocalTestSource) Entries(ctx context.Context, networkId Id, after *bridge.AuthPin) ([][]byte, error) {
	if self.isLocal(networkId) {
		return nil, ErrAclGateLocalStore
	}
	return self.aclGateTestSource.Entries(ctx, networkId, after)
}

// A local network reads AclGateLocalStore with no failure counted, a check on it asks for no load, the poll asks
// again, and an adoption's log replaces the status with a loaded state; a loaded network the source then calls local
// drops its state and keeps its floor.
func TestAclGateLocalStoreStatusAndAdoption(t *testing.T) {
	net := newTestConfigNet(t)
	source := &aclGateLocalTestSource{aclGateTestSource: newAclGateTestSource(), local: map[Id]bool{net.networkId: true}}
	// the test's clock never moves: the wait after a local answer is TestAclGateWaitsAfterALocalStoreAnswer's
	settings := DefaultAclGateSettings()
	settings.FailureBackoff = 0
	cache, loads := newAclGateTestCache(t, source, newAclGateTestClock(), settings)
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || load.pin != nil {
		t.Fatalf("a local network's load: %+v", load)
	}
	if snapshot, status := cache.State(net.networkId); snapshot != nil || status != AclGateLocalStore {
		t.Fatalf("local: %v, %d", snapshot, status)
	}
	if stats := cache.Stats(); stats.LoadFailureCount != 0 || stats.AlarmCount != 0 {
		t.Fatalf("a local answer counted as a failure: %+v", stats)
	}
	for range 10 {
		if RequestAclGateSnapshot(cache, net.networkId) != nil {
			t.Fatal("a local network gave a snapshot")
		}
	}
	select {
	case load := <-loads:
		t.Fatalf("a check on a local network loaded: %+v", load)
	default:
	}

	// the adoption: api now holds the log, which the poll (Resync) reads
	source.publish(net)
	source.setLocal(net.networkId, false)
	cache.Resync()
	if load := aclGateTestNextLoad(t, loads); load.err != nil {
		t.Fatalf("the adoption's load: %v", load.err)
	}
	snapshot, status := cache.State(net.networkId)
	if status != AclGateLoaded || snapshot == nil || snapshot.Pin.GetVersion() != net.log.Pin().GetVersion() {
		t.Fatalf("after the adoption: %d", status)
	}

	// local again: the state goes, and the poll still asks
	source.setLocal(net.networkId, true)
	cache.Resync()
	aclGateTestNextLoad(t, loads)
	if snapshot, status := cache.State(net.networkId); snapshot != nil || status != AclGateLocalStore {
		t.Fatalf("local again: %v, %d", snapshot, status)
	}
	source.setLocal(net.networkId, false)
	cache.Resync()
	if load := aclGateTestNextLoad(t, loads); load.err != nil || load.pin.GetVersion() != net.log.Pin().GetVersion() {
		t.Fatalf("reloaded at its floor: %+v", load)
	}
}

// A load that finds a local store holds the network's next load back by FailureBackoff, as a failed one does: the gates
// that ask at each check of such a network, a contract's and a peer view's, cost one read a wait and not a read a check.
// The load after the wait reads the log an adoption brought meanwhile, and waits for nothing after it.
func TestAclGateWaitsAfterALocalStoreAnswer(t *testing.T) {
	net := newTestConfigNet(t)
	source := &aclGateLocalTestSource{aclGateTestSource: newAclGateTestSource(), local: map[Id]bool{net.networkId: true}}
	clock := newAclGateTestClock()
	settings := DefaultAclGateSettings()
	settings.PollInterval = 0
	cache, loads := newAclGateTestCache(t, source, clock, settings)
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || load.pin != nil {
		t.Fatalf("a local network's load: %+v", load)
	}
	select {
	case armed := <-clock.armed:
		if armed != settings.FailureBackoff {
			t.Fatalf("the wait armed %v", armed)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("a load that found a local store waits for nothing")
	}
	source.publish(net)
	source.setLocal(net.networkId, false)
	for range 20 {
		cache.Changed(net.networkId)
	}
	if stats := cache.Stats(); stats.LoadCount != 1 {
		t.Fatalf("%d loads before the wait ended", stats.LoadCount)
	}
	if _, status := cache.State(net.networkId); status != AclGateLocalStore {
		t.Fatalf("before the wait ended: %d", status)
	}
	clock.fire <- clock.Now().Add(settings.FailureBackoff)
	if load := aclGateTestNextLoad(t, loads); load.err != nil || load.pin.GetVersion() != net.log.Pin().GetVersion() {
		t.Fatalf("the load after the wait: %+v", load)
	}
	if _, status := cache.State(net.networkId); status != AclGateLoaded {
		t.Fatalf("after the adoption: %d", status)
	}

	// loaded, a trigger loads at once
	cache.Changed(net.networkId)
	if load := aclGateTestNextLoad(t, loads); load.err != nil {
		t.Fatalf("a loaded network's next load: %v", load.err)
	}
	if armed := len(clock.armed); armed != 0 {
		t.Fatalf("%d waits after loads that read the log", armed)
	}
}

// api's 409 local_store marker is local only with the tier fact: with none, or a tier that is not Community, it fails
// the load, so a misanswer leaves Pro and Team at their last state.
func TestAclGateApiSourceLocalStoreNeedsTheTierFact(t *testing.T) {
	networkId := NewId()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusConflict)
		writer.Write([]byte(`{"error":"The log is held in a local store.","code":"local_store"}`))
	}))
	t.Cleanup(server.Close)
	source, err := NewAclGateApiSource(server.URL, server.Client(), func() (string, error) { return "a test bearer", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := source.Genesis(ctx, networkId); !errors.Is(err, ErrAclGateApiReply) || errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("no tier fact: %v", err)
	}
	source.CommunityTier = func(context.Context, Id) (bool, error) { return false, nil }
	if _, err := source.Entries(ctx, networkId, nil); !errors.Is(err, ErrAclGateApiReply) || errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("a Pro tier: %v", err)
	}
	source.CommunityTier = func(context.Context, Id) (bool, error) { return false, errors.New("no tier read") }
	if _, err := source.Genesis(ctx, networkId); err == nil || errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("a failed tier read: %v", err)
	}
	source.CommunityTier = func(context.Context, Id) (bool, error) { return true, nil }
	if _, err := source.Genesis(ctx, networkId); !errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("Community: %v", err)
	}
	if _, err := source.Entries(ctx, networkId, &bridge.AuthPin{Version: 3}); !errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("Community's run: %v", err)
	}

	// the settings bound the 409's body: a marker cut short decodes to none, and its load fails
	bounded := DefaultAclGateApiSettings()
	bounded.RefusalMaxByteCount = 16
	boundedSource, err := NewAclGateApiSource(server.URL, server.Client(), func() (string, error) { return "a test bearer", nil }, bounded)
	if err != nil {
		t.Fatal(err)
	}
	boundedSource.CommunityTier = source.CommunityTier
	if _, err := boundedSource.Genesis(ctx, networkId); err == nil || errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("a marker past the bound: %v", err)
	}
}

// The direct source answers local only where LocalStore is set and says so, and fails the load where it errs; nil,
// evs's and gkm's, reads proj/ as before.
func TestAclGateDirectSourceLocalStore(t *testing.T) {
	networkId := NewId()
	source := NewAclGateDirectSource(nil, nil, nil)
	ctx := context.Background()
	if _, err := source.Genesis(ctx, networkId); errors.Is(err, ErrAclGateLocalStore) {
		t.Fatal("a nil LocalStore answered local")
	}
	source.LocalStore = func(context.Context, Id) (bool, error) { return true, nil }
	if _, err := source.Genesis(ctx, networkId); !errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("local genesis: %v", err)
	}
	if _, err := source.Entries(ctx, networkId, nil); !errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("local entries: %v", err)
	}
	source.LocalStore = func(context.Context, Id) (bool, error) { return false, errors.New("no rows") }
	if _, err := source.Genesis(ctx, networkId); err == nil || errors.Is(err, ErrAclGateLocalStore) {
		t.Fatalf("a failed read: %v", err)
	}
}

// States a test sets per network: loaded, local or unknown.
type aclGateLocalTestStates struct {
	*aclContractTestStates
	local map[Id]bool
}

func (self *aclGateLocalTestStates) State(networkId Id) (*AclGateSnapshot, AclGateStatus) {
	if self.local[networkId] {
		return nil, AclGateLocalStore
	}
	return self.aclContractTestStates.State(networkId)
}

// The view's Community answer on every method, beside a Pro twin holding the same rows: the Community network passes
// a subject its rows deny, on membership alone, as AclReasonLocalStore; halts, quota and the caller's deny stand.
func TestAclGateViewCommunityAnswersOnMembership(t *testing.T) {
	world := newAclGateViewWorld(t)
	community := NewId()
	states := &aclGateLocalTestStates{aclContractTestStates: world.states, local: map[Id]bool{community: true}}
	quota := &aclGateViewTestQuota{over: map[Id]bool{}, loaded: true}
	view := NewAclGateView(states, aclGateLocalTestAbuse{standings: map[Id]AbuseStanding{community: AbuseStandingStandard, world.networkId: AbuseStandingStandard}}, quota)
	stranger := AclSidecarSubject(world.stranger)
	app := AclClientSubject(NewId(), Id{}, nil, "")
	http := protocol.AclAppMode_ACL_APP_MODE_HTTP
	checks := map[string]func(networkId Id, subject AclSubject) AclDecision{
		"listen": func(networkId Id, subject AclSubject) AclDecision {
			return view.MayListen(networkId, subject, AclSocketName{PublicName: "tls/443/app-preview"}, aclTestNow)
		},
		"dial socket": func(networkId Id, subject AclSubject) AclDecision {
			return view.MayDialSocket(networkId, subject, []byte("a token path"), aclTestNow)
		},
		"publish": func(networkId Id, subject AclSubject) AclDecision {
			return view.MayPublish(networkId, subject, "tls/443/app-preview", http, aclTestNow)
		},
		"publish grant": func(networkId Id, subject AclSubject) AclDecision {
			_, decision := view.PublishGrant(networkId, subject, "tls/443/app-preview", http, aclTestNow)
			return decision
		},
		"dns admin": func(networkId Id, subject AclSubject) AclDecision {
			return view.MayAdminDns(networkId, subject, "zone-host", aclTestNow)
		},
		"dns view": func(networkId Id, subject AclSubject) AclDecision {
			return view.MayViewDns(networkId, subject, "zone-host", aclTestNow)
		},
		"receive": func(networkId Id, subject AclSubject) AclDecision {
			return view.MayReceive(networkId, subject, AclScope{}, aclTestNow)
		},
		"send": func(networkId Id, subject AclSubject) AclDecision {
			return view.MaySendMail(networkId, subject, aclTestNow)
		},
	}
	for name, check := range checks {
		for _, subject := range []AclSubject{stranger, app} {
			if decision := check(community, subject); !decision.Allowed || decision.Reason != AclReasonLocalStore {
				t.Errorf("%s on Community: %+v", name, decision)
			}
		}
		if decision := check(world.networkId, stranger); decision.Allowed {
			t.Errorf("%s: the Pro twin passed a subject its rows deny", name)
		}
		denied := stranger
		denied.Deny = AclReasonUnapproved
		if decision := check(community, denied); decision.Allowed {
			t.Errorf("%s: the caller's deny did not stand", name)
		}
		if decision := check(community, AclRemoteSubject(NewId())); decision.Allowed {
			t.Errorf("%s: another network's subject passed", name)
		}
	}
	if decision := view.MayEdgeFind(community, "tls/443/anything", aclTestNow); !decision.Allowed {
		t.Errorf("an edge Find on Community: %+v", decision)
	}
	// a burned address's DNS refusal, asked of a sidecar's id: the Pro twin's rows admit no such device, and a network whose
	// rows aren't here passes any
	unlisted := NewId()
	if decision := view.MayBurnMailAddress(community, unlisted, aclTestNow); !decision.Allowed || decision.Reason != AclReasonLocalStore {
		t.Errorf("a burn on Community: %+v", decision)
	}
	if decision := view.MayBurnMailAddress(world.networkId, unlisted, aclTestNow); decision.Allowed || decision.Reason != AclReasonUnadmitted {
		t.Errorf("a burn by a device the Pro twin never admitted: %+v", decision)
	}
	if grant, _ := view.PublishGrant(community, stranger, "tls/443/x", http, aclTestNow); grant == nil || grant.AppMode != http || grant.GrantIds != nil {
		t.Errorf("Community's grant: %+v", grant)
	}
	if decision := view.MayPublish(community, stranger, "smtp/25/x", http, aclTestNow); decision.Allowed {
		t.Error("a name no publish takes passed")
	}

	quota.over[community] = true
	if decision := view.MayListen(community, stranger, AclSocketName{PublicName: "tls/443/x"}, aclTestNow); decision.Allowed || decision.Reason != AclReasonQuota {
		t.Errorf("over its limit: %+v", decision)
	}
	quota.over[community] = false
	halted := NewAclGateView(states, aclGateLocalTestAbuse{standings: map[Id]AbuseStanding{community: AbuseStandingSuspended}}, nil)
	if decision := halted.MaySendMail(community, stranger, aclTestNow); decision.Allowed || decision.Reason != AclReasonAbuseHalt {
		t.Errorf("halted: %+v", decision)
	}
	if asked, changed := states.asked(); 0 < len(changed) && changed[0] == community {
		t.Errorf("a check on a local network asked for a load (%d reads)", asked)
	}
}

// Standings a test sets per network.
type aclGateLocalTestAbuse struct {
	standings map[Id]AbuseStanding
}

func (self aclGateLocalTestAbuse) Standing(networkId connect.Id) (AbuseStanding, bool) {
	standing, ok := self.standings[Id(networkId)]
	return standing, ok
}

func (self aclGateLocalTestAbuse) Verified(networkId connect.Id) (bool, bool) {
	_, ok := self.standings[Id(networkId)]
	return true, ok
}
