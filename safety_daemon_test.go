//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Exercises the control read over a signed, in-process member network and vault.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Dispatches one approvals.settings request through the daemon's network resolution.
func testDaemonApprovalSettingsCall(t *testing.T, daemon *Daemon, mode string, params string, confirmed bool) *daemonRpcResponse {
	t.Helper()
	line, err := json.Marshal(&daemonRpcRequest{
		JsonRpc: "2.0", Id: json.RawMessage("1"), Method: DaemonMethodApprovalsSettings,
		Params: json.RawMessage(params), UrConfirmed: confirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dispatchTest(daemon, mode, string(line))
}

// Opens the same follower and EVS components a daemon attaches, over a signed in-memory config and vault.
func newTestDaemonApprovalSettingsWorld(t *testing.T, data string) (*testSafetyApprovalWorld, *SidecarConfigFollower) {
	t.Helper()
	world := newTestSafetyApprovalWorld(t, data)
	core := world.core
	evs := core.EvsClient()
	if evs == nil {
		t.Fatal("the fixture has no vault client")
	}
	core.memberReplica = nil
	core.authorities.authority = nil
	core.leg = &sidecarConnectLeg{sidecar: core}
	core.wakes = NewMonitorValue[uint64](0)

	genesis := bridge.GenesisChain(world.config.signedGenesis)
	pin := world.config.log.State().Pin()
	if err := persistSidecarAnchor(core.coreSecrets, &SidecarAnchor{
		GenesisSha256: genesis[:], Head: pin, Source: SidecarAnchorInvite,
	}); err != nil {
		t.Fatal(err)
	}
	projection := newTestConfigProjection(world.config)
	core.sidecarApi = testDaemonApprovalProjectionApi(t, core, projection, world.config.timeMs)
	settings := DefaultSidecarConfigFollowerSettings()
	settings.ConfigClient = DefaultConfigClientSettings()
	settings.ConfigClient.LogSettings = testConfigLogSettings()
	// Use the follower's verified config, as the daemon's EVS client does.
	evs.args.Config = func() GkmAuthView {
		if follower := core.ConfigFollower(); follower != nil {
			if state := follower.VerifiedState(); state != nil {
				return state
			}
		}
		return nil
	}
	removeEvs, err := core.AddComponent(NewEvsComponent(evs))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(removeEvs)
	follower, err := core.FollowConfig(&SidecarConfigFollowerArgs{
		Heads: newTestConfigHeadReader(world.config), Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(follower.Close)
	if err := follower.Attach(&SidecarEnv{Ctx: core.ctx, Identity: core.Identity()}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	client, err := follower.WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if client.Pin().GetVersion() != pin.GetVersion() || core.MemberReplica() != nil || core.EvsClient() != evs {
		t.Fatal("the anchored daemon components did not stand on the selected member vault")
	}
	return world, follower
}

// Serves signed projection pages and accepts the follower's acknowledgment in process.
func testDaemonApprovalProjectionApi(t *testing.T, core *Sidecar, projection *testConfigProjection, timeMillis int64) *SidecarApi {
	t.Helper()
	transport := &scriptedApiTransport{
		answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			if request.Method == http.MethodPost && request.URL.Path == "/acl/ack" {
				return syntheticResponse(request, http.StatusOK, `{"recorded":true}`, nil), nil
			}
			if request.Method != http.MethodGet || request.URL.Path != "/network/config/projection" {
				return syntheticResponse(request, http.StatusNotFound, `{}`, nil), nil
			}
			after, err := strconv.ParseUint(request.URL.Query().Get("after"), 10, 64)
			if err != nil {
				return nil, err
			}
			page, err := projection.ReadConfigProjection(request.Context(), after)
			if err != nil {
				return nil, err
			}
			reply := &sidecarConfigProjectionReply{Genesis: page.SignedGenesis, Entries: page.Entries, Rows: page.Rows, More: page.More}
			if page.Tip != nil {
				reply.Tip = &sidecarConfigPinReply{N: page.Tip.GetVersion(), Chain: page.Tip.GetChain()}
			}
			body, err := json.Marshal(reply)
			if err != nil {
				return nil, err
			}
			return syntheticResponse(request, http.StatusOK, string(body), nil), nil
		},
	}
	api, err := newSidecarApi(core.settings, transport, func() time.Time { return time.UnixMilli(timeMillis) })
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(testByJwt)
	return api
}

// Reads the selected Sidecar's verified member vault and leaves its head intact.
func TestDaemonApprovalSettingsReadsSelectedVault(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t,
		`{"version":1,"approvals":{"mode":"ask"},"compute":{"disclosures":{"approvals:auto":1}}}`)
	if settings, err := world.core.SafetyApprovalSettings(t.Context()); settings != nil || !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("the native reader without a replica returned %v, %v", settings, err)
	}
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	method := DaemonSafetyApprovalSettingsMethod()
	if !method.Network || method.Confirm {
		t.Fatalf("the settings method has network %t and confirm %t", method.Network, method.Confirm)
	}
	if err := daemon.RegisterMethod(method); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	head, chain := world.vault.head()
	const want = `{"mode":"ask","disclosure_version":1,"acknowledged":true}`
	for _, params := range []string{"", `{}`, `{"network":""}`} {
		if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, params, false); response.Error != nil || string(response.Result) != want {
			t.Fatalf("the only hosted network with params %q answered %s, %v", params, response.Result, response.Error)
		}
	}
	otherId := NewId()
	if err := daemon.AddSidecar(otherId, &Sidecar{}); err != nil {
		t.Fatal(err)
	}
	selected := `{"network":"` + world.config.networkId.String() + `"}`
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, selected, false); response.Error != nil || string(response.Result) != want {
		t.Fatalf("the explicitly selected network answered %s, %v", response.Result, response.Error)
	}
	reads := world.vault.reads
	if reads == 0 {
		t.Fatal("the settings read never reached the vault")
	}
	other := `{"network":"` + otherId.String() + `"}`
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, other, false); response.Error == nil ||
		!strings.HasPrefix(response.Error.Message, ErrComputeComponentUnavailable.Error()+":") || len(response.Result) != 0 {
		t.Fatalf("the other network answered %s, %v", response.Result, response.Error)
	}
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, `{}`, false); response.Error == nil ||
		response.Error.Code != DaemonRpcFailedPrecondition || len(response.Result) != 0 {
		t.Fatalf("the ambiguous selection answered %s, %v", response.Result, response.Error)
	}
	world.core.InstallAuthority(nil)
	if response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, selected, false); response.Error == nil ||
		response.Error.Message != ErrHarnessConfigUnavailable.Error() || len(response.Result) != 0 {
		t.Fatalf("the unavailable vault answered %s, %v", response.Result, response.Error)
	}
	if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain || world.vault.reads != reads {
		t.Fatal("a refused selection reached the vault, or the settings route changed its head")
	}
}

// Refuses other modes and params before reading any settings.
func TestDaemonApprovalSettingsRefusesOtherModesAndParams(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	if err := daemon.RegisterMethod(DaemonSafetyApprovalSettingsMethod()); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	head, chain := world.vault.head()
	for _, mode := range []string{DaemonModeHook, DaemonModeMcp} {
		response := testDaemonApprovalSettingsCall(t, daemon, mode, `{}`, true)
		if response.Error == nil || response.Error.Code != DaemonRpcFailed || len(response.Result) != 0 {
			t.Errorf("mode %q answered %s, %v", mode, response.Result, response.Error)
		}
	}
	for _, params := range []string{
		`{"mode":"auto"}`, `{"network":"","mode":"ask"}`, `{"Network":""}`, `{"network":"","network":""}`,
		`{"network":null}`, `{"network":3}`, `[]`, `null`,
	} {
		response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, params, false)
		if response.Error == nil || response.Error.Code != DaemonRpcFailed || len(response.Result) != 0 {
			t.Errorf("params %s answered %s, %v", params, response.Result, response.Error)
		}
	}
	if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain || world.vault.reads != 0 {
		t.Fatal("a refused settings call touched the vault")
	}
}

// Refuses settings read through a superseded owner or under an older signed disclosure policy.
func TestDaemonApprovalSettingsDiscardsLostScope(t *testing.T) {
	registerTestConfigAclCompiler(t)
	refuseGenesis := func(_ *testing.T, _ *testSafetyApprovalWorld, follower *SidecarConfigFollower) {
		// A genesis refusal marks the follower before it leaves Standing and drops the installed authority.
		follower.stateLock.Lock()
		defer follower.stateLock.Unlock()
		follower.genesisRefused = true
	}
	closeClient := func(_ *testing.T, _ *testSafetyApprovalWorld, follower *SidecarConfigFollower) {
		follower.Client().Close()
	}
	const (
		beforeVault = iota
		inVault
		inFinalPolicy
		inFinalEvsGetter
	)
	cases := []struct {
		name       string
		when       int
		wantErr    error
		transition func(*testing.T, *testSafetyApprovalWorld, *SidecarConfigFollower)
	}{
		{name: "refused genesis before read", when: beforeVault, transition: refuseGenesis},
		{name: "refused genesis during read", when: inVault, transition: refuseGenesis},
		{name: "refused genesis during final disclosure", when: inFinalPolicy, transition: refuseGenesis},
		{name: "closed follower still standing", when: inVault,
			transition: func(_ *testing.T, _ *testSafetyApprovalWorld, follower *SidecarConfigFollower) {
				follower.cancel()
			}},
		{name: "closed client still standing", when: inVault, transition: closeClient},
		{name: "refused genesis in final EVS getter", when: inFinalEvsGetter, transition: refuseGenesis},
		{name: "closed client in final EVS getter", when: inFinalEvsGetter, transition: closeClient},
		{name: "new signed policy in final EVS getter", when: inFinalEvsGetter, wantErr: ErrDisclosureChanged,
			transition: func(t *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
				world.offerPolicy(t, 4, 2)
			}},
		{name: "policy expires in final EVS getter", when: inFinalEvsGetter, wantErr: ErrComputePolicyNotCurrent,
			transition: func(_ *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
				world.attest.clock.Set(world.policy.Newest().NotAfter().Add(time.Second))
			}},
		{name: "removed component in final EVS getter", when: inFinalEvsGetter,
			transition: func(t *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
				if !world.core.leg.(*sidecarConnectLeg).removeComponent(evsComponentName) {
					t.Error("the fixture had no EVS component to remove")
				}
			}},
		{name: "reinstalled authority", when: inVault,
			transition: func(_ *testing.T, world *testSafetyApprovalWorld, follower *SidecarConfigFollower) {
				world.core.InstallAuthority(follower.Client().Authority())
			}},
		{name: "another EVS config source", transition: func(_ *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
			world.core.EvsClient().args.Config = func() GkmAuthView { return world.config.log.State() }
		}},
		{name: "superseded generation", transition: func(t *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
			row, ok := world.core.networkRecordOf(world.config.networkId)
			if !ok {
				t.Fatal("the fixture has no enrolled network record")
			}
			row.Generation++
			if err := world.core.instance.RecordNetwork(row); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, current := range cases {
		world, follower := newTestDaemonApprovalSettingsWorld(t,
			`{"version":1,"approvals":{"mode":"ask"},"compute":{"disclosures":{"approvals:auto":1}}}`)
		daemon := newDispatchTestDaemon(t)
		t.Cleanup(daemon.cancel)
		if err := daemon.RegisterMethod(DaemonSafetyApprovalSettingsMethod()); err != nil {
			t.Fatalf("%s: registering the read: %v", current.name, err)
		}
		if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
			t.Fatalf("%s: hosting the network: %v", current.name, err)
		}
		var once sync.Once
		var changed atomic.Bool
		transition := func() {
			once.Do(func() {
				current.transition(t, world, follower)
				changed.Store(true)
			})
		}
		switch current.when {
		case inVault:
			world.vault.beforeRead = func(*protocol.EvsReadRequest) { transition() }
		case inFinalPolicy:
			// After EVS reads the vault, the policy clock is next reached during final release.
			var armed atomic.Bool
			world.vault.beforeRead = func(*protocol.EvsReadRequest) { armed.Store(true) }
			world.policy.clock = &testSafetyApprovalPolicyClock{Clock: world.policy.clock, wait: func() {
				if armed.Swap(false) {
					transition()
				}
			}}
		case inFinalEvsGetter:
			var vaultRead atomic.Bool
			world.vault.beforeRead = func(*protocol.EvsReadRequest) { vaultRead.Store(true) }
			evs := world.core.EvsClient()
			getIdentity := evs.args.Identity
			evs.args.Identity = func() *SidecarIdentity {
				identity := getIdentity()
				// Final observation holds the persisted binding interlock. The vault's own EVS reads do not.
				if vaultRead.Load() {
					if world.core.enrollLock.TryLock() {
						world.core.enrollLock.Unlock()
					} else {
						transition()
					}
				}
				return identity
			}
		default:
			transition()
		}
		head, chain := world.vault.head()
		response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, `{}`, false)
		if !changed.Load() {
			t.Errorf("%s: the fixture change did not occur", current.name)
		}
		wantErr := current.wantErr
		if wantErr == nil {
			wantErr = ErrHarnessConfigUnavailable
		}
		if response.Error == nil || response.Error.Message != wantErr.Error() || len(response.Result) != 0 {
			t.Errorf("%s: wanted %v, obtained %s, %v", current.name, wantErr, response.Result, response.Error)
		}
		wantRead := current.when != beforeVault
		if reached := 0 < world.vault.reads; reached != wantRead {
			t.Errorf("%s: vault read was %t, want %t", current.name, reached, wantRead)
		}
		if wantErr == ErrDisclosureChanged {
			response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, `{}`, false)
			const want = `{"mode":"ask","disclosure_version":2,"acknowledged":false}`
			if response.Error != nil || string(response.Result) != want {
				t.Errorf("%s: a fresh read answered %s, %v", current.name, response.Result, response.Error)
			}
		}
		if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain {
			t.Errorf("%s: the settings read changed the vault head", current.name)
		}
		daemon.cancel()
		follower.Close()
		world.core.InstallAuthority(nil)
	}
}
