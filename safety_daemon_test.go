//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Exercises the control read over a signed, in-process member network and vault.
package sidecar

import (
	"bytes"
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
func newTestDaemonApprovalSettingsWorld(t *testing.T, data string, more ...*sidecarComputeRegistration) (*testSafetyApprovalWorld, *SidecarConfigFollower) {
	t.Helper()
	world := newTestSafetyApprovalWorld(t, data, more...)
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
		// the world's clock moves for nobody, so one follow that failed is not tried again: say what stopped it
		following := error(nil)
		if started := follower.followingClient(); started != nil {
			following = started.FollowError()
		}
		t.Fatalf("the follower does not stand: %v (%+v), its last follow: %v", err, follower.Status(), following)
	}
	if client.Pin().GetVersion() != pin.GetVersion() || core.MemberReplica() != nil || core.EvsClient() != evs {
		t.Fatal("the anchored daemon components did not stand on the selected member vault")
	}
	// the follower stands at its verified state, and its policy reads once the head's local policy is installed beside it
	for {
		_, installed := follower.AclFollower().Local()
		_, err := core.ComputePolicy()
		if err == nil {
			return world, follower
		}
		select {
		case <-installed:
		case <-ctx.Done():
			t.Fatalf("the network's policy never read: %v", err)
		}
	}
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
	const want = `{"mode":"ask","disclosure_version":1,"acknowledged":true,"network_allows":true,"summary":"An automatic decision can be wrong."}`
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
		response.Error.Message != ErrHarnessConfigUnavailable.Error()+": the network's config does not vouch for this device" || len(response.Result) != 0 {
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
	const (
		notStanding = ": the network's config does not stand verified here"
		stopped     = ": the network's config stopped standing during the read"
	)
	cases := []struct {
		name    string
		when    int
		wantErr error
		// what follows ErrHarnessConfigUnavailable, where that is the error
		reason     string
		transition func(*testing.T, *testSafetyApprovalWorld, *SidecarConfigFollower)
	}{
		{name: "refused genesis before read", when: beforeVault, reason: notStanding, transition: refuseGenesis},
		{name: "refused genesis during read", when: inVault, reason: notStanding, transition: refuseGenesis},
		{name: "refused genesis during final disclosure", when: inFinalPolicy, reason: stopped, transition: refuseGenesis},
		{name: "closed follower still standing", when: inVault, reason: notStanding,
			transition: func(_ *testing.T, _ *testSafetyApprovalWorld, follower *SidecarConfigFollower) {
				follower.cancel()
			}},
		{name: "closed client still standing", when: inVault, reason: notStanding, transition: closeClient},
		{name: "refused genesis in final EVS getter", when: inFinalEvsGetter, reason: stopped, transition: refuseGenesis},
		{name: "closed client in final EVS getter", when: inFinalEvsGetter, reason: stopped, transition: closeClient},
		{name: "new signed policy in final EVS getter", when: inFinalEvsGetter, wantErr: ErrDisclosureChanged,
			transition: func(t *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
				world.offerPolicy(t, 4, 2)
			}},
		{name: "policy expires in final EVS getter", when: inFinalEvsGetter, wantErr: ErrComputePolicyNotCurrent,
			transition: func(_ *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
				world.attest.clock.Set(world.policy.Newest().NotAfter().Add(time.Second))
			}},
		{name: "removed component in final EVS getter", when: inFinalEvsGetter, reason: ": the vault's client was replaced",
			transition: func(t *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
				if !world.core.leg.(*sidecarConnectLeg).removeComponent(evsComponentName) {
					t.Error("the fixture had no EVS component to remove")
				}
			}},
		{name: "reinstalled authority", when: inVault,
			transition: func(_ *testing.T, world *testSafetyApprovalWorld, follower *SidecarConfigFollower) {
				world.core.InstallAuthority(follower.Client().Authority())
			}},
		{name: "another EVS config source", reason: ": the vault's client judges by another config or identity", transition: func(_ *testing.T, world *testSafetyApprovalWorld, _ *SidecarConfigFollower) {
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
		if response.Error == nil || response.Error.Message != wantErr.Error()+current.reason || len(response.Result) != 0 {
			t.Errorf("%s: wanted %v, obtained %s, %v", current.name, wantErr, response.Result, response.Error)
		}
		wantRead := current.when != beforeVault
		if reached := 0 < world.vault.reads; reached != wantRead {
			t.Errorf("%s: vault read was %t, want %t", current.name, reached, wantRead)
		}
		if wantErr == ErrDisclosureChanged {
			response := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, `{}`, false)
			const want = `{"mode":"ask","disclosure_version":2,"acknowledged":false,"network_allows":true,"summary":"An automatic decision can be wrong."}`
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

// Dispatches one approvals.mode request.
func testDaemonApprovalModeCall(t *testing.T, daemon *Daemon, mode string, params string, confirmed bool) *daemonRpcResponse {
	t.Helper()
	line, err := json.Marshal(&daemonRpcRequest{
		JsonRpc: "2.0", Id: json.RawMessage("2"), Method: DaemonMethodApprovalsMode,
		Params: json.RawMessage(params), UrConfirmed: confirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dispatchTest(daemon, mode, string(line))
}

// approvals.mode writes the person's one switch through the daemon's own follower and EVS client only on a confirmed
// control call whose caller runs under no harness process, refusing everything else before the vault sees anything, and
// answers the settings as they then read; the next settings read and the next decision's modes read the switch.
func TestDaemonApprovalModeWritesOnConfirmedControl(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1,"compute":{"disclosures":{"approvals:auto":1}}}`)
	server := newEvsTestPushServer(t, world.vault)
	server.know(MemberHarnessConfigPath)
	evs := world.core.EvsClient()
	evs.args.Gkm = newEvsTestWriteGkm()
	evs.args.Sign = world.core.Sign
	evs.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: server})

	var underHarness atomic.Bool
	method := daemonSafetyApprovalModeMethod(func(context.Context, *DaemonCall) bool { return underHarness.Load() })
	if public := DaemonSafetyApprovalModeMethod(); !public.Network || !public.Confirm || public.Name != DaemonMethodApprovalsMode {
		t.Fatalf("the mode method has network %t and confirm %t", public.Network, public.Confirm)
	}
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	for _, registered := range []*DaemonMethod{method, DaemonSafetyApprovalSettingsMethod()} {
		if err := daemon.RegisterMethod(registered); err != nil {
			t.Fatal(err)
		}
	}
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	head, chain := world.vault.head()
	refused := func(name string, mode string, params string, confirmed bool) {
		t.Helper()
		response := testDaemonApprovalModeCall(t, daemon, mode, params, confirmed)
		if response.Error == nil || len(response.Result) != 0 {
			t.Fatalf("%s answered %s", name, response.Result)
		}
		if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain || len(server.postedStatements) != 0 {
			t.Fatalf("%s reached the vault", name)
		}
	}
	for _, mode := range []string{DaemonModeHook, DaemonModeMcp} {
		refused("mode "+mode, mode, `{"mode":"ask"}`, true)
	}
	refused("an unconfirmed control call", DaemonModeControl, `{"mode":"ask"}`, false)
	for _, params := range []string{
		``, `{}`, `{"mode":"sometimes"}`, `{"mode":null}`, `{"mode":"ask","mode":"auto"}`, `{"mode":"ask","kind":"tainted_send"}`,
		`{"Mode":"ask"}`, `{"network":3,"mode":"ask"}`, `[]`, `null`,
	} {
		refused("params "+params, DaemonModeControl, params, true)
	}
	underHarness.Store(true)
	refused("a harness-descended caller", DaemonModeControl, `{"mode":"ask"}`, true)
	underHarness.Store(false)

	response := testDaemonApprovalModeCall(t, daemon, DaemonModeControl, `{"mode":"ask"}`, true)
	if response.Error != nil || string(response.Result) != `{"mode":"ask","disclosure_version":1,"acknowledged":true,"network_allows":true,"summary":"An automatic decision can be wrong."}` {
		t.Fatalf("the confirmed write answered %s, %v", response.Result, response.Error)
	}
	if len(server.postedStatements) != 1 {
		t.Fatalf("the confirmed write pushed %d statements", len(server.postedStatements))
	}
	statement, err := ParseEvsStatement(server.postedStatements[0])
	if err != nil {
		t.Fatal(err)
	}
	identity := world.core.Identity()
	if err := statement.Verify(identity.IdentityPublicKey); err != nil ||
		!bytes.Equal(statement.Push.GetSignerSidecarId(), identity.SidecarId.Bytes()) ||
		!bytes.Equal(statement.Push.GetRepoId(), world.vault.repoId.Bytes()) {
		t.Fatalf("the push did not bind the daemon's device and the member's vault: %v", err)
	}
	read := testDaemonApprovalSettingsCall(t, daemon, DaemonModeControl, `{}`, false)
	if read.Error != nil || string(read.Result) != `{"mode":"ask","disclosure_version":1,"acknowledged":true,"network_allows":true,"summary":"An automatic decision can be wrong."}` {
		t.Fatalf("the next read answered %s, %v", read.Result, read.Error)
	}
	modes, err := NewSafetyModes(world.core.safetyApprovalSettingsHere, nil)
	if err != nil {
		t.Fatal(err)
	}
	if auto, acknowledged, err := modes.Mode(t.Context(), world.config.owner.memberId, SidecarActionTaintedSend); err != nil || auto || !acknowledged {
		t.Fatalf("the daemon's modes read %t, %t, %v", auto, acknowledged, err)
	}
	if response := testDaemonApprovalModeCall(t, daemon, DaemonModeControl, `{"network":"","mode":"ask"}`, true); response.Error != nil {
		t.Fatalf("the unchanged switch answered %v", response.Error)
	}
	if len(server.postedStatements) != 1 {
		t.Fatal("writing the stored switch again pushed")
	}
	response = testDaemonApprovalModeCall(t, daemon, DaemonModeControl, `{"mode":"auto"}`, true)
	if response.Error != nil || string(response.Result) != `{"mode":"auto","disclosure_version":1,"acknowledged":true,"network_allows":true,"summary":"An automatic decision can be wrong."}` {
		t.Fatalf("switching back answered %s, %v", response.Result, response.Error)
	}
	if auto, _, err := modes.Mode(t.Context(), world.config.owner.memberId, SidecarActionTaintedSend); err != nil || !auto {
		t.Fatalf("the daemon's modes after auto read %t, %v", auto, err)
	}
}

// The stock method reads a caller the daemon cannot name as one under a harness process, the closed direction: the
// dispatch refuses its confirmation, and the handler asks again.
func TestDaemonApprovalModeRefusesUnnamedCaller(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	if err := daemon.RegisterMethod(DaemonSafetyApprovalModeMethod()); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	head, chain := world.vault.head()
	response := dispatchTestFrom(daemon, DaemonModeControl, `{"jsonrpc":"2.0","id":1,"method":"`+DaemonMethodApprovalsMode+`","params":{"mode":"ask"},"ur_confirmed":true}`, 0)
	if response.Error == nil || response.Error.Message != ErrDaemonMethodPersonOnly.Error() {
		t.Fatalf("an unnamed caller answered %s, %v", response.Result, response.Error)
	}
	reply, err := DaemonSafetyApprovalModeMethod().Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: json.RawMessage(`{"mode":"ask"}`),
		Network: world.config.networkId.String(), NetworkId: world.config.networkId, Sidecar: world.core, Confirmed: true})
	if !errors.Is(err, errDaemonApprovalsModeUnderHarness) {
		t.Fatalf("the handler answered an unnamed caller %+v, %v", reply, err)
	}
	if nextHead, nextChain := world.vault.head(); nextHead != head || nextChain != chain || world.vault.reads != 0 {
		t.Fatal("an unnamed caller's write reached the vault")
	}
}

// approvals.history answers control alone with strict params, and reads through the Sidecar's safety component, which
// this world does not construct, so the read says so rather than answering an empty history.
func TestDaemonApprovalHistoryReadsFromControl(t *testing.T) {
	registerTestConfigAclCompiler(t)
	world, _ := newTestDaemonApprovalSettingsWorld(t, `{"version":1}`)
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	method := DaemonSafetyApprovalHistoryMethod()
	if !method.Network || method.Confirm || method.Name != DaemonMethodApprovalsHistory {
		t.Fatalf("the history method has network %t and confirm %t", method.Network, method.Confirm)
	}
	if err := daemon.RegisterMethod(method); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(world.config.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	call := func(mode string, params string) *daemonRpcResponse {
		line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("3"), Method: DaemonMethodApprovalsHistory, Params: json.RawMessage(params)})
		if err != nil {
			t.Fatal(err)
		}
		return dispatchTest(daemon, mode, string(line))
	}
	for _, mode := range []string{DaemonModeHook, DaemonModeMcp} {
		if response := call(mode, `{}`); response.Error == nil || !strings.Contains(response.Error.Message, "control session") {
			t.Fatalf("mode %s answered %s, %v", mode, response.Result, response.Error)
		}
	}
	for _, params := range []string{`{"since_ms":-1}`, `{"limit":3}`, `{"since_ms":"today"}`, `[]`} {
		if response := call(DaemonModeControl, params); response.Error == nil || !strings.Contains(response.Error.Message, "optional network") {
			t.Fatalf("params %s answered %s, %v", params, response.Result, response.Error)
		}
	}
	for _, params := range []string{``, `{}`, `{"network":"","since_ms":5}`} {
		response := call(DaemonModeControl, params)
		if response.Error == nil || !strings.Contains(response.Error.Message, ErrComputeComponentUnavailable.Error()) {
			t.Fatalf("params %q answered %s, %v", params, response.Result, response.Error)
		}
	}
}
