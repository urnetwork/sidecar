//go:build !ios_extension && !sidecar_http

package sidecar

// The compute tools in the Harness (BAL-M12-20) over a compute client on a scripted api: compute_balance answers the
// agent's budget and whether the network can pay, never the network's balance; compute_spend answers only on the
// person's consented device, a name no signed source vouches for between the untrusted-data markers, tainting
// nothing; compute_budget_raise files kind 21 for the call's own agent and reads its approved use; and the three
// register at §7.5's rows, compute_spend in the local profile alone, none on a host without BAL's sources.

import (
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A tools host over a compute client: whether it is the person's consented device, and CACL's view where set.
type testComputeToolHost struct {
	client *ComputeClient
	left   *ComputeBudgetLeft
	// its server raises no budget
	refusesRaises bool
}

func (self *testComputeToolHost) computeBudgetRaisesTaken() bool {
	return !self.refusesRaises
}

func (self *testComputeToolHost) ComputeClient() (*ComputeClient, error) {
	if self.client == nil {
		return nil, ErrComputeClientClosed
	}
	return self.client, nil
}

func (self *testComputeToolHost) ComputeConsentedDevice() (bool, error) {
	return false, nil
}

func (self *testComputeToolHost) ComputeBudgetLeft(ctx context.Context, agentId Id) (*ComputeBudgetLeft, error) {
	return self.left, nil
}

// A compute client whose balance route answers state with large, distinct figures.
func newTestComputeToolHost(t *testing.T, state ComputeAccountState) *testComputeToolHost {
	t.Helper()
	transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			return http.StatusOK, fmt.Sprintf(`{"available_nano_usd":987654321098,"held_nano_usd":123456789,"balance_nano_usd":987777777777,`+
				`"promo_nano_usd":0,"state":%q,"version":7,"may_buy":true,"sales_open":true,"update_time_ms":1795000000000}`, state)
		},
	})
	host := newTestComputeHost(t, transport)
	return &testComputeToolHost{client: newTestComputeClient(t, host, nil)}
}

func testComputeToolSpendBody(t *testing.T) string {
	t.Helper()
	days := make([]*ComputeSpendFigures, 30)
	for index := range days {
		days[index] = &ComputeSpendFigures{}
	}
	days[0] = &ComputeSpendFigures{AmountNanoUsd: 1_000_000_000, Count: 1}
	days[29] = &ComputeSpendFigures{AmountNanoUsd: 2_000_000_000, Count: 1}
	total := &ComputeSpendFigures{AmountNanoUsd: 7_250_000_000, RefundedNanoUsd: 250_000_000, Count: 9}
	catalogId := "engy-llama-5-70b-direct-medium"
	line := &ComputeSpendLine{
		Kind: ComputeChargeKindInference, Total: total, Days: days,
		Rows: []*ComputeSpendRow{{CatalogId: &catalogId, Total: total, Days: days}},
	}
	return testRecentComputeSpendBody(t, ComputeSpendByModel, len(days), line)
}

// Like the hosted MCP network, this host embeds the actual owning Sidecar.
type testConsentedComputeToolHost struct {
	*Sidecar
	client       *ComputeClient
	beforeClient func()
	consent      func() (bool, error)
}

func (self *testConsentedComputeToolHost) ComputeClient() (*ComputeClient, error) {
	if self.beforeClient != nil {
		self.beforeClient()
	}
	return self.client, nil
}

func (self *testConsentedComputeToolHost) ComputeConsentedDevice() (bool, error) {
	if self.consent != nil {
		return self.consent()
	}
	return self.Sidecar.ComputeConsentedDevice()
}

type testComputeToolConsentWorld struct {
	host   *testConsentedComputeToolHost
	config *ConfigClient
	revoke func()
	bind   func(int64, bool)
}

func newTestComputeToolConsentWorld(t *testing.T, transport *scriptedApiTransport, sources *ComputeLabelSources) *testComputeToolConsentWorld {
	t.Helper()
	return newTestComputeToolDeviceWorld(t, transport, sources, func(net *testConfigNet) testConfigDevice {
		_, device := net.consentedMember("compute spender")
		return device
	})
}

// The same on the device that admit puts in the network's config.
func newTestComputeToolDeviceWorld(t *testing.T, transport *scriptedApiTransport, sources *ComputeLabelSources, admit func(net *testConfigNet) testConfigDevice) *testComputeToolConsentWorld {
	t.Helper()
	world := newTestConfigClientWorld(t)
	device := admit(world.net)
	world.publish()
	config := world.client(nil)
	world.caughtUp(config)
	networkId := world.net.networkId
	instance, secrets := newIdentityTestSecrets(t, networkId)
	core := newSidecarBase(nil, cheapKeychainSettings())
	core.ctx, core.instance, core.networkId = t.Context(), instance, &networkId
	core.sidecarApi = newTestSidecarApi(t, transport)
	core.authorities.authority = config.Authority()
	connectId := NewId()
	bind := func(generation int64, publish bool) {
		core.enrollLock.Lock()
		defer core.enrollLock.Unlock()
		// This fixture signs the same identity into each generation, with real fresh ClientKeys.
		clientKeySeed, err := newSidecarKeySeed(cryptorand.Reader, "test compute spend client", ed25519.SeedSize)
		if err != nil {
			t.Fatal(err)
		}
		keys := &sidecarIdentityKeys{identitySeed: device.key.Seed(), clientKeySeed: clientKeySeed}
		defer keys.erase()
		binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
			NetworkId: networkId, SidecarId: device.sidecarId, ClientId: NewId(), Generation: generation, IssuedAt: testApiNow,
		}, keys.identitySeed, keys.clientKeySeed)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := persistSidecarIdentity(secrets, keys, binding)
		if err != nil {
			t.Fatal(err)
		}
		if !publish {
			return
		}
		if err := instance.RecordNetwork(SidecarNetworkRecord{
			NetworkId: networkId, SidecarId: device.sidecarId, ClientId: identity.ClientId, Generation: generation,
			ConnectInstanceId: connectId,
		}); err != nil {
			t.Fatal(err)
		}
		generationCtx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		core.setIdentity(secrets, identity)
		core.stateLock.Lock()
		previous := core.generation
		core.generation = &sidecarGeneration{identity: identity, generation: generation, ctx: generationCtx, cancel: cancel}
		core.stateLock.Unlock()
		core.sidecarApi.SetByJwt(testRecentComputeToken(identity))
		if previous != nil {
			previous.cancel()
		}
	}
	bind(1, true)
	revoke := func() {
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
			world.net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		world.publish()
		if err := config.CatchUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.caughtUp(config)
	}
	client := newTestComputeClient(t, core, sources)
	return &testComputeToolConsentWorld{
		host: &testConsentedComputeToolHost{Sidecar: core, client: client}, config: config, revoke: revoke, bind: bind,
	}
}

func TestComputeSpendToolDiscardsARevokedScope(t *testing.T) {
	for _, phase := range []string{"before legacy retry", "while naming", "after preparing the response"} {
		for _, authority := range []string{"signed consent", "host veto"} {
			func() {
				defer nameTestCase(t, phase+"/"+authority)()
				var withdraw func()
				answer := testComputeToolSpendBody(t)
				transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
					computeSpendRoute: func(request *http.Request, body []byte) (int, string) {
						if phase == "before legacy retry" && request.URL.Query().Has("days") {
							withdraw()
							return http.StatusBadRequest, testComputeSpendLegacyRefusal
						}
						return http.StatusOK, answer
					},
				})
				world := newTestComputeToolConsentWorld(t, transport, &ComputeLabelSources{
					Members: func(context.Context) (map[Id]string, error) {
						if phase == "while naming" {
							withdraw()
						}
						return nil, nil
					},
				})
				hostAllows := true
				world.host.consent = func() (bool, error) { return hostAllows, nil }
				withdraw = world.revoke
				if authority == "host veto" {
					withdraw = func() { hostAllows = false }
				}
				core := world.host.Sidecar
				current := core.runningGeneration()
				installed := core.authority()
				verified := world.config.State()
				_, epoch := core.sidecarApi.currentBearer()
				tools := NewComputeTools(world.host)
				switch phase {
				case "while naming":
					tool := &computeHarnessTool{tools: tools, name: HarnessToolComputeSpend}
					call := &HarnessCall{agentId: NewId(), profile: HarnessProfileLocal}
					result, err := tool.Execute(harnessCallContext(t.Context(), call), "call", []byte(`{"by":"model"}`), nil)
					if result != nil || err != ErrComputeSpendNotConsentedDevice {
						t.Fatalf("the Harness kept a revoked result: %v", err)
					}
				case "after preparing the response":
					view, check, err := tools.SpendViewWithReleaseCheck(t.Context(), ComputeSpendByModel)
					if err != nil || view == nil || check == nil {
						t.Fatalf("the consented scope could not stage its result: %v", err)
					}
					if err := check(); err != nil {
						t.Fatalf("the original caller remained live after the read: %v", err)
					}
					withdraw()
					if err := check(); err != ErrComputeSpendNotConsentedDevice {
						t.Fatalf("the shaped result's scope did not expire: %v", err)
					}
				default:
					view, err := tools.SpendView(t.Context(), ComputeSpendByModel)
					if view != nil || err != ErrComputeSpendNotConsentedDevice {
						t.Fatalf("the legacy read kept a revoked scope: %v", err)
					}
				}
				_, epochAfter := core.sidecarApi.currentBearer()
				if transport.requestCount() != 1 || core.authority() != installed ||
					core.runningGeneration() != current || current.ctx.Err() != nil || epochAfter != epoch {
					t.Fatal("the fixture must withdraw consent on the same live credential")
				}
				if changed := world.config.State() != verified; changed != (authority == "signed consent") {
					t.Fatal("only the signed revocation should advance the verified state")
				}
			}()
		}
	}
}

func TestComputeSpendToolDoesNotBorrowLaterCredential(t *testing.T) {
	for _, phase := range []string{"host consent", "client lookup"} {
		func() {
			defer nameTestCase(t, phase)()
			transport := answerWith(http.StatusOK, testComputeToolSpendBody(t))
			world := newTestComputeToolConsentWorld(t, transport, nil)
			before := world.host.Sidecar.Identity()
			if phase == "host consent" {
				world.host.consent = func() (bool, error) {
					world.host.consent = nil
					world.bind(2, true)
					return true, nil
				}
			} else {
				world.host.beforeClient = func() {
					world.host.beforeClient = nil
					world.bind(2, true)
				}
			}
			tools := NewComputeTools(world.host)
			if view, err := tools.SpendView(t.Context(), ComputeSpendByModel); view != nil || err != ErrComputeSpendNotConsentedDevice ||
				transport.requestCount() != 0 {
				t.Fatalf("the preflight borrowed the later credential: %v", err)
			}
			current := world.host.Sidecar.Identity()
			if current.Generation != before.Generation+1 || current.ClientId == before.ClientId {
				t.Fatal("the fixture did not change the binding")
			}
			view, err := tools.SpendView(t.Context(), ComputeSpendByModel)
			if err != nil || view == nil || !slices.Equal(view.Days, testRecentComputeSpendWindow(30)) {
				t.Fatalf("a fresh read under the later credential: %v", err)
			}
			request, _ := transport.onlyRequest(t)
			if request.Header.Get("Authorization") != "Bearer "+testRecentComputeToken(current) {
				t.Fatal("the fresh read used another credential")
			}
		}()
	}
}

func TestComputeSpendToolRechecksHostAfterBindingWait(t *testing.T) {
	for _, boundary := range []string{"transport admission", "shaped response release"} {
		func() {
			defer nameTestCase(t, boundary)()
			ctx, cancel := context.WithTimeout(t.Context(), testScaled(10*time.Second))
			defer cancel()
			transport := answerWith(http.StatusOK, testComputeToolSpendBody(t))
			world := newTestComputeToolConsentWorld(t, transport, nil)
			tools := NewComputeTools(world.host)
			run := func() error {
				view, err := tools.SpendView(ctx, ComputeSpendByModel)
				if view != nil {
					return errors.New("the denied read returned a view")
				}
				return err
			}
			wantRequests := 0
			if boundary == "shaped response release" {
				view, check, err := tools.SpendViewWithReleaseCheck(ctx, ComputeSpendByModel)
				if err != nil || view == nil || check == nil {
					t.Fatalf("could not stage the consented result: %v", err)
				}
				run, wantRequests = check, 1
			}
			var allowed atomic.Bool
			allowed.Store(true)
			world.host.consent = func() (bool, error) { return allowed.Load(), nil }
			instance := world.host.Sidecar.instance
			instance.stateLock.Lock()
			unlock := sync.OnceFunc(instance.stateLock.Unlock)
			// The occupied gate proves the call reached the committed network record read while
			// the credential and the signed projection both remain live.
			var readers sync.WaitGroup
			readers.Add(1)
			defer func() {
				unlock()
				cancel()
				readers.Wait()
			}()
			result := make(chan error, 1)
			go func() {
				defer readers.Done()
				result <- run()
			}()
			for len(world.host.client.spendScopeGate) == 0 {
				select {
				case err := <-result:
					t.Fatalf("the read finished before reaching the binding check: %v", err)
				case <-ctx.Done():
					t.Fatal("the read did not reach the binding check")
				default:
				}
				// the read takes the gate on its own goroutine; let it
				runtime.Gosched()
			}
			allowed.Store(false)
			unlock()
			select {
			case err := <-result:
				if err != ErrComputeSpendNotConsentedDevice || transport.requestCount() != wantRequests {
					t.Fatalf("the old veto sample admitted the Spend request or result: %v, requests %d", err, transport.requestCount())
				}
			case <-ctx.Done():
				t.Fatal("the read did not observe the withdrawn host consent")
			}
		}()
	}
}

// Other work of the device holds one of its state locks for a moment as the read checks its scope, as many agents at
// work do. The read waits for it, and neither its request nor its result is refused for that (HSTR-17).
func TestComputeSpendToolWaitsOutOtherWork(t *testing.T) {
	world := newTestComputeToolConsentWorld(t, answerWith(http.StatusOK, testComputeToolSpendBody(t)), nil)
	core := world.host.Sidecar
	for name, lock := range map[string]*sync.Mutex{
		"the client's":     &world.host.client.stateLock,
		"the device's":     &core.stateLock,
		"the instance's":   &core.instance.stateLock,
		"the api's":        &core.sidecarApi.stateLock,
		"the authorities'": &core.authorities.stateLock,
	} {
		func() {
			defer nameTestCase(t, name)()
			asked := 0
			world.host.consent = func() (bool, error) {
				// the read asks before it takes its scope, then just before each check, and again after one it made in vain
				if asked++; asked%2 == 0 {
					lock.Lock()
					go func() {
						defer lock.Unlock()
						for t.Context().Err() == nil && !testParkedAt("sync.Mutex.Lock", "sidecar.recordLockContext.func1") {
							runtime.Gosched()
						}
					}()
				}
				return true, nil
			}
			if view, err := NewComputeTools(world.host).SpendView(t.Context(), ComputeSpendByModel); err != nil || view == nil {
				t.Fatalf("the read crossed other work and answered %+v, %v", view, err)
			}
			if asked < 2 {
				t.Fatalf("the host was asked %d times", asked)
			}
		}()
	}
}

func TestComputeSpendToolPinsTheBindingThroughHostConsent(t *testing.T) {
	for _, changed := range []string{"committed binding", "signed consent"} {
		func() {
			defer nameTestCase(t, changed)()
			transport := answerWith(http.StatusOK, testComputeToolSpendBody(t))
			world := newTestComputeToolConsentWorld(t, transport, nil)
			tools := NewComputeTools(world.host)
			view, check, err := tools.SpendViewWithReleaseCheck(t.Context(), ComputeSpendByModel)
			if err != nil || view == nil || check == nil {
				t.Fatalf("could not stage the consented result: %v", err)
			}
			core := world.host.Sidecar
			generation := core.runningGeneration()
			config := world.config.State()
			_, epoch := core.sidecarApi.currentBearer()
			world.host.consent = func() (bool, error) {
				if len(world.host.client.spendScopeGate) != 0 || !core.enrollLock.TryLock() {
					t.Fatal("the host consent callback must run outside both internal locks")
				}
				core.enrollLock.Unlock()
				if changed == "committed binding" {
					world.bind(generation.generation+1, false)
				} else {
					world.revoke()
				}
				return true, nil
			}
			wantErr, wantBound, changedConfig := errComputeSpendScope, generation.generation+1, false
			if changed == "signed consent" {
				wantErr, wantBound, changedConfig = ErrComputeSpendNotConsentedDevice, generation.generation, true
			}
			if err := check(); err != wantErr {
				t.Fatalf("the callback changed the scope and the old reply was retained: %v", err)
			}
			_, currentEpoch := core.sidecarApi.currentBearer()
			if core.BoundGeneration() != wantBound || (world.config.State() != config) != changedConfig ||
				core.runningGeneration() != generation || generation.ctx.Err() != nil || epoch != currentEpoch || transport.requestCount() != 1 {
				t.Fatal("only the committed binding or signed consent should change while the original credential is still running")
			}
		}()
	}
}

type testSpendConfigRefusalLog struct {
	Logger
	onRefusal func()
}

func (self *testSpendConfigRefusalLog) Errorf(format string, args ...any) {
	if self.onRefusal != nil && strings.HasPrefix(format, "[config]the network's log is refused,") {
		self.onRefusal()
	}
	self.Logger.Errorf(format, args...)
}

func TestComputeSpendToolDiscardsRetiredConfigAuthority(t *testing.T) {
	for _, retirement := range []string{"managed fork alarm", "managed follower refused", "managed follower closed", "standalone client closed"} {
		func() {
			defer nameTestCase(t, retirement)()
			transport := answerWith(http.StatusOK, testComputeToolSpendBody(t))
			world := newTestComputeToolConsentWorld(t, transport, nil)
			world.host.consent = func() (bool, error) { return true, nil }
			core := world.host.Sidecar
			var follower *SidecarConfigFollower
			var refusalLog *testSpendConfigRefusalLog
			var remove func()
			if retirement != "standalone client closed" {
				ctx, cancel := context.WithCancel(t.Context())
				refusalLog = &testSpendConfigRefusalLog{Logger: NewNoopLogger()}
				acl, err := world.config.State().Acl()
				if err != nil {
					t.Fatal(err)
				}
				engine := NewAclEngine(core.Identity().SidecarId, nil, nil, nil)
				if err := engine.Install(acl, nil); err != nil {
					t.Fatal(err)
				}
				// This manual follower needs the authority and its removal. Notifying entry listeners also
				// starts a storage join whose reads can contend with the spend publication check.
				remove = core.setAuthority(world.config.Authority())
				join := core.storageJoin()
				join.stateLock.Lock()
				started := join.started
				join.stateLock.Unlock()
				if started {
					t.Fatal("the manual spend fixture started the storage join worker")
				}
				follower = &SidecarConfigFollower{
					sidecar: core,
					ctx:     ctx, cancel: cancel, state: NewMonitorValue(SidecarConfigFollowerStanding),
					client: world.config, aclEngine: engine, removeAuthority: remove, log: refusalLog,
				}
				core.configFollower.Store(follower)
				t.Cleanup(follower.Close)
			}
			tools := NewComputeTools(world.host)
			view, check, err := tools.SpendViewWithReleaseCheck(t.Context(), ComputeSpendByModel)
			if err != nil || view == nil || check == nil {
				t.Fatalf("standing verified authority did not prepare a response: %v", err)
			}
			if err := check(); err != nil {
				t.Fatalf("standing verified authority did not release a response: %v", err)
			}
			installed, verified, generation := core.authority(), world.config.State(), core.runningGeneration()
			_, epoch := core.sidecarApi.currentBearer()
			observed := 0
			observe := func() {
				observed += 1
				_, currentEpoch := core.sidecarApi.currentBearer()
				if core.authority() != installed || world.config.State() != verified || world.config.Fork() != nil ||
					core.runningGeneration() != generation || generation.ctx.Err() != nil || currentEpoch != epoch {
					t.Error("the fixture must hold the permission's cached state, installed authority and credential")
				}
				if closed := world.config.ctx.Err() != nil; closed != (follower == nil) {
					t.Error("managed retirement should be observed before canceling its config client")
				}
				if err := check(); err != ErrComputeSpendNotConsentedDevice {
					t.Errorf("the retired authority released a staged result: %v", err)
				}
				if view, err := tools.SpendView(t.Context(), ComputeSpendByModel); view != nil || err != ErrComputeSpendNotConsentedDevice {
					t.Errorf("the retired authority admitted a fresh result: %v", err)
				}
			}
			switch retirement {
			case "managed fork alarm":
				removeEvent := core.AddEventCallback(func(event SidecarEvent) {
					if event.Kind == SidecarEventHeadAlarm && event.HeadAlarm == SidecarHeadAlarmFork {
						if follower.Status().State != SidecarConfigFollowerStanding {
							t.Error("the fork alarm should reach subscribers before Standing has been withdrawn")
						}
						observe()
					}
				})
				defer removeEvent()
				anchored := world.config.args.GenesisChain
				served := anchored
				served[0] ^= 1
				follower.refuseGenesis(anchored, served)
			case "managed follower refused":
				refusalLog.onRefusal = observe
				follower.refuse(errors.New("test follower refusal"))
			case "managed follower closed":
				follower.removeAuthority = func() {
					observe()
					remove()
				}
				follower.Close()
			default:
				world.config.Close()
				observe()
			}
			if observed != 1 || transport.requestCount() != 1 {
				t.Fatal("one authorized read and one observed retirement must precede refusal")
			}
		}()
	}
}

// compute_balance says whether the network can pay and the agent's budget, its caps from the Harness's spec and what
// is left where CACL's view tells, and holds no figure of the network's balance, holds or auto-renew.
func TestComputeBalanceToolHidesTheNetworksBalance(t *testing.T) {
	ctx := context.Background()
	for _, state := range []ComputeAccountState{ComputeAccountStateActive, ComputeAccountStateLow, ComputeAccountStateGrace, ComputeAccountStateSuspended} {
		tools := NewComputeTools(newTestComputeToolHost(t, state))
		answer, err := tools.BalanceAnswer(ctx, NewId(), &HarnessBudget{DayNanoUsd: 5_000_000_000, MonthNanoUsd: 50_000_000_000})
		if err != nil {
			t.Fatal(err)
		}
		if answer.State != state || answer.CanPay != state.CanPay() || answer.LeftKnown || answer.Budget.Day == nil ||
			*answer.Budget.Day.CapNanoUsd != 5_000_000_000 || answer.Budget.Day.LeftNanoUsd != nil || answer.Budget.Run != nil {
			t.Errorf("state %s answers %+v", state, answer)
		}
		encoded, _ := json.Marshal(answer)
		for _, figure := range []string{"987654321098", "123456789", "987777777777", "9,876", "9876", "1234", "available", "held", "auto_renew"} {
			if strings.Contains(string(encoded), figure) || strings.Contains(answer.ModelText(), figure) {
				t.Errorf("state %s's answer shows %q: %s | %s", state, figure, encoded, answer.ModelText())
			}
		}
	}
	host := newTestComputeToolHost(t, ComputeAccountStateActive)
	left, capNanoUsd := int64(1_500_000_000), int64(5_000_000_000)
	host.left = &ComputeBudgetLeft{Day: &ComputeBudgetPeriodLeft{CapNanoUsd: &capNanoUsd, LeftNanoUsd: &left}}
	answer, err := NewComputeTools(host).BalanceAnswer(ctx, NewId(), nil)
	if err != nil || !answer.LeftKnown || *answer.Budget.Day.LeftNanoUsd != left || !strings.Contains(answer.ModelText(), "$1.50 left") {
		t.Fatalf("with CACL's view: %+v %v", answer, err)
	}
	testHarnessAnswer(HarnessToolComputeBalance, &HarnessToolResult{Text: answer.ModelText()})
	testHarnessAnswerData(t, HarnessToolComputeBalance, answer)
}

// Where the server refuses every raise, an agent isn't offered to ask for one, and is told who changes its budget. What it
// may read stays.
func TestComputeBudgetRaiseIsNotOfferedWhereEveryOneIsRefused(t *testing.T) {
	ctx := t.Context()
	for _, refuses := range []bool{false, true} {
		host := newTestComputeToolHost(t, ComputeAccountStateActive)
		host.refusesRaises = refuses
		tools := NewComputeTools(host)
		for _, name := range []string{HarnessToolComputeBalance, HarnessToolComputeSpend, HarnessToolComputeBudgetRaise} {
			offered := (&computeHarnessTool{tools: tools, name: name}).Available(ctx)
			if offered == (refuses && name == HarnessToolComputeBudgetRaise) {
				t.Errorf("%s where raises are refused %t: offered %t", name, refuses, offered)
			}
		}
		answer, err := tools.BalanceAnswer(ctx, NewId(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if answer.PersonOnly != refuses || strings.Contains(answer.ModelText(), computeBudgetPersonOnlyText) != refuses {
			t.Errorf("an agent where raises are refused %t reads %q", refuses, answer.ModelText())
		}
	}
	if !computeHostTakesBudgetRaises(struct{}{}) {
		t.Error("a host that can't say hides the raise")
	}
}

// compute_spend answers only on the person's consented device, which the host says, before any route is asked: a
// tagged sidecar's, an enclave's, an ephemeral one's, a Delegation-admitted one's, a revoked or parked one's and one
// the ACL does not consent are none.
func TestComputeSpendToolOnlyOnTheConsentedDevice(t *testing.T) {
	member := NewId()
	device := func(change func(row *bridge.SidecarRow)) *bridge.SidecarRow {
		row := &bridge.SidecarRow{SidecarId: NewId().Bytes(), MemberId: member.Bytes()}
		if change != nil {
			change(row)
		}
		return row
	}
	if !computeConsentedDeviceRow(device(nil), true) {
		t.Error("the person's consented device is refused")
	}
	for _, c := range []struct {
		label     string
		row       *bridge.SidecarRow
		consented bool
	}{
		{label: "no row", row: nil, consented: true},
		{label: "unconsented", row: device(nil), consented: false},
		{label: "tagged", row: device(func(row *bridge.SidecarRow) { row.MemberId, row.TagIds = nil, [][]byte{NewId().Bytes()} }), consented: true},
		{label: "an enclave", row: device(func(row *bridge.SidecarRow) {
			row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
		}), consented: true},
		{label: "ephemeral", row: device(func(row *bridge.SidecarRow) { row.Ephemeral = true }), consented: true},
		{label: "Delegation-admitted", row: device(func(row *bridge.SidecarRow) { row.DelegationId = NewId().Bytes() }), consented: true},
		{label: "revoked", row: device(func(row *bridge.SidecarRow) { row.RevokedAt = 9 }), consented: true},
		{label: "parked", row: device(func(row *bridge.SidecarRow) { row.ParkedAt = 9 }), consented: true},
	} {
		if computeConsentedDeviceRow(c.row, c.consented) {
			t.Errorf("%s is taken for the consented device", c.label)
		}
	}

	ctx := context.Background()
	transport := answerWith(http.StatusOK, testComputeToolSpendBody(t))
	world := newTestComputeToolConsentWorld(t, transport, nil)
	tools := NewComputeTools(world.host)
	for _, veto := range []struct {
		name      string
		consented bool
		err       error
	}{
		{name: "host refuses consent"},
		{name: "host consent lookup fails", consented: true, err: errors.New("host consent unavailable")},
	} {
		func() {
			defer nameTestCase(t, veto.name)()
			world.host.consent = func() (bool, error) {
				return veto.consented, veto.err
			}
			world.host.beforeClient = func() {
				t.Fatal("the local host veto must run before lookup")
			}
			// the consented read after the loop runs with no veto installed
			defer func() {
				world.host.consent, world.host.beforeClient = nil, nil
			}()
			if view, err := tools.SpendView(t.Context(), ComputeSpendByModel); view != nil || err != ErrComputeSpendNotConsentedDevice ||
				transport.requestCount() != 0 {
				t.Fatalf("the host veto returned Spend data: %v", err)
			}
		}()
	}
	view, err := tools.SpendView(ctx, ComputeSpendByModel)
	if err != nil || view == nil || len(view.Lines) != 1 || !slices.Equal(view.Days, testRecentComputeSpendWindow(30)) {
		t.Fatalf("the consented device: %+v %v", view, err)
	}
	request, _ := transport.onlyRequest(t)
	if request.URL.RawQuery != "by=model&days=30" {
		t.Fatal("the consented tool did not request the hosted 30-day view")
	}
	unbound := NewComputeTools(struct{ ComputeToolHost }{ComputeToolHost: world.host})
	if view, err := unbound.SpendView(ctx, ComputeSpendByModel); view != nil || err != ErrComputeSpendNotConsentedDevice ||
		transport.requestCount() != 1 {
		t.Fatalf("an unbound affirmative host borrowed the available owner's consent: %v", err)
	}
	world.revoke()
	world.host.consent = func() (bool, error) { return true, nil }
	if view, err := tools.SpendView(ctx, ComputeSpendByModel); view != nil || err != ErrComputeSpendNotConsentedDevice ||
		transport.requestCount() != 1 {
		t.Fatalf("a revoked device reached Spend: %v", err)
	}
}

// A model's label no signed source vouches for reaches the model between the untrusted-data markers, written by the
// broker, and the tool's result taints nothing; the figures are to the cent, after their refunds.
func TestComputeSpendToolMarksUnsignedLabels(t *testing.T) {
	transport := answerWith(http.StatusOK, testComputeToolSpendBody(t))
	world := newTestComputeToolConsentWorld(t, transport, nil)
	tool := &computeHarnessTool{tools: NewComputeTools(world.host), name: HarnessToolComputeSpend}
	view, err := tool.tools.SpendView(context.Background(), ComputeSpendByModel)
	if err != nil {
		t.Fatal(err)
	}
	text := ComputeSpendViewModelText(view, nil)
	marked := ComputeUntrustedBegin + "\nengy-llama-5-70b-direct-medium\n" + ComputeUntrustedEnd + " (written by broker)"
	if !strings.Contains(text, marked) {
		t.Errorf("the unsigned model's label is not marked:\n%s", text)
	}
	if !strings.Contains(text, "$7.25 after $0.25 refunded") || !strings.Contains(text, "The last 30 days are UTC days") ||
		!strings.Contains(text, "last 30 days $3.00") || !strings.Contains(text, "Totals are since the first charge, on 2026-01-02.") {
		t.Errorf("the figures:\n%s", text)
	}
	call := &HarnessCall{agentId: NewId(), profile: HarnessProfileLocal}
	result, err := tool.Execute(harnessCallContext(context.Background(), call), "call-1", []byte(`{"by":"model"}`), nil)
	if err != nil || result.Trust != HarnessToolTrusted || !strings.Contains(result.Text, marked) ||
		!strings.Contains(result.Text, "last 30 days $3.00") {
		t.Errorf("the tool's result: %+v %v", result, err)
	}
	testHarnessAnswer(HarnessToolComputeSpend, result)
	if _, err := tool.Execute(harnessCallContext(context.Background(), call), "call-2", []byte(`{"by":"sidecar"}`), nil); err == nil {
		t.Error("a breakdown by sidecar answered")
	}
}

// compute_budget_raise files kind 21 for the call's own agent at the period and amount it asks, the reason as its
// summary, and reads what its approved use came to; its arguments are held to a period and a positive amount to the
// cent.
func TestComputeBudgetRaiseToolFilesKind21(t *testing.T) {
	registered := computeBudgetRaiseEffectSource
	t.Cleanup(func() {
		computeBudgetRaiseEffectSource = registered
	})
	computeBudgetRaiseEffectSource = func(client *ComputeClient, action *StoredCanonicalAction) SidecarEffect {
		return &testComputeEffect{}
	}
	host := newTestComputeToolHost(t, ComputeAccountStateActive)
	tool := &computeHarnessTool{tools: NewComputeTools(host), name: HarnessToolComputeBudgetRaise}
	if tool.Tier() != HarnessToolTierOutward || tool.Mode() != HarnessToolSequential {
		t.Errorf("tier %s, mode %s", tool.Tier(), tool.Mode())
	}
	agentId := NewId()
	call := &HarnessCall{agentId: agentId, profile: HarnessProfileLocal}
	request, err := tool.Outward(context.Background(), call, []byte(`{"period":"day","amount_usd":12.5,"reason":"the build needs two more runs"}`))
	if err != nil {
		t.Fatal(err)
	}
	budget := request.Action.Action.GetBudget()
	if request.Kind != SidecarActionComputeBudgetRaise || request.Effect == nil || request.Summary != "the build needs two more runs" ||
		!slices.Equal(budget.GetAgentId(), agentId.Bytes()) || budget.GetPeriod() != approvalComputeBudgetPeriodDay || budget.GetAmount() != 12_500_000_000 {
		t.Errorf("the request %+v, budget %+v", request, budget)
	}
	for _, bad := range []string{`{"period":"week","amount_usd":5}`, `{"period":"day","amount_usd":0}`, `{"period":"day","amount_usd":1.005}`,
		`{"period":"day"}`, `{"period":"day","amount_usd":5,"agent":"another"}`, ``} {
		if _, err := tool.Outward(context.Background(), call, []byte(bad)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
	reference, _ := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ComputeBudgetRaiseAnswer{
		ApprovalId: NewId().Bytes(), Period: approvalComputeBudgetPeriodDay, Amount: 12_500_000_000, ExpireMs: 1_795_651_200_000,
	})
	call.outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: reference}
	result, err := tool.Execute(harnessCallContext(context.Background(), call), "call-1", nil, nil)
	if err != nil || !strings.Contains(result.Text, "$12.50") || result.Trust != HarnessToolTrusted {
		t.Errorf("the approved raise: %+v %v", result, err)
	}
	testHarnessAnswer(HarnessToolComputeBudgetRaise, result)
	call.outcome = &SidecarOutcome{State: ApprovalOutcomeUncertain}
	if _, err := tool.Execute(harnessCallContext(context.Background(), call), "call-2", nil, nil); err == nil {
		t.Error("an uncertain raise answered as done")
	}
}

// The three register at §7.5's rows: compute_spend in the local profile alone, compute_budget_raise outward; none is
// built on a Harness whose host lacks BAL's sources; BAL's sources fill the failure choice's purchase rights and kind
// 21's builder.
func TestComputeToolsRegisterAtTheirRows(t *testing.T) {
	for _, c := range []struct {
		name     string
		profiles []HarnessProfile
	}{
		{name: HarnessToolComputeBalance, profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}},
		{name: HarnessToolComputeSpend, profiles: []HarnessProfile{HarnessProfileLocal}},
		{name: HarnessToolComputeBudgetRaise, profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}},
	} {
		spec, ok := harnessToolSpecs[c.name]
		if !ok || !spec.BuiltIn || !slices.Equal(spec.Profiles, c.profiles) {
			t.Errorf("%s registers %+v", c.name, spec)
			continue
		}
		if _, err := spec.New(&Harness{}); !errors.Is(err, ErrHarnessToolOff) {
			t.Errorf("%s on a host without BAL's sources: %v", c.name, err)
		}
		tool, err := spec.New(&Harness{purchases: &computeHarnessHost{}})
		if err != nil || tool.Name() != c.name || !json.Valid(tool.Schema()) || tool.Description() == "" {
			t.Errorf("%s on BAL's host: %v", c.name, err)
		}
	}
	registered := slices.ContainsFunc(harnessSourcesRegistrations, func(registration *harnessSourcesRegistration) bool {
		return registration.name == computeHarnessSourcesName
	})
	if !registered {
		t.Error("BAL's Harness sources are not registered")
	}
}
