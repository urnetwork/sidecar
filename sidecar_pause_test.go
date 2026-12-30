//go:build !ios_extension && !sidecar_http && !js

// The phone's app role ends the live client at its component boundary and returns to the same open enrollment.

package sidecar

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A host that supplies its app-role policy before the lifecycle starts.
type foregroundTestHost struct {
	*testSidecarHost
	policy SidecarForegroundSettings
}

// The test host's app role policy.
func (self *foregroundTestHost) SidecarForegroundSettings() SidecarForegroundSettings {
	return self.policy
}

// connect's message pool starts a goroutine at its first use, for good: started in a test's synctest bubble it would keep
// the bubble from ending, so it starts here, before any test.
func init() {
	connect.MessagePoolReturn(connect.MessagePoolGet(1))
}

// An enrolled sidecar on a fake platform and a clock advanced only by the test.
func openForegroundTestSidecar(t *testing.T, policy SidecarForegroundSettings, components ...SidecarComponent) (*Sidecar, *SidecarInstance, *testSidecarPlatform, *testConfigClock) {
	t.Helper()
	instance, enrollment := newTestEnrolledInstance(t)
	local, platform, clock := openForegroundTestInstance(t, instance, &enrollment.networkId, policy, components...)
	return local, instance, platform, clock
}

// Opens the supplied instance using a host with the selected foreground policy.
func openForegroundTestInstance(t *testing.T, instance *SidecarInstance, networkId *Id, policy SidecarForegroundSettings, components ...SidecarComponent) (*Sidecar, *testSidecarPlatform, *testConfigClock) {
	t.Helper()
	platform := newTestSidecarPlatform()
	platform.connected.Set(true)
	clock := newTestConfigClock()
	clock.now = time.Now()
	settings := testSidecarSettings(platform)
	settings.Clock = clock
	// No service answers, and nothing asks this computer's resolver for one: net keeps a channel from its first lookup,
	// and one made in a test's synctest bubble ends the process at the next lookup outside it.
	settings.Connect.ClientStrategySettings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no service answers in this test")
		},
	}
	host := &foregroundTestHost{testSidecarHost: &testSidecarHost{store: instance.Store(networkId)}, policy: policy}
	local, err := NewSidecar(t.Context(), host, components, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := local.CloseAndWait(ctx); err != nil {
			t.Errorf("closing the test app role: %v", err)
		}
	})
	return local, platform, clock
}

// The generation has released its client and token once the monitor reaches zero.
func awaitForegroundGenerationStopped(t *testing.T, local *Sidecar) {
	t.Helper()
	for {
		generation, changed := local.runningGenerationNumber.Get()
		if generation == 0 {
			return
		}
		testAwait(t, changed, "the foreground generation to stop")
	}
}

// A foreground pause lets the complete envelope finish, drops the next item, and resumes without unlock or re-pair.
func TestSidecarForegroundPauseDrainsItemAndResumesUnlocked(t *testing.T) {
	component := newTestComponent("foreground-test")
	local, instance, platform, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true}, component)
	first := platform.awaitOpened(t, 1)
	env := component.awaitAttached(t, 1)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	entered, release := make(chan struct{}), make(chan struct{})
	ended := make(chan error, 1)
	if !env.Enqueue(1, func(ctx context.Context) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
		ended <- ctx.Err()
	}) {
		t.Fatal("the first item was refused")
	}
	testAwait(t, entered, "the first item to start")
	next := make(chan struct{})
	if !env.Enqueue(1, func(context.Context) { close(next) }) {
		t.Fatal("the next item did not queue before the pause")
	}
	local.SetForeground(false)
	if !local.ForegroundPaused() || env.Ctx.Err() != nil {
		t.Fatal("closing admission canceled the admitted item's context")
	}
	if env.Enqueue(1, func(context.Context) {}) {
		t.Fatal("the paused generation accepted another envelope")
	}
	close(release)
	if err := testAwait(t, ended, "the first item to finish"); err != nil {
		t.Fatalf("the admitted item was canceled: %v", err)
	}
	testAwait(t, first.closed, "the old client to close")
	awaitForegroundGenerationStopped(t, local)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
	select {
	case <-next:
		t.Fatal("a queued item started after the foreground ended")
	default:
	}
	if state, _ := instance.State(); state != SidecarInstanceOpen || instance.holdCount.Load() != 1 {
		t.Fatalf("the paused instance is not held open: %v", state)
	}
	local.SetForeground(true)
	second := platform.awaitOpened(t, 2)
	resumed := component.awaitAttached(t, 2)
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	if local.ForegroundPaused() || first.args.ClientId != second.args.ClientId || resumed.Identity.Generation != 1 || instance.holdCount.Load() != 0 {
		t.Fatal("returning did not resume the same client and release the pause hold")
	}
}

// The api of a phone that sleeps while its client still reports the contracts it closed: it takes each report and answers
// none before release. Every other request is answered at once.
type heldReportApi struct {
	reported chan struct{}
	release  chan struct{}
	// what became of a report's request: true for answered, false for one the phone gave up
	ended chan bool
}

// Answers a request, a report once it is released.
func (self *heldReportApi) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	// read whole, so the server sees the client go
	body, _ := io.ReadAll(request.Body)
	if request.URL.Path == closeReportTestPath && closesContract(body) {
		self.reported <- struct{}{}
		select {
		case <-self.release:
			defer func() { self.ended <- true }()
		case <-request.Context().Done():
			self.ended <- false
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte("{}"))
}

// Whether a control request's pack closes a contract.
func closesContract(body []byte) bool {
	var control connect.ConnectControlArgs
	if json.Unmarshal(body, &control) != nil {
		return false
	}
	packed, err := base64.StdEncoding.DecodeString(control.Pack)
	pack := &connectprotocol.Pack{}
	if err != nil || proto.Unmarshal(packed, pack) != nil {
		return false
	}
	return slices.ContainsFunc(pack.Frames, func(frame *connectprotocol.Frame) bool {
		return frame.GetMessageType() == connectprotocol.MessageType_TransferCloseContract
	})
}

// A component that says when it is closed, which the Sidecar's end does before it lets the client strategy go.
type closeSignalComponent struct {
	*testComponent
	closed chan struct{}
}

func (self *closeSignalComponent) Close() {
	close(self.closed)
}

// A phone's client reports the contracts it closed as it ends, and connect tries each for up to a minute where api does
// not answer, as after the network went away with the sleep. The pause doesn't wait for that: a push's window would be
// over, and a person who opens the app would look at one that is offline, before the app might run again. The reports
// bill the relayed bytes, so they go on beside the next client, and the Sidecar's close waits for them.
func TestSidecarForegroundPauseLeavesItsClientsReportsBehind(t *testing.T) {
	api := &heldReportApi{reported: make(chan struct{}, 8), release: make(chan struct{}), ended: make(chan bool, 8)}
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	instance, enrollment := newTestEnrolledInstance(t)
	// connect's own platform, whose client reports by itself
	settings := testSidecarSettings(nil)
	settings.ApiUrl = "http://api.example"
	// one route, so a report that waits for its answer is not sent again by another
	settings.Connect.ClientStrategySettings.EnableResilient = false
	// nothing but the api's answer, or the phone's own end, ends a report
	settings.Connect.ClientStrategySettings.ConnectSettings.RequestTimeout = 10 * sidecarTestTimeout
	settings.Connect.ClientStrategySettings.ConnectSettings.ConnectTimeout = 10 * sidecarTestTimeout
	settings.Connect.CloseReportTimeout = 10 * sidecarTestTimeout
	settings.Connect.ClientStrategySettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			if host, _, err := net.SplitHostPort(address); err != nil || host != "api.example" {
				return nil, errors.New("only api answers in this test")
			}
			return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
		PacketConnFactory: func(context.Context) (net.PacketConn, error) {
			return nil, errors.New("only api answers in this test")
		},
	}
	component := &closeSignalComponent{testComponent: newTestComponent("reports-test"), closed: make(chan struct{})}
	host := &foregroundTestHost{
		testSidecarHost: &testSidecarHost{store: instance.Store(&enrollment.networkId)},
		policy:          SidecarForegroundSettings{ForegroundOnly: true},
	}
	local, err := NewSidecar(context.Background(), host, []SidecarComponent{component}, settings)
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceFunc(func() { close(api.release) })
	t.Cleanup(func() {
		release()
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := local.CloseAndWait(ctx); err != nil {
			t.Errorf("closing the test app role: %v", err)
		}
	})

	first := component.awaitAttached(t, 1)
	first.Client.ContractManager().CloseContract(connect.NewId(), 121, 7)
	local.SetForeground(false)
	testAwait(t, api.reported, "report of the contract that the paused client closed")
	// the pause ends while the report has no answer
	awaitForegroundGenerationStopped(t, local)

	// a push opens its window while the report is under way
	_, end, err := local.OpenForegroundWindow(SidecarWindowWake, sidecarTestTimeout.Milliseconds())
	if err != nil {
		t.Fatal(err)
	}
	second := component.awaitAttached(t, 2)
	if local.ForegroundPaused() || second.Client == first.Client {
		t.Fatal("the push's window ran no client of its own")
	}
	end()
	awaitForegroundGenerationStopped(t, local)
	select {
	case answered := <-api.ended:
		t.Fatalf("the report ended, answered %t, with its api silent", answered)
	default:
	}

	// the Sidecar's close leaves the report its way to api until it is answered
	local.Close()
	testAwait(t, component.closed, "close of the Sidecar's component")
	release()
	if !testAwait(t, api.ended, "end of the report") {
		t.Fatal("the closing Sidecar gave up a report that its api was answering")
	}
}

// A cold background sync runs within its OS grant.
func TestSidecarForegroundWindowsExpireBackgroundSync(t *testing.T) {
	testSidecarForegroundWindowExpires(t, SidecarWindowBackgroundSync)
}

// A cold wake ends at its grant's deadline.
func TestSidecarForegroundWindowsExpireWake(t *testing.T) {
	testSidecarForegroundWindowExpires(t, SidecarWindowWake)
}

// A cold fill ends at its grant's deadline.
func TestSidecarForegroundWindowsExpireFill(t *testing.T) {
	testSidecarForegroundWindowExpires(t, SidecarWindowFill)
}

// A cold picker ends at its grant's deadline.
func TestSidecarForegroundWindowsExpirePicker(t *testing.T) {
	testSidecarForegroundWindowExpires(t, SidecarWindowPicker)
}

// A send ends at its grant's deadline.
func TestSidecarForegroundWindowsExpireSend(t *testing.T) {
	testSidecarForegroundWindowExpires(t, SidecarWindowSend)
}

// A cold background open runs only during the given OS grant.
func testSidecarForegroundWindowExpires(t *testing.T, kind string) {
	t.Helper()
	local, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true})
	awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
	if !local.ForegroundPaused() || len(platform.openedClients()) != 0 {
		t.Fatal("the cold background open started a generation before a grant")
	}
	done, release, err := local.OpenForegroundWindow(kind, 200)
	if err != nil || done == nil || release == nil {
		t.Fatalf("opening the OS grant: %v", err)
	}
	defer release()
	first := platform.awaitOpened(t, 1)
	clock.Advance(199 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("the grant ended before its budget")
	default:
	}
	if local.ForegroundPaused() {
		t.Fatal("the app role paused within a live grant")
	}
	clock.Advance(time.Millisecond)
	testAwait(t, done, "the grant's budget")
	testAwait(t, first.closed, "the grant's client to close")
	awaitForegroundGenerationStopped(t, local)
	if !local.ForegroundPaused() {
		t.Fatal("the app role stayed up past the last grant")
	}
}

// An unlocked paused app reports the verified enrollment immediately and never emits an intermediate Unenrolled
// event. An absent or inconsistent credential still reports Unenrolled, and no case opens a client.
func TestSidecarForegroundColdPauseVerifiesEnrollment(t *testing.T) {
	cases := []struct {
		name    string
		unbound bool
		mutate  func(t *testing.T, instance *SidecarInstance, enrollment *testEnrollment)
		want    SidecarState
	}{
		{name: "committed", want: SidecarStateOffline},
		{name: "unbound", unbound: true, want: SidecarStateUnenrolled},
		{name: "other client token", want: SidecarStateUnenrolled, mutate: func(t *testing.T, instance *SidecarInstance, enrollment *testEnrollment) {
			if err := persistSidecarByJwt(enrollment.secrets, testClientTokenOf(enrollment.networkId, NewId())); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "other network token", want: SidecarStateUnenrolled, mutate: func(t *testing.T, instance *SidecarInstance, enrollment *testEnrollment) {
			if err := persistSidecarByJwt(enrollment.secrets, testClientTokenOf(NewId(), enrollment.clientId)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "mismatched network record", want: SidecarStateUnenrolled, mutate: func(t *testing.T, instance *SidecarInstance, enrollment *testEnrollment) {
			row := instance.Networks()[0]
			row.Generation = 2
			if err := instance.RecordNetwork(row); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		synctest.Test(t, func(t *testing.T) {
			t.Log(c.name)
			var instance *SidecarInstance
			var networkId *Id
			if c.unbound {
				instance = newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
				if err := instance.Unlock(testPass); err != nil {
					t.Fatal(err)
				}
			} else {
				var enrollment *testEnrollment
				instance, enrollment = newTestEnrolledInstance(t)
				networkId = &enrollment.networkId
				if c.mutate != nil {
					c.mutate(t, instance, enrollment)
				}
			}
			instance.Lock()
			policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
			local, platform, _ := openForegroundTestInstance(t, instance, networkId, policy)
			states := make(chan SidecarState, 4)
			remove := local.AddEventCallback(func(event SidecarEvent) {
				if event.Kind == SidecarEventState {
					states <- event.State
				}
			})
			defer remove()
			if err := local.Unlock(testPass); err != nil {
				t.Fatal(err)
			}
			if state := testAwait(t, states, "the first unlocked state"); state != c.want {
				t.Fatalf("first unlocked state = %s, want %s", state, c.want)
			}
			if status := local.Status(); status.State != c.want || (c.want == SidecarStateOffline && status.Generation != 1) {
				t.Fatalf("unexpected paused state: %s generation %d", status.State, status.Generation)
			}
			if !local.ForegroundPaused() || len(platform.openedClients()) != 0 || local.sidecarApi.currentByJwt() != "" {
				t.Fatal("the paused instance started or authenticated a client")
			}
			if c.want == SidecarStateUnenrolled {
				_, release, err := local.OpenForegroundWindow(SidecarWindowFill, 200)
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				synctest.Wait()
				if local.ForegroundPaused() || local.Status().State != SidecarStateUnenrolled ||
					len(platform.openedClients()) != 0 || local.sidecarApi.currentByJwt() != "" {
					t.Fatal("a grant started or authenticated a client without a verified enrollment")
				}
			}
		})
	}
}

// The live member replica keeps its EVS and configuration handles. Its background upkeep and configuration
// client wait for a generation before following or changing the keychain, including after the next pause.
func TestSidecarForegroundParksMemberReplicaWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		instance, enrollment := newTestEnrolledInstance(t)
		anchor := [32]byte{1}
		if err := persistSidecarAnchor(enrollment.secrets, &SidecarAnchor{GenesisSha256: anchor[:], Source: SidecarAnchorInvite}); err != nil {
			t.Fatal(err)
		}
		policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
		local, platform, clock := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
		awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
		var follows atomic.Int64
		local.sidecarApi.setTransport(evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.URL.Path == "/network/config/projection" {
				follows.Add(1)
			}
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}))
		replica, err := local.OpenMemberReplica(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var hintItems atomic.Int64
		repoId := NewId()
		replica.hints.AddResync(func(ctx context.Context) {
			replica.group.hintWork(ctx, "sync", repoId, func() { hintItems.Add(1) })
		})
		replica.hints.Resync()
		clock.Advance(local.settings.Gkm.UpkeepInterval)
		synctest.Wait()
		if passes, _ := replica.upkeep.Passes(); passes != 0 || follows.Load() != 0 || hintItems.Load() != 0 ||
			replica.follower.Status().State != SidecarConfigFollowerWaiting {
			t.Fatal("the replica began upkeep or configuration before the cold grant")
		}
		window, end, err := local.OpenForegroundWindow(SidecarWindowFill, (5 * time.Minute).Milliseconds())
		if err != nil {
			t.Fatal(err)
		}
		defer end()
		first := platform.awaitOpened(t, 1)
		synctest.Wait()
		activePasses, _ := replica.upkeep.Passes()
		activeFollows := follows.Load()
		activeHints := hintItems.Load()
		if activePasses == 0 || activeFollows == 0 || activeHints == 0 {
			t.Fatalf("the grant resumed %d upkeep passes, %d configuration reads and %d hint operations", activePasses, activeFollows, activeHints)
		}
		end()
		testAwait(t, window, "the member's grant to end")
		testAwait(t, first.closed, "the member's first generation to close")
		awaitForegroundGenerationStopped(t, local)
		// Cover both a pending resync and work already handed off to the group's asynchronous runner.
		replica.hints.Resync()
		replica.group.hintWork(t.Context(), "sync", repoId, func() { hintItems.Add(1) })
		clock.Advance(local.settings.Gkm.UpkeepInterval)
		synctest.Wait()
		if passes, _ := replica.upkeep.Passes(); passes != activePasses || follows.Load() != activeFollows || hintItems.Load() != activeHints {
			t.Fatal("a recurring replica worker continued after the generation stopped")
		}
		local.SetForeground(true)
		platform.awaitOpened(t, 2)
		synctest.Wait()
		if passes, _ := replica.upkeep.Passes(); passes <= activePasses || follows.Load() <= activeFollows || hintItems.Load() <= activeHints {
			t.Fatal("a parked member replica worker did not resume")
		}
		if state, _ := instance.State(); state != SidecarInstanceOpen || local.MemberReplica() != replica {
			t.Fatal("pausing replaced the member's replica or locked the instance")
		}
	})
}

// Counts real head read attempts by the ACL follower without exercising the head verifier.
type foregroundTestAclHeads struct{ reads atomic.Int64 }

// The requested head is unavailable from the test store.
func (self *foregroundTestAclHeads) ReadConfigHead(context.Context, uint64, []byte) (*ConfigHead, error) {
	self.reads.Add(1)
	return nil, errors.New("the test head is unavailable")
}

// A head and ack already queued at pause remain pending and run with the next generation's credential.
func TestSidecarForegroundKeepsPendingAclWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true})
		first := platform.awaitOpened(t, 1)
		net := newTestConfigNet(t)
		acks := newAclTestAckSender(clock)
		source := &aclTestFollowSource{state: net.log.State()}
		heads := &foregroundTestAclHeads{}
		settings := DefaultAclSettings()
		settings.Clock, settings.Log = clock, NewNoopLogger()
		follower, err := NewAclFollower(local.ctx, &AclFollowerArgs{
			Source: source, Engine: NewAclEngine(net.owner.sidecarId, nil, nil, nil), Acks: acks, Heads: heads,
			Settings: settings, beforeWork: local.awaitWorkItem,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer follower.Close()
		if ack := acks.next(t); ack.version != net.n {
			t.Fatalf("the active ack is at %d, want %d", ack.version, net.n)
		}
		synctest.Wait()
		initialReads := heads.reads.Load()
		if initialReads != 1 {
			t.Fatalf("the active head read count is %d", initialReads)
		}
		local.SetForeground(false)
		testAwait(t, first.closed, "the paused ACL generation to close")
		awaitForegroundGenerationStopped(t, local)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("waiting"))
		state := net.log.State()
		if verdict := net.fold(net.owner, net.n, state.Base().GetConfigVersion()+1); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		source.applied(net.log.State())
		clock.Advance(settings.AckInterval)
		synctest.Wait()
		acks.none(t)
		if heads.reads.Load() != initialReads {
			t.Fatal("the paused follower read the pending head")
		}
		local.SetForeground(true)
		if ack := acks.next(t); ack.version != net.n {
			t.Fatalf("the resumed ack is at %d, want %d", ack.version, net.n)
		}
		synctest.Wait()
		if heads.reads.Load() != initialReads+1 {
			t.Fatal("the follower did not read the pending head on resume")
		}
	})
}

// A generation may stay alive to finish an admitted item. Mail's next timer pass still has to wait for admission.
func TestSidecarForegroundDoesNotStartMailWhileDraining(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		component := newTestComponent("foreground-mail-test")
		local, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true}, component)
		first := platform.awaitOpened(t, 1)
		env := component.awaitAttached(t, 1)
		// Read a cached zone so the only retry under test is Mail's, independently of DNS service-token exchange.
		dns, err := local.Dns()
		if err != nil {
			t.Fatal(err)
		}
		dns.stateLock.Lock()
		dns.zone = &DnsZone{NetworkId: env.Identity.NetworkId, Label: "mail", Root: "example.org"}
		dns.fetchTime = clock.Now()
		dns.stateLock.Unlock()
		settings := DefaultMailSettings()
		settings.UnboundCheckInterval = 7*time.Second + 123*time.Millisecond
		if _, err := local.MailWith(settings); err != nil {
			t.Fatal(err)
		}
		if _, err := local.StartMail(); err != nil {
			t.Fatal(err)
		}
		countMailTimers := func() int {
			count := 0
			for {
				select {
				case timeout := <-clock.armed:
					if timeout == settings.UnboundCheckInterval {
						count++
					}
				default:
					return count
				}
			}
		}
		synctest.Wait()
		if count := countMailTimers(); count < 2 {
			t.Fatalf("Mail scheduled %d retry timers before its first binding settled, want two", count)
		}
		entered, finish := make(chan struct{}), make(chan struct{})
		defer close(finish)
		if !env.Enqueue(1, func(ctx context.Context) {
			close(entered)
			select {
			case <-finish:
			case <-ctx.Done():
			}
		}) {
			t.Fatal("the control item did not queue")
		}
		testAwait(t, entered, "the control item to start")
		local.SetForeground(false)
		clock.Advance(settings.UnboundCheckInterval)
		synctest.Wait()
		if env.Ctx.Err() != nil || countMailTimers() != 0 {
			t.Fatal("a paused generation ended the control item or started another Mail pass")
		}
		select {
		case <-first.closed:
			t.Fatal("the generation stopped with a control item still admitted")
		default:
		}
	})
}

// A person turns mail on as soon as she is signed in: an unbound client passes again when the configuration moves,
// without its check interval's timer firing.
func TestMailPassesAgainWhenTheConfigurationMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		component := newTestComponent("mail-config-test")
		local, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true}, component)
		platform.awaitOpened(t, 1)
		env := component.awaitAttached(t, 1)
		dns, err := local.Dns()
		if err != nil {
			t.Fatal(err)
		}
		dns.stateLock.Lock()
		dns.zone = &DnsZone{NetworkId: env.Identity.NetworkId, Label: "mail", Root: "example.org"}
		dns.fetchTime = clock.Now()
		dns.stateLock.Unlock()
		follower := &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerAnchoring)}
		local.configFollower.Store(follower)
		settings := DefaultMailSettings()
		settings.UnboundCheckInterval = 7*time.Second + 123*time.Millisecond
		if _, err := local.MailWith(settings); err != nil {
			t.Fatal(err)
		}
		if _, err := local.StartMail(); err != nil {
			t.Fatal(err)
		}
		passes := func() int {
			synctest.Wait()
			count := 0
			for {
				select {
				case timeout := <-clock.armed:
					if timeout == settings.UnboundCheckInterval {
						count += 1
					}
				default:
					return count
				}
			}
		}
		if passes() == 0 {
			t.Fatal("no unbound pass before the configuration stands")
		}
		if count := passes(); count != 0 {
			t.Fatalf("%d more passes with nothing moved", count)
		}
		follower.state.Set(SidecarConfigFollowerCatchingUp)
		if passes() == 0 {
			t.Fatal("the configuration moved and mail slept on")
		}
		// a storage join that ends has replaced the clients mail works with
		local.memberReplicaChanged()
		if passes() == 0 {
			t.Fatal("the device joined a store and mail slept on")
		}
	})
}

// Turning mail on waits for the first binding on a device that was just enrolled, and no longer than its limit.
func TestMailEnableWaitsForTheFirstBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		component := newTestComponent("mail-enable-test")
		local, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true}, component)
		platform.awaitOpened(t, 1)
		component.awaitAttached(t, 1)
		settings := DefaultMailSettings()
		settings.EnableBindTimeout = 11*time.Second + 321*time.Millisecond
		client, err := local.MailWith(settings)
		if err != nil {
			t.Fatal(err)
		}
		enable := func() chan error {
			done := make(chan error, 1)
			go func() {
				_, err := client.Enable(t.Context())
				done <- err
			}()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("an unbound client answered at once: %v", err)
			default:
			}
			return done
		}
		done := enable()
		clock.Advance(settings.EnableBindTimeout)
		synctest.Wait()
		if err := <-done; !errors.Is(err, ErrMailUnbound) {
			t.Fatalf("past its limit: %v", err)
		}
		// a verified state is bound while the person waits, with no api to go on with
		done = enable()
		engine := NewAclEngine(client.sidecarId, nil, nil, nil)
		engine.installed.Store(&aclEngineInstall{state: &AclState{}})
		client.Bind(&MailBinding{Evs: &EvsClient{}, Engine: engine})
		synctest.Wait()
		if err := <-done; !errors.Is(err, ErrMailUnbound) || !strings.Contains(err.Error(), "no api to enable through") {
			t.Fatalf("bound while it waited: %v", err)
		}
	})
}

// A push may open the app itself, before its mail is bound: the wake waits for the first binding, no longer than the time
// its caller gives a push (HOME-9).
func TestMailWakeWaitsForTheFirstBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		component := newTestComponent("mail-wake-test")
		local, _, platform, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true}, component)
		platform.awaitOpened(t, 1)
		component.awaitAttached(t, 1)
		client, err := local.MailWith(DefaultMailSettings())
		if err != nil {
			t.Fatal(err)
		}
		wake := func(ctx context.Context) chan error {
			done := make(chan error, 1)
			go func() {
				_, err := client.WakeRemote(ctx)
				done <- err
			}()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("an unbound client answered at once: %v", err)
			default:
			}
			return done
		}
		push, end := context.WithCancel(t.Context())
		done := wake(push)
		end()
		synctest.Wait()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("once the push's time was up: %v", err)
		}
		done = wake(t.Context())
		engine := NewAclEngine(client.sidecarId, nil, nil, nil)
		engine.installed.Store(&aclEngineInstall{state: &AclState{}})
		client.Bind(&MailBinding{Evs: &EvsClient{}, Engine: engine})
		synctest.Wait()
		if err := <-done; errors.Is(err, ErrMailUnbound) {
			t.Fatalf("bound while it waited: %v", err)
		}
	})
}

// A picker beginning in grace keeps the live client through the grace deadline and ends early on return.
func TestSidecarForegroundPickerWithinGrace(t *testing.T) {
	policy := SidecarForegroundSettings{ForegroundOnly: true, PauseGrace: time.Second}
	local, _, platform, clock := openForegroundTestSidecar(t, policy)
	first := platform.awaitOpened(t, 1)
	local.SetForeground(false)
	clock.Advance(500 * time.Millisecond)
	if local.ForegroundPaused() {
		t.Fatal("the picker grace did not keep the role up")
	}
	picker, closePicker, err := local.OpenForegroundWindow(SidecarWindowPicker, 2_000)
	if err != nil {
		t.Fatal(err)
	}
	defer closePicker()
	clock.Advance(500 * time.Millisecond)
	if local.ForegroundPaused() {
		t.Fatal("the grace deadline ended a live picker window")
	}
	local.SetForeground(true)
	testAwait(t, picker, "the picker to end when the app returns")
	select {
	case <-first.closed:
		t.Fatal("the picker forced a client restart")
	default:
	}
	local.SetForeground(false)
	clock.Advance(500 * time.Millisecond)
	local.SetForeground(false)
	clock.Advance(500 * time.Millisecond)
	testAwait(t, first.closed, "the original grace deadline to stop the client")
}

// Ending one grant leaves the other intact, and a continuous desktop ignores visibility and valid grants.
func TestSidecarForegroundGrantsAreIndependentAndDesktopIgnoresThem(t *testing.T) {
	local, _, platform, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true})
	first, closeFirst, err := local.OpenForegroundWindow(SidecarWindowWake, 500)
	if err != nil {
		t.Fatal(err)
	}
	second, closeSecond, err := local.OpenForegroundWindow(SidecarWindowFill, 300)
	if err != nil {
		t.Fatal(err)
	}
	client := platform.awaitOpened(t, 1)
	closeFirst()
	testAwait(t, first, "the first grant to release")
	if local.ForegroundPaused() {
		t.Fatal("releasing one grant ended another")
	}
	closeSecond()
	testAwait(t, second, "the second grant to release")
	testAwait(t, client.closed, "the role to stop after the last release")

	desktop, _, platform, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{InitiallyPaused: true, PauseGrace: time.Second})
	client = platform.awaitOpened(t, 1)
	desktop.SetForeground(false)
	done, release, err := desktop.OpenForegroundWindow(SidecarWindowWake, 100)
	if err != nil || done != nil || release != nil {
		t.Fatalf("a continuous desktop did not answer a valid grant immediately: %v", err)
	}
	clock.Advance(2 * time.Second)
	if desktop.ForegroundPaused() || client.client == nil {
		t.Fatal("the desktop paused for a phone lifecycle report")
	}
	select {
	case <-client.closed:
		t.Fatal("desktop's generation ended")
	default:
	}
	for _, budget := range []int64{-1, 0, math.MaxInt64} {
		if _, _, err := desktop.OpenForegroundWindow(SidecarWindowWake, budget); !errors.Is(err, ErrSidecarWindowBudget) {
			t.Fatalf("window budget %d: %v", budget, err)
		}
	}
	if _, _, err := desktop.OpenForegroundWindow("unknown", 100); !errors.Is(err, ErrSidecarWindowKind) {
		t.Fatalf("unknown grant kind: %v", err)
	}
}

// Work that files statements of the device's own accord waits while an autofill reads, whatever else may run, and goes
// on once the autofill is over.
func TestSidecarForegroundFillHoldsBackFilings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		core, _, platform, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true})
		_, endFill, err := core.OpenForegroundWindow(SidecarWindowFill, 300)
		if err != nil {
			t.Fatal(err)
		}
		defer endFill()
		platform.awaitOpened(t, 1)
		filing := make(chan error, 1)
		go func() { filing <- core.awaitFiling(t.Context()) }()
		_, endWake, err := core.OpenForegroundWindow(SidecarWindowWake, 300)
		if err != nil {
			t.Fatal(err)
		}
		defer endWake()
		synctest.Wait()
		select {
		case err := <-filing:
			t.Fatalf("filing within an autofill: %v", err)
		default:
		}
		endFill()
		synctest.Wait()
		select {
		case err := <-filing:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("filing still waits after the autofill")
		}
	})
}

// A cold call denied at dispatch cannot take a fill opened before its worker starts.
func TestSidecarForegroundFillReadKeepsItsAdmissionAtDispatch(t *testing.T) {
	core, _, _, _ := openForegroundTestSidecar(t, SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true})
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	mail := &MailClient{sidecar: core}
	beforeGrant := mail.CaptureForegroundFillRead()
	_, release, err := core.OpenForegroundWindow(SidecarWindowFill, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, _, _, err := mail.ForegroundFillReadContext(beforeGrant(ctx)); !errors.Is(err, ErrMailUnbound) {
		t.Fatalf("the cold call borrowed a later fill: %v", err)
	}
}

// Replacing the ACL install, closing its reader, or starting a generation takes away an outstanding read.
func TestSidecarForegroundFillReadRequiresItsOriginalGenerationAndAuthority(t *testing.T) {
	ctx := t.Context()
	clock := newTestConfigClock()
	evs := &EvsClient{}
	leg := &sidecarConnectLeg{components: []SidecarComponent{&EvsComponent{client: evs}}}
	core := &Sidecar{ctx: ctx, clock: clock, leg: leg, runningGenerationNumber: NewMonitorValue(int64(1))}
	grant := &sidecarForegroundWindow{kind: SidecarWindowFill, until: clock.Now().Add(time.Second), ctx: ctx}
	foreground := &sidecarForeground{core: core, windows: map[*sidecarForegroundWindow]struct{}{grant: {}}}
	run := &mailComponentRun{ctx: ctx, env: &SidecarEnv{Identity: &SidecarIdentity{Generation: 1}}}
	engine := NewAclEngine(Id{}, nil, nil, nil)
	original := &AclState{pin: aclTestEnginePin(1, "fill")}
	if err := engine.Install(original, nil); err != nil {
		t.Fatal(err)
	}
	binding := &MailBinding{Evs: evs, Engine: engine}
	follower := &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: engine}
	mail := &MailClient{sidecar: core, componentRun: run, binding: binding}
	check := func(acl *AclState) error {
		return mail.checkForegroundFillRead(ctx, foreground, grant, run, follower, binding, acl)
	}
	if err := check(original); err != nil {
		t.Fatalf("the live generation could not publish: %v", err)
	}
	replacement := &AclState{pin: aclTestEnginePin(2, "fill")}
	if err := engine.Install(replacement, nil); err != nil {
		t.Fatal(err)
	}
	if err := check(original); !errors.Is(err, ErrMailUnbound) {
		t.Fatalf("the former ACL install could publish through the same engine: %v", err)
	}
	if err := check(replacement); err != nil {
		t.Fatalf("the current ACL install could not publish: %v", err)
	}
	if !leg.removeComponent(evsComponentName) {
		t.Fatal("the fixture did not withdraw its verified reader")
	}
	if err := check(replacement); !errors.Is(err, ErrMailUnbound) {
		t.Fatalf("the withdrawn reader could publish from its cached binding: %v", err)
	}
	if err := leg.addComponent(&EvsComponent{client: evs}); err != nil {
		t.Fatal(err)
	}
	core.runningGenerationNumber.Set(2)
	if err := check(replacement); !errors.Is(err, context.Canceled) {
		t.Fatalf("the former generation could publish under an open grant: %v", err)
	}
}

// An app opened cold for one fill spells its member's addresses by the label that the last start kept, before its first
// pass has read the zone.
func TestSidecarForegroundFillKnowsTheKeptLabel(t *testing.T) {
	networkId := testConfigId("network of a cold fill")
	zone := &DnsZone{NetworkId: networkId, Root: testLabelRoot, Label: "a7q2m9x4k1", Version: 1}
	core, _, _, block := newTestDnsLabelsSidecar(t, networkId, zone)
	core.ctx, core.runningGenerationNumber = t.Context(), NewMonitorValue(int64(1))
	core.leg = &sidecarConnectLeg{components: []SidecarComponent{&EvsComponent{client: &EvsClient{args: &EvsClientArgs{}}}}}
	core.settings.UserRoot = testLabelRoot
	labels, err := core.NetworkLabels()
	if err != nil {
		t.Fatal(err)
	}
	if err := labels.SetNetwork(NetworkLabelRow{Root: testLabelRoot, NetworkId: networkId, Label: zone.Label}); err != nil {
		t.Fatal(err)
	}
	grant := &sidecarForegroundWindow{kind: SidecarWindowFill, until: core.clock.Now().Add(time.Hour), ctx: t.Context()}
	foreground := &sidecarForeground{core: core, windows: map[*sidecarForegroundWindow]struct{}{grant: {}}}
	run := &mailComponentRun{ctx: t.Context(), env: &SidecarEnv{Identity: &SidecarIdentity{Generation: 1}}}
	engine := NewAclEngine(Id{}, nil, nil, nil)
	if err := engine.Install(&AclState{pin: aclTestEnginePin(1, "cold fill")}, nil); err != nil {
		t.Fatal(err)
	}
	follower := &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: engine}
	mail := &MailClient{sidecar: core, componentRun: run, clock: core.clock}
	binding := mail.bindForegroundFill(foreground, grant, run, follower)
	if binding == nil {
		t.Fatal("the fill bound no readers")
	}
	// the mailcfg reader takes its zone from the binding it is built over
	reader := &MailConfig{network: binding.Network}
	if got, _, err := reader.zone(); err != nil || got.Root != testLabelRoot || got.Net != zone.Label {
		t.Fatalf("the fill's addresses are spelled under %+v: %v", got, err)
	}
	if binding.Gate != nil || binding.Api != nil {
		t.Error("the fill bound more than its readers")
	}
	block.stateLock.Lock()
	defer block.stateLock.Unlock()
	if block.zoneCount != 0 {
		t.Errorf("the fill asked for the zone %d times", block.zoneCount)
	}
}

// The follower that a member replica opens may begin a Genesis where its host may: an app's, which is a device client's
// child, for its network or its own island. A full member page's knows that its browser may hold one. No other's does.
func TestMemberReplicaFollowerBeginsItsHostsGenesis(t *testing.T) {
	for _, host := range []struct{ child, page bool }{{}, {child: true}, {page: true}} {
		synctest.Test(t, func(t *testing.T) {
			instance, enrollment := newTestEnrolledInstance(t)
			anchor := [32]byte{1}
			if err := persistSidecarAnchor(enrollment.secrets, &SidecarAnchor{GenesisSha256: anchor[:], Source: SidecarAnchorInvite}); err != nil {
				t.Fatal(err)
			}
			policy := SidecarForegroundSettings{ForegroundOnly: true, InitiallyPaused: true}
			local, _, _ := openForegroundTestInstance(t, instance, &enrollment.networkId, policy)
			awaitSidecarStatus(t, local, atStatus(SidecarStateOffline, 1))
			record, ok := local.networkRecordOf(enrollment.networkId)
			if !ok {
				t.Fatal("the device has no network record")
			}
			record.Child = host.child
			if err := instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
			replica, err := local.openMemberReplicaWithPageWriter(t.Context(), false, host.page)
			if err != nil {
				t.Fatal(err)
			}
			if args := replica.follower.args; args.BootstrapFirstOwner != host.child || args.BootstrapOwnIsland != host.page {
				t.Errorf("%+v: its follower may begin the network's Genesis %t, its own island's %t", host, args.BootstrapFirstOwner, args.BootstrapOwnIsland)
			}
		})
	}
}
