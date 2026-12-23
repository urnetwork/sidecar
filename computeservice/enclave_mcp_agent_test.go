package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Keeps the last launch the MCP enclaves' broker asked for.
type testMcpEnclaveKeptLauncher struct {
	McpEnclaveLauncher
	launch *EnclaveLaunchRequest
}

func (self *testMcpEnclaveKeptLauncher) Create(ctx context.Context, request *EnclaveLaunchRequest) (*EnclaveRecord, error) {
	self.launch = request
	return self.McpEnclaveLauncher.Create(ctx, request)
}

// The scene with its orchestrator taking an agent-only network's own reports, and its broker's launches kept.
func newTestMcpEnclaveAgentScene(t *testing.T) (*testMcpEnclaveScene, *testMcpEnclaveKeptLauncher) {
	t.Helper()
	scene := newTestMcpEnclaveScene(t)
	scene.orchestrator.agentReports = scene.broker
	launcher := &testMcpEnclaveKeptLauncher{McpEnclaveLauncher: scene.orchestrator}
	scene.broker.launcher = launcher
	return scene, launcher
}

// An agent's birth in the scene's network, its room not started yet.
func (self *testMcpEnclaveScene) born() *EnclaveRecord {
	self.t.Helper()
	self.accounts.ready(self.request.NetworkId, true)
	status, err := self.broker.Create(self.t.Context(), self.birthArgs("birth"))
	if err != nil {
		self.t.Fatal(err)
	}
	return status.Record
}

// Requires that ref is in state still.
func (self *testMcpEnclaveScene) requireState(label string, ref EnclaveIncarnation, state protocol.EnclaveState) {
	self.t.Helper()
	record, err := self.orchestrator.Read(self.t.Context(), ref)
	if err != nil || record.State != state {
		self.t.Fatalf("%s: %+v, %v", label, record, err)
	}
}

// §51.6: the born incarnation is the network's first device, so it reports itself running, once its room took its B.
// Such an enclave once timed out in attesting and was removed.
func TestMcpEnclaveBornReportsItself(t *testing.T) {
	scene, _ := newTestMcpEnclaveAgentScene(t)
	record := scene.born()
	caller := scene.runningCaller()
	_, report := testEnclaveReadiness(record)
	if _, err := scene.orchestrator.Ready(t.Context(), caller, report); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("a report before the room took its B: %v", err)
	}
	scene.requireState("before its B", record.Ref, record.State)
	if _, err := scene.orchestrator.Transition(t.Context(), record.Ref, enclaveAttesting); err != nil {
		t.Fatal(err)
	}
	// a repeat of the report answers the same row
	for range 2 {
		running, err := scene.orchestrator.Ready(t.Context(), caller, report)
		if err != nil || running.State != enclaveRunning || running.Ref != record.Ref {
			t.Fatalf("the born incarnation's report: %+v, %v", running, err)
		}
	}
	scene.clock.Advance(2 * scene.orchestrator.settings.Enclave.AttestingTimeout)
	scene.requireState("past the attesting timeout", record.Ref, enclaveRunning)
}

// §51.6: the born incarnation's report counts only for its own row and B, and only while its network has no person.
func TestMcpEnclaveBornReportIsBound(t *testing.T) {
	for label, change := range map[string]func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport){
		"another sidecar": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			caller.SidecarId = sidecar.NewId()
		},
		"another bootstrap": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			report.BootstrapSha256[0] ^= 1
		},
		"another incarnation": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			report.Ref.Incarnation++
		},
		"another enclave": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			report.Ref.EnclaveId = sidecar.NewEnclaveId()
		},
		"another network": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			caller.NetworkId = sidecar.NewId()
		},
		"no host key": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			report.HostKeyVerified = false
		},
		"a read-only caller": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			caller.ReadOnly = true
		},
		"an agents' enclave's incarnation": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			caller.EnclaveIncarnation = true
		},
		"a person at the account": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			scene.accounts.ready(scene.request.NetworkId, false)
		},
		"a person on the row": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			if _, err := scene.broker.PersonAttached(scene.t.Context(), scene.request.NetworkId); err != nil {
				scene.t.Fatal(err)
			}
		},
		"no MCP enclave kept here": func(scene *testMcpEnclaveScene, caller *ComputeCaller, report *EnclaveReadinessReport) {
			scene.orchestrator.agentReports = nil
		},
	} {
		scene, _ := newTestMcpEnclaveAgentScene(t)
		record := scene.born()
		if _, err := scene.orchestrator.Transition(t.Context(), record.Ref, enclaveAttesting); err != nil {
			t.Fatal(err)
		}
		caller := scene.runningCaller()
		_, report := testEnclaveReadiness(record)
		change(scene, caller, &report)
		if _, err := scene.orchestrator.Ready(t.Context(), caller, report); err == nil {
			t.Fatalf("%s: the report counted", label)
		}
		scene.requireState(label, record.Ref, enclaveAttesting)
	}
}

// §51.6 is the one place an enclave's report of itself counts: the enclave a device launched, in a network with a
// person or in one without, waits for that device.
func TestMcpEnclaveADevicesLaunchDoesNotReportItself(t *testing.T) {
	for _, agentOnly := range []bool{false, true} {
		scene, _ := newTestMcpEnclaveAgentScene(t)
		scene.accounts.ready(scene.request.NetworkId, agentOnly)
		status, err := scene.broker.Create(t.Context(), scene.launchArgs())
		if err != nil {
			t.Fatal(err)
		}
		testEnclaveAdvanceMilestones(t, scene.orchestrator, status.Record, enclaveJoining)
		_, report := testEnclaveReadiness(status.Record)
		own := scene.runningCaller()
		if _, err := scene.orchestrator.Ready(t.Context(), own, report); !errors.Is(err, ErrEnclaveConflict) {
			t.Fatalf("agent-only %v: its own report answered %v", agentOnly, err)
		}
		own.EnclaveIncarnation = true
		if _, err := scene.orchestrator.Ready(t.Context(), own, report); !errors.Is(err, ErrEnclaveInvalid) {
			t.Fatalf("agent-only %v: an agents' enclave's own report answered %v", agentOnly, err)
		}
		scene.requireState("its own report", status.Record.Ref, enclaveJoining)
	}
}

// §51.6, D-AG-5: the running incarnation launches its successor on its own call and reports it running, and that
// report leaves the successor alone.
func TestMcpEnclaveReportsItsSuccessor(t *testing.T) {
	scene, launcher := newTestMcpEnclaveAgentScene(t)
	running := scene.agentEnclave()
	caller := scene.runningCaller()
	ref := scene.successor()
	successorSidecarId := scene.mcpStore.rows[ref.NetworkId].SuccessorSidecarId
	record, err := scene.orchestrator.Read(t.Context(), ref)
	if err != nil || record.Authorization == nil || record.SponsorSidecarId != caller.SidecarId {
		t.Fatalf("the successor %+v, %v", record, err)
	}
	if month, err := launcher.launch.approvedMonth(); err != nil || month {
		t.Fatalf("the successor's launch takes a month's reserve: %v, %v", month, err)
	}
	testEnclaveAdvanceMilestones(t, scene.orchestrator, record, enclaveJoining)
	_, report := testEnclaveReadiness(record)
	own := *caller
	own.SidecarId = successorSidecarId
	if _, err := scene.orchestrator.Ready(t.Context(), &own, report); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("the successor's own report answered %v", err)
	}
	for _, c := range []struct {
		ref       EnclaveIncarnation
		replacing bool
	}{{ref: ref, replacing: true}, {ref: running}, {ref: EnclaveIncarnation{NetworkId: ref.NetworkId, EnclaveId: ref.EnclaveId, Incarnation: 2}},
		{ref: EnclaveIncarnation{NetworkId: sidecar.NewId(), EnclaveId: ref.EnclaveId, Incarnation: 1}}} {
		if replacing, err := scene.broker.replacing(t.Context(), c.ref); err != nil || replacing != c.replacing {
			t.Fatalf("%+v replaces another: %v, %v", c.ref, replacing, err)
		}
	}
	if _, err := scene.orchestrator.Ready(t.Context(), caller, report); err != nil {
		t.Fatal(err)
	}
	if err := scene.broker.replaced(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	scene.requireLive(ref)
	if row := scene.mcpStore.rows[ref.NetworkId]; row.EnclaveId != ref.EnclaveId || row.SidecarId != successorSidecarId {
		t.Fatalf("the row names %+v after %+v", row, running)
	}
}

// §51.6: the report that ends a replacement answers for it. While the predecessor cannot be removed, as beside its
// interval meter's lease, or after a person attached, the answer is no success, and the running incarnation's repeat
// finishes it. A repeat once ended the replacement never, and the network ran and paid for both.
func TestMcpEnclaveSuccessorsReportEndsTheReplacement(t *testing.T) {
	for _, attached := range []bool{false, true} {
		scene, _ := newTestMcpEnclaveAgentScene(t)
		authority := &testEnclaveBrokerAuthority{permitted: true}
		broker, err := NewEnclaveBroker(scene.orchestrator, authority)
		if err != nil {
			t.Fatal(err)
		}
		fixture := testEnclaveBrokerFixture(t, broker)
		authority.caller, authority.network = fixture.sidecarId, fixture.networkId
		scene.request.NetworkId = fixture.networkId
		predecessor := scene.agentEnclave()
		scene.mcpStore.rows[fixture.networkId].SidecarId = fixture.sidecarId
		successor := scene.successor()
		record, err := scene.orchestrator.Read(t.Context(), successor)
		if err != nil {
			t.Fatal(err)
		}
		testEnclaveAdvanceMilestones(t, scene.orchestrator, record, enclaveJoining)
		if attached {
			if _, err := scene.broker.PersonAttached(t.Context(), fixture.networkId); err != nil {
				t.Fatal(err)
			}
			scene.accounts.ready(fixture.networkId, false)
		}
		report := func() *httptest.ResponseRecorder {
			return fixture.serve(http.MethodPost, "/v1/enclaves/"+sidecar.EvsKeyId(successor.EnclaveId)+"/provision", fixture.token(),
				testEnclaveRouteBytes(t, &protocol.EnclaveProvisionRequest{Incarnation: 1, BootstrapSha256: record.BootstrapSha256[:],
					Ready: &protocol.EnclaveReadyReport{Role: record.Role, HostKeyVerified: true, HarnessServing: true, CardsTakenOver: true}}), nil)
		}
		release := scene.holdLease(predecessor.EnclaveId)
		requireComputeRefusal(t, report(), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
		scene.requireLive(predecessor, successor)
		release()
		if answer := report(); answer.Code != http.StatusOK {
			t.Fatalf("attached %v: the repeat answered %d (%s)", attached, answer.Code, computeRefusalCodeOf(answer))
		}
		scene.requireLive(successor)
		if row := scene.mcpStore.rows[fixture.networkId]; row.EnclaveId != successor.EnclaveId || row.PredecessorEnclaveId != (sidecar.Id{}) {
			t.Fatalf("attached %v: the row after the replacement %+v", attached, row)
		}
		// nothing is left to end, so a running incarnation's report counts no more
		requireComputeRefusal(t, report(), http.StatusBadRequest, ComputeRefusalInvalid)
	}
}

// §51.6, R-ENC-11: an enclave a device launched holds none of its account's authority, in a network with no person
// either. Its own call once launched a successor no one had signed for.
func TestMcpEnclaveADevicesLaunchAuthorizesNoSuccessor(t *testing.T) {
	scene, _ := newTestMcpEnclaveAgentScene(t)
	scene.accounts.ready(scene.request.NetworkId, true)
	status, err := scene.broker.Create(t.Context(), scene.launchArgs())
	if err != nil {
		t.Fatal(err)
	}
	scene.run(status.Record.Ref)
	ref, launch := scene.successorLaunch()
	if _, err := scene.broker.Successor(t.Context(), scene.runningCaller(), launch, sidecar.NewId()); !errors.Is(err, ErrMcpEnclaveInvalid) {
		t.Fatalf("its successor: %v", err)
	}
	if record, err := scene.orchestrator.Read(t.Context(), ref); !errors.Is(err, ErrEnclaveNotFound) {
		t.Fatalf("the successor's room %+v, %v", record, err)
	}
	scene.requireLive(status.Record.Ref)
}

// A repeated call names the same successor whole: its room joins as the sidecar the first call named, and the row
// would once have followed a repeat's other one.
func TestMcpEnclaveSuccessorKeepsItsSidecar(t *testing.T) {
	scene, _ := newTestMcpEnclaveAgentScene(t)
	running := scene.agentEnclave()
	ref, launch := scene.successorLaunch()
	caller, sidecarId := scene.runningCaller(), sidecar.NewId()
	for range 2 {
		if record, err := scene.broker.Successor(t.Context(), caller, launch, sidecarId); err != nil || record.Ref != ref {
			t.Fatalf("the successor: %+v, %v", record, err)
		}
	}
	if _, err := scene.broker.Successor(t.Context(), caller, launch, sidecar.NewId()); !errors.Is(err, ErrMcpEnclaveInvalid) {
		t.Fatalf("the same successor as another sidecar: %v", err)
	}
	if row := scene.mcpStore.rows[ref.NetworkId]; row.SuccessorEnclaveId != ref.EnclaveId || row.SuccessorSidecarId != sidecarId {
		t.Fatalf("the row names %+v", row)
	}
	scene.requireLive(running, ref)
}

// §51.6: a successor is launched by the running incarnation alone, on the exact bytes of its call, and by no approval,
// keeper or reserve beside it.
func TestMcpEnclaveSuccessorIsTheRunningIncarnationsCall(t *testing.T) {
	for label, change := range map[string]func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest){
		"another sidecar": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			caller.SidecarId = sidecar.NewId()
		},
		"another sidecar and its B": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			ref := EnclaveIncarnation{NetworkId: launch.NetworkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1}
			*launch = *scene.launch(ref)
			launch.Authorization, launch.ApprovedAction = nil, nil
			caller.SidecarId = launch.SidecarId
		},
		"another network": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			caller.NetworkId = sidecar.NewId()
		},
		"an approval beside it": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			launch.Authorization = &EnclaveAuthorization{ApprovalId: sidecar.NewId()}
			testPrepareEnclaveApproval(scene.t, launch)
		},
		"an agents' enclave's incarnation": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			caller.EnclaveIncarnation = true
		},
		"an admission with no consent": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			caller.Consented = false
		},
		"another member's charge": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			launch.Charge = &EnclaveChargeTerms{MemberId: sidecar.NewId(), CatalogVersion: 1, PriceRead: 1, CostPerHourNanoUsd: 1}
		},
		"a keeper": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			launch.Kept = true
		},
		"a month's reserve": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			launch.ReserveMonth = new(true)
		},
		"another role": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			launch.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		},
		"other bytes than its hash": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			launch.Spec.BootstrapSha256[0] ^= 1
		},
		"a stopped incarnation": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			if _, err := scene.broker.Stop(scene.t.Context(), launch.NetworkId); err != nil {
				scene.t.Fatal(err)
			}
		},
		"the device that restarted it": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			running := scene.mcpStore.rows[launch.NetworkId].ref()
			if _, err := scene.orchestrator.Stop(scene.t.Context(), running); err != nil {
				scene.t.Fatal(err)
			}
			_, deviceId := scene.restart(running)
			// the row names the incarnation the device signed for by that device
			if status, err := scene.broker.Status(scene.t.Context(), launch.NetworkId); err != nil || status.Row.Incarnation != 2 ||
				status.Row.SidecarId != deviceId {
				scene.t.Fatalf("the row of the restarted enclave: %+v, %v", status, err)
			}
			ref := EnclaveIncarnation{NetworkId: launch.NetworkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: 1}
			caller.SidecarId, launch.SidecarId = deviceId, deviceId
			launch.Spec = testEnclaveLaunchSpec(scene.t, ref, deviceId, launch.Role, scene.orchestrator.settings.Enclave.Formats)
		},
		"a person at the account": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			scene.accounts.ready(launch.NetworkId, false)
		},
		"no Team plan": func(scene *testMcpEnclaveScene, caller *ComputeCaller, launch *EnclaveLaunchRequest) {
			scene.accounts.teams[launch.NetworkId] = false
		},
	} {
		scene, _ := newTestMcpEnclaveAgentScene(t)
		scene.agentEnclave()
		ref, launch := scene.successorLaunch()
		caller := scene.runningCaller()
		change(scene, caller, launch)
		if _, err := scene.broker.Successor(t.Context(), caller, launch, sidecar.NewId()); err == nil {
			t.Fatalf("%s: launched", label)
		}
		if record, err := scene.orchestrator.Read(t.Context(), ref); !errors.Is(err, ErrEnclaveNotFound) {
			t.Fatalf("%s: the successor's room %+v, %v", label, record, err)
		}
	}
}

// The one launch no person approves names its exact terms and no reserve (enclave_approval.go): bytes, terms or a
// choice other than the call's are refused.
func TestMcpEnclaveCallAuthorizesItsExactLaunch(t *testing.T) {
	for label, change := range map[string]func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest){
		"":             func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest) {},
		"another call": func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest) { launch.birthKey[0] ^= 1 },
		"another B": func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest) {
			launch.Spec.Bootstrap = append([]byte{}, launch.Spec.Bootstrap...)
			launch.Spec.Bootstrap[0] ^= 1
		},
		"another price": func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest) { launch.PricePerHourNanoUsd++ },
		"another egress": func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest) {
			launch.Egress = sidecar.EnclaveEgressNone
		},
		"another incarnation": func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest) { launch.Spec.Incarnation++ },
		"a reserve in its own effect": func(scene *testMcpEnclaveScene, launch *EnclaveLaunchRequest) {
			action := &protocol.CanonicalAction{}
			if err := proto.Unmarshal(launch.ApprovedAction, action); err != nil {
				scene.t.Fatal(err)
			}
			if err := sidecar.SetEnclaveReserveChoice(action.Enclave, new(true), false, false); err != nil {
				scene.t.Fatal(err)
			}
			raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(action)
			if err != nil {
				scene.t.Fatal(err)
			}
			launch.ApprovedAction = raw
			launch.Authorization = mcpEnclaveBirthAuthorization(launch.NetworkId, launch.birthKey, launch.Spec.Bootstrap, raw)
		},
	} {
		scene, launcher := newTestMcpEnclaveAgentScene(t)
		scene.born()
		launch, spec := *launcher.launch, *launcher.launch.Spec
		launch.Spec = &spec
		change(scene, &launch)
		month, err := launch.approvedMonth()
		if label == "" && (err != nil || month) || label != "" && !errors.Is(err, ErrEnclaveInvalid) {
			t.Fatalf("%q: %v, %v", label, month, err)
		}
	}
}

// Both of an agent-only network's launches carry the recheck an installed broker refuses a launch without
// (enclaveBrokerInstallation.unaccepted), and it reads every gate and the row again.
func TestMcpEnclaveAgentLaunchesAreRechecked(t *testing.T) {
	changes := map[string]struct {
		change  func(scene *testMcpEnclaveScene)
		refusal error
	}{
		"": {change: func(scene *testMcpEnclaveScene) {}},
		"a person at the account": {
			change:  func(scene *testMcpEnclaveScene) { scene.accounts.agentOnly[scene.request.NetworkId] = false },
			refusal: ErrMcpEnclaveNotAgentOnly,
		},
		"a person on the row": {
			change:  func(scene *testMcpEnclaveScene) { scene.mcpStore.rows[scene.request.NetworkId].AgentOnly = false },
			refusal: ErrMcpEnclaveNotAgentOnly,
		},
		"no Team plan": {
			change:  func(scene *testMcpEnclaveScene) { scene.accounts.teams[scene.request.NetworkId] = false },
			refusal: ErrMcpEnclaveTeamRequired,
		},
		"no disclosure": {
			change:  func(scene *testMcpEnclaveScene) { scene.accounts.acknowledged[scene.request.NetworkId] = nil },
			refusal: ErrMcpEnclaveDisclosureRequired,
		},
		"another enclave on the row": {
			change: func(scene *testMcpEnclaveScene) {
				scene.mcpStore.rows[scene.request.NetworkId].EnclaveId = sidecar.NewEnclaveId()
			},
			refusal: ErrMcpEnclaveExists,
		},
		"no row": {
			change:  func(scene *testMcpEnclaveScene) { delete(scene.mcpStore.rows, scene.request.NetworkId) },
			refusal: ErrMcpEnclaveNotFound,
		},
	}
	for label, change := range changes {
		for _, successor := range []bool{false, true} {
			scene, launcher := newTestMcpEnclaveAgentScene(t)
			if successor {
				scene.agentEnclave()
				scene.successor()
			} else {
				scene.born()
			}
			if launcher.launch.recheck == nil || launcher.launch.birthKey == ([sha256.Size]byte{}) {
				t.Fatalf("successor %v: a launch with no recheck", successor)
			}
			change.change(scene)
			if err := launcher.launch.recheck(t.Context()); !errors.Is(err, change.refusal) {
				t.Fatalf("%q, successor %v: %v", label, successor, err)
			}
		}
	}

	scene, launcher := newTestMcpEnclaveAgentScene(t)
	running := scene.agentEnclave()
	scene.successor()
	if _, err := scene.orchestrator.Stop(t.Context(), running); err != nil {
		t.Fatal(err)
	}
	if err := launcher.launch.recheck(t.Context()); !errors.Is(err, ErrMcpEnclaveExists) {
		t.Fatalf("a successor of a stopped incarnation: %v", err)
	}
}

// A birth's room fetches its B through the relay a device's launch begins, with a token no caller holds. A refused
// launch leaves none, and a replay keeps the first.
func TestMcpEnclaveRoomsBeginTheirRelay(t *testing.T) {
	scene, launcher := newTestMcpEnclaveAgentScene(t)
	broker := &EnclaveBroker{rooms: scene.orchestrator}
	launcher.McpEnclaveLauncher = &mcpEnclaveRooms{broker: broker}
	record := scene.born()
	room := broker.relay.rooms[record.Ref]
	if room == nil || room.bootstrapHash != record.BootstrapSha256 || len(room.bootstrap) == 0 {
		t.Fatalf("the relay of the birth %+v", room)
	}
	if token := scene.birthArgs("birth").Birth.VmToken; broker.relay.poller(record.Ref.EnclaveId, string(token)) != nil {
		t.Fatal("the caller's own token fetches B")
	}
	first := room.token
	scene.born()
	again, err := launcher.McpEnclaveLauncher.Create(t.Context(), launcher.launch)
	if err != nil || again.Ref != record.Ref || broker.relay.rooms[record.Ref].token != first || scene.provider.createCount != 1 {
		t.Fatalf("a replay: %+v, %v", again, err)
	}
	other := *launcher.launch
	other.PricePerHourNanoUsd++
	if _, err := launcher.McpEnclaveLauncher.Create(t.Context(), &other); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("a replay on other terms: %v", err)
	}
	if err := scene.broker.Delete(t.Context(), record.Ref.NetworkId); err != nil {
		t.Fatal(err)
	}
	if len(broker.relay.rooms) != 0 || len(broker.relay.tokens) != 0 {
		t.Fatal("a deleted enclave keeps its relay")
	}

	scene.provider.createErr = ErrCathedralRefused
	if _, err := scene.broker.Create(t.Context(), scene.birthArgs("next")); !errors.Is(err, ErrEnclaveProvider) {
		t.Fatalf("a refused room: %v", err)
	}
	if len(broker.relay.rooms) != 0 || len(broker.relay.tokens) != 0 {
		t.Fatal("a refused launch keeps its relay")
	}
}
