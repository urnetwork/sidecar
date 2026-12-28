//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The connection fixture constructs just its connection component.
// Add the same remote harness registration a complete device receives.
func testRemoteHarnessController(t *testing.T) (*Sidecar, *testEnclaveNet) {
	t.Helper()
	net := newTestEnclaveNet(t)
	return testRemoteHarnessControllerOn(t, net), net
}

// The controller of the sponsor's device on net.
func testRemoteHarnessControllerOn(t *testing.T, net *testEnclaveNet) *Sidecar {
	t.Helper()
	core := newTestRemoteHarnessRosterOn(t, net)
	for _, registration := range sidecarComputeRegistrations {
		if registration.name == remoteHarnessComponentName {
			component := newSidecarComputeComponents(core, []*sidecarComputeRegistration{registration})
			old := core.compute.Swap(component)
			t.Cleanup(func() {
				core.compute.Store(old)
				component.close()
			})
			return core
		}
	}
	t.Fatal("missing remote harness component")
	return nil
}

// Enrollment alone proves neither reach nor state. Only an authorized,
// answering host can supply agent details and opening the list makes no call.
func TestRemoteHarnessesListMergesEnclavesAndDevices(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	desktop := net.admitRemoteHarnessDevice("desktop")
	phone := net.admitRemoteHarnessDevice("phone")
	net.registerRemoteHarnessKey(desktop, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(phone, "phone", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	id := NewEnclaveId()
	opened, changes, observed, unasked, unread := 0, 0, 0, false, false
	errDialed := errors.New("the fixture was dialed")
	var notify func()
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Watch: func(changed func()) func() {
			notify = changed
			return func() { notify = nil }
		},
		Enclaves: func(ctx context.Context, member Id) ([]RemoteHarnessEnclave, error) {
			if member != net.member {
				return nil, ErrRemoteHarnessUnavailable
			}
			if unread {
				return nil, errRemoteHarnessUnread
			}
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: id, Incarnation: 3, State: "running"}}, nil
		},
		Observe: func(ctx context.Context, target RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			observed++
			if target.CallerId != net.sponsorDevice.sidecarId || target.MemberId != net.member || target.NetworkId != net.networkId {
				return nil, ErrRemoteHarnessUnavailable
			}
			if unasked {
				return nil, nil
			}
			return &RemoteHarnessObservation{
				Allowed: target.EnclaveId != id, Answered: target.DeviceId != phone.sidecarId,
				Agents: []HarnessManageAgent{{Name: "agent"}},
			}, nil
		},
		Open: func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error) {
			opened++
			return nil, errDialed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	stop := core.WatchRemoteHarnesses(func() { changes++ })
	if notify == nil {
		t.Fatal("no local watcher")
	}
	notify()
	stop()
	if changes != 1 || notify != nil {
		t.Fatal("listener lifetime", changes)
	}
	for _, member := range []Id{Id{}, NewId()} {
		if got, err := core.RemoteHarnessListForMember(t.Context(), member); !errors.Is(err, ErrMemberTeamScopeRefused) || got != nil || observed != 0 {
			t.Fatalf("wrong account triggered an observation: %v", err)
		}
	}
	bound, err := core.RemoteHarnessListForMember(t.Context(), net.member)
	if err != nil || len(bound.Harnesses) != 3 || len(bound.NotBuilt) != 0 || observed != 3 {
		t.Fatalf("expected account: %v", err)
	}
	list, err := core.RemoteHarnessList(t.Context())
	if err != nil || len(list.Harnesses) != 3 || len(list.NotBuilt) != 0 {
		t.Fatal("merged list", list, err)
	}
	for _, row := range list.Harnesses {
		switch row.Id {
		case "enclave:studio":
			if row.Reach != "denied" || len(row.Agents) != 0 {
				t.Fatal("denied host leaked metadata", row)
			}
		case "device:" + desktop.sidecarId.String():
			if row.State != "reachable" || len(row.Agents) != 1 {
				t.Fatal("desktop state", row)
			}
		case "device:" + phone.sidecarId.String():
			if row.State != "not answering" || len(row.Agents) != 0 {
				t.Fatal("silent phone state", row)
			}
		default:
			t.Fatal("unverified target", row)
		}
	}
	if _, err := core.AttachRemoteHarness(t.Context(), "enclave:studio", NewId()); !errors.Is(err, ErrRemoteHarnessUnavailable) || opened != 0 {
		t.Fatal("opened a denied target", err)
	}
	// With the enclaves' settings out of reach the devices are listed alone, and the list says so. An enclave that is asked for by its name is not
	// refused then: a view of one waits for it.
	unread = true
	if list, err := core.RemoteHarnessList(t.Context()); err != nil || len(list.Harnesses) != 2 || !slices.Contains(list.NotBuilt, "enclaves") {
		t.Fatalf("the list without the enclaves' settings: %+v, %v", list, err)
	}
	if _, err := core.AttachRemoteHarness(t.Context(), "enclave:studio", NewId()); err == nil || harnessSessionRefused(err) || opened != 0 {
		t.Fatalf("an enclave whose settings cannot be read is refused: %v", err)
	}
	unread = false
	// a probe that went unanswered, or none since the configuration moved, says nothing about an opening now
	for index, silent := range []bool{false, true} {
		unasked = silent
		if _, err := core.AttachRemoteHarness(t.Context(), "device:"+phone.sidecarId.String(), NewId()); !errors.Is(err, errDialed) || opened != index+1 {
			t.Fatalf("a person's opening of a device last heard asleep, unasked %t: %v after %d dials", silent, err, opened)
		}
	}
}

// The roster asks nothing again of an enclave it probed before the configuration moved, so the row says nothing of it. A
// person's opening dials it all the same while it runs, and leaves one with no admitted incarnation alone.
func TestRemoteHarnessOpensAnUnaskedEnclave(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	running, stopped := NewEnclaveId(), NewEnclaveId()
	incarnation := net.incarnation("studio incarnation 3")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, running))
	// the admission's entry is later than the device's own clock, as after a launch by a device whose clock is ahead
	if at := clockOrReal(core.clock).Now().UnixMilli(); net.log.State().TimeMs() <= at {
		t.Fatalf("the fixture's clock %d is not behind the admission's entry", at)
	}
	errDialed := errors.New("the fixture was dialed")
	dialed := []Id{}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{
				{Name: "studio", EnclaveId: running, SidecarId: incarnation.sidecarId, Incarnation: 3, State: "unavailable"},
				{Name: "shed", EnclaveId: stopped, Incarnation: 1, State: "unavailable"},
			}, nil
		},
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) { return nil, nil },
		Manage: func(_ context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			dialed = append(dialed, target.EnclaveId)
			return nil, errDialed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	if _, err := core.ManageRemoteHarness(t.Context(), "enclave:studio"); !errors.Is(err, errDialed) || !slices.Equal(dialed, []Id{running}) {
		t.Fatalf("managing a running enclave nothing was asked of: %v after dialing %v", err, dialed)
	}
	if _, err := core.ManageRemoteHarness(t.Context(), "enclave:shed"); !errors.Is(err, ErrRemoteHarnessUnavailable) || len(dialed) != 1 {
		t.Fatalf("managing an enclave that does not run: %v after dialing %v", err, dialed)
	}
}

// A join, and a person's choice on a thread, name an enclave by the device it writes as. While the enclaves' settings
// cannot be read, the list has no such device: the caller waits for them and is not refused for good. A device that no
// enclave of the member's writes as, another member's enclave's too, is refused then as well.
func TestRemoteHarnessJoinWaitsForUnreadEnclaves(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	enclave := NewEnclaveId()
	incarnation := net.incarnation("studio incarnation 3")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclave))
	other, otherDevice := net.consentedMember("another sponsor")
	foreign := net.incarnation("another member's incarnation")
	net.mustPost(otherDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(foreign, other, NewEnclaveId()))
	unread := false
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			if unread {
				return nil, errRemoteHarnessUnread
			}
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: enclave, SidecarId: incarnation.sidecarId, Incarnation: 3, State: "running"}}, nil
		},
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	run := NewId()
	join := context.WithValue(t.Context(), sshJoinTarget{}, run)
	if name, err := core.remoteHarnessNameOf(t.Context(), incarnation.sidecarId); err != nil || name != "enclave:studio" {
		t.Fatalf("the enclave's device is named %q, %v", name, err)
	}
	for _, away := range []bool{false, true} {
		unread = away
		for _, writer := range []Id{incarnation.sidecarId, foreign.sidecarId, NewId()} {
			waits := away && writer == incarnation.sidecarId
			if writer == incarnation.sidecarId && !away {
				continue
			}
			if name, err := core.remoteHarnessNameOf(t.Context(), writer); err == nil || harnessSessionRefused(err) == waits {
				t.Fatalf("with the settings away %t, a thread's device that is the member's enclave's %t is named %q, %v", away, waits, name, err)
			}
			if _, err := core.AttachRemoteHarness(join, "device:"+writer.String(), run); err == nil || harnessSessionRefused(err) == waits {
				t.Fatalf("with the settings away %t, a join of a device that is the member's enclave's %t: %v", away, waits, err)
			}
		}
	}
}

// IMP-7. The roster hears of a link to a target once it opened, so that a probe which failed before no longer speaks for
// it, and hears nothing of an opening that failed.
func TestRemoteHarnessTellsTheRosterOfAnOpenedLink(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	enclave := NewEnclaveId()
	incarnation := net.incarnation("studio incarnation 3")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclave))
	link, far := NewHarnessAttachPipe(&HarnessAttachHeader{}, nil)
	defer far.Close()
	errDialed := errors.New("the fixture was dialed")
	ready, opened := false, []RemoteHarnessTarget{}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: enclave, SidecarId: incarnation.sidecarId, Incarnation: 3, State: "unavailable"}}, nil
		},
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) { return nil, nil },
		Manage: func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			if !ready {
				return nil, errDialed
			}
			return &HarnessRemoteSessionArgs{Link: link}, nil
		},
		opened: func(target RemoteHarnessTarget) { opened = append(opened, target) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	if _, err := core.ManageRemoteHarness(t.Context(), "enclave:studio"); !errors.Is(err, errDialed) || len(opened) != 0 {
		t.Fatalf("an opening that failed: %v, and the roster heard of %d", err, len(opened))
	}
	ready = true
	if session, err := core.ManageRemoteHarness(t.Context(), "enclave:studio"); err == nil {
		defer session.Close()
	}
	if len(opened) != 1 || opened[0].EnclaveId != enclave || opened[0].writer != incarnation.sidecarId {
		t.Fatalf("the roster heard of %d opened links, want the enclave's", len(opened))
	}
}

// TEE-13. A person's list, by enrollment or by account, is read under one
// configuration. One that arrives while the hosts are read makes the list be
// read again, and the screen hears of no refusal. An account of another member
// is refused at once.
func TestRemoteHarnessListIsReadAgainUnderALaterConfiguration(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	if core.settings == nil {
		t.Fatal("the fixture has no settings to follow its configuration by")
	}
	reads, arriving := 0, ""
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			reads++
			if arriving != "" {
				net.registerRemoteHarnessKey(net.admitRemoteHarnessDevice(arriving), arriving, bridge.KeyPurpose_KEY_PURPOSE_SSH)
				arriving = ""
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	for i, read := range []func() (*RemoteHarnessList, error){
		func() (*RemoteHarnessList, error) { return core.RemoteHarnessList(t.Context()) },
		func() (*RemoteHarnessList, error) { return core.RemoteHarnessListForMember(t.Context(), net.member) },
	} {
		reads, arriving = 0, []string{"tablet", "desktop"}[i]
		list, err := read()
		if err != nil || reads != 2 || len(list.Harnesses) != i+1 {
			t.Fatalf("list %d, during which a device joined, was read %d times: %+v, %v", i, reads, list, err)
		}
	}
	reads = 0
	if list, err := core.RemoteHarnessListForMember(t.Context(), NewId()); list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) || reads != 0 {
		t.Fatalf("another member's account read %+v, %v, after %d reads", list, err, reads)
	}
}

// Bind a member's existing session to an in-process link. Detaching the
// verified host invalidates its registration before another operation.
func TestRemoteHarnessesAttachDevice(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	device := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(device, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	callerId := net.sponsorDevice.sidecarId
	sessionId := NewId()
	var held atomic.Int32
	var calls atomic.Int32
	done := make(chan error, 1)
	authorize := func(ctx context.Context, _ HarnessAttachLink, peer Id) error {
		if peer != callerId {
			return ErrHarnessRpcRefused
		}
		return ctx.Err()
	}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Open: func(ctx context.Context, target RemoteHarnessTarget, id Id) (*HarnessRemoteSessionArgs, error) {
			if id != sessionId || target.DeviceId != device.sidecarId || target.CallerId != callerId {
				return nil, ErrRemoteHarnessUnavailable
			}
			header := &HarnessAttachHeader{SidecarId: callerId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()}
			client, server := NewHarnessAttachPipe(header, nil)
			go func() {
				done <- ServeHarnessRemoteSession(ctx, &HarnessRemoteSessionArgs{Link: server, Authorize: authorize}, func(ctx context.Context, request *HarnessRpcCommand) (*HarnessRpcResponse, error) {
					calls.Add(1)
					return NewHarnessRpcSuccess(request.Id, request.Type, "ready")
				})
			}()
			return &HarnessRemoteSessionArgs{
				Link: client, Authorize: authorize,
				OnOpen: func(link *HarnessRemoteSession) (func(), error) {
					held.Add(1)
					return func() { held.Add(-1) }, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	link, err := core.AttachRemoteHarness(t.Context(), "device:"+device.sidecarId.String(), sessionId)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if _, err := link.Call(t.Context(), NewHarnessRpcCommand("one", HarnessRpcGetState)); err != nil || held.Load() != 1 {
		t.Fatal("opened session", err)
	}
	detach()
	if _, err := link.Call(t.Context(), NewHarnessRpcCommand("two", HarnessRpcGetState)); !errors.Is(err, ErrHarnessRpcRefused) || calls.Load() != 1 || held.Load() != 0 {
		t.Fatal("dispatched after detachment", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The app's own core says which of the network's settings keeps the person's
// device apart, joining or managing, as ur does. A device of nobody's has no
// such answer.
func TestRemoteHarnessesNameTheSettingForTheirOwnDevice(t *testing.T) {
	early := newTestConfigNet(t)
	member, sponsor := early.consentedMember("sponsor")
	for _, net := range []*testEnclaveNet{{testConfigNet: early, member: member, sponsorDevice: sponsor}, newTestEnclaveNet(t)} {
		core := testRemoteHarnessControllerOn(t, net)
		name, want := "device:"+net.admitRemoteHarnessDevice("desktop").sidecarId.String(), ""
		if !net.log.State().AuthFeatureOn(AuthFeatureEnclaves) {
			want = RemoteHarnessDeniedByFeature
		}
		joining := context.WithValue(t.Context(), sshJoinTarget{}, NewId())
		for act, open := range map[string]func(name string) error{
			"manage": func(name string) error { _, err := core.ManageRemoteHarness(t.Context(), name); return err },
			"join":   func(name string) error { _, err := core.openRemoteHarness(joining, name, NewId()); return err },
		} {
			reason := ""
			err := open(name)
			if refusal := (*HarnessLinkRefusal)(nil); errors.As(err, &refusal) {
				reason = refusal.Reason
			}
			if err == nil || reason != want {
				t.Errorf("%s of their device with the setting %q: %v", act, want, err)
			}
			if err := open("device:" + NewId().String()); !errors.Is(err, ErrRemoteHarnessUnavailable) {
				t.Errorf("%s of a device of nobody's with the setting %q: %v", act, want, err)
			}
		}
	}
}

// The ordinary list consumes local observations. A live request opens one
// authorized management endpoint for the selected enclave, returns only
// its current agent metadata and leaves no session behind.
func TestRemoteHarnessesLiveListOneEnclave(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	device := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(device, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	id := NewEnclaveId()
	h := &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), agents: map[Id]*harnessAgent{}}
	agent := testHarnessManageAgent(h, Id{2}, Id{11}, "current", "fixture/example")
	h.agents[agent.id] = agent
	opened := 0
	var done <-chan error
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Enclaves: func(context.Context, Id) ([]RemoteHarnessEnclave, error) {
			return []RemoteHarnessEnclave{{Name: "studio", EnclaveId: id, Incarnation: 3, State: "running"}}, nil
		},
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true, Agents: []HarnessManageAgent{{Name: "cached"}}}, nil
		},
		Manage: func(ctx context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			opened++
			if target.EnclaveId != id || target.Incarnation != 3 || target.CallerId != net.sponsorDevice.sidecarId {
				return nil, ErrRemoteHarnessUnavailable
			}
			header := &HarnessAttachHeader{SidecarId: target.CallerId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()}
			_, caller, end := testHarnessManageLink(t, ctx, h, header, func() error { return nil })
			done = end
			return &HarnessRemoteSessionArgs{Link: caller, Authorize: func(ctx context.Context, link HarnessAttachLink, peer Id) error {
				if link != caller || peer != target.CallerId {
					return ErrHarnessRpcRefused
				}
				return ctx.Err()
			}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	if list, err := core.RemoteHarnessSnapshot(t.Context(), "studio", false); err != nil || len(list.Harnesses) != 1 || len(list.Harnesses[0].Agents) != 1 || list.Harnesses[0].Agents[0].Name != "cached" || list.Harnesses[0].Live || opened != 0 {
		t.Fatal("opened a link for the cached list", list, err)
	}
	if _, err := core.RemoteHarnessSnapshot(t.Context(), "other", true); !errors.Is(err, ErrRemoteHarnessUnavailable) || opened != 0 {
		t.Fatal("opened an unrelated target", err)
	}
	list, err := core.RemoteHarnessSnapshot(t.Context(), "studio", true)
	if err != nil || len(list.Harnesses) != 1 || !list.Harnesses[0].Live || len(list.Harnesses[0].Agents) != 1 || list.Harnesses[0].Agents[0].Id != agent.id || opened != 1 || done == nil {
		t.Fatal("missing live metadata", list, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The paired app's member is an additional restriction. It grants no
// power to open a live session or select another account.
func TestRemoteHarnessesPairedMember(t *testing.T) {
	core, team := testRemoteHarnessController(t)
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	request := func(body string) (*HarnessRemoteReply, error) {
		return control.Call(t.Context(), &HarnessRemoteParams{Operation: "list", Body: []byte(body)})
	}
	expected := team.member.String()
	body := `{"expected_member_id":"` + expected + `"}`
	if reply, err := request(body); err != nil || reply.List == nil {
		t.Fatalf("expected member: %v", err)
	}
	for _, bad := range []string{`{"expected_member_id":"other","expected_member_id":"` + expected + `"}`, `{"expected_member_id":null}`, `{"expected_member_id":""}`, `{"expected_member_id":"` + NewId().String() + `"}`, `{"expected_member_id":"` + expected + `","live":true}`} {
		if reply, err := request(bad); err == nil || reply != nil {
			t.Fatal("broadened paired control")
		}
	}
}
