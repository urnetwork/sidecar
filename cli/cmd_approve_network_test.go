package cli

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Over a daemon that hosts several networks, an app's approvals and ur approve --network name the one they act on: each
// call reaches that network's Sidecar, one that names none is refused with the networks to choose from, and so is one
// that names a network the daemon does not host.
func TestApproveActsOnTheNetworkNamed(t *testing.T) {
	approvalId, requestId := sidecar.NewId(), sidecar.NewId()
	item := &sidecar.SidecarApprovalItem{
		ApprovalId: approvalId, Kind: sidecar.SidecarApprovalAdmission,
		Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny},
	}
	requests := &testUrRequestsTarget{testUrApprovalsTarget: testUrApprovalsTarget{items: []*sidecar.SidecarApprovalItem{item}, revokePlan: &sidecar.DeviceRevokePlan{}}}
	cleanups := &testUrCleanupTarget{list: &sidecar.SidecarCleanupList{}, revocation: &sidecar.SidecarCleanupRevocation{}}
	named := sidecar.NewId().String()
	type methodCall struct {
		method    string
		confirmed bool
		params    map[string]any
	}
	for _, served := range []struct {
		target   urDaemonTarget
		networks *[]string
		calls    []methodCall
	}{
		{target: requests, networks: &requests.networks, calls: []methodCall{
			{urMethodApprovalsList, false, map[string]any{}},
			{urMethodApprovalsRevokePlan, false, map[string]any{"approval_id": approvalId}},
			{urMethodApprovalsDecide, true, map[string]any{"approval_id": approvalId, "decision": sidecar.SidecarDecisionApprove}},
			{urMethodApprovalsRequests, false, map[string]any{}},
			{urMethodApprovalsRequest, true, map[string]any{"approval_id": requestId, "decision": sidecar.SidecarDecisionDeny}},
			{urMethodApprovalsCancel, true, map[string]any{"approval_id": requestId}},
		}},
		{target: cleanups, networks: &cleanups.networks, calls: []methodCall{
			{urMethodApprovalsCleanupList, false, map[string]any{"approval_id": approvalId}},
			{urMethodApprovalsCleanupRevoke, true, map[string]any{"approval_id": approvalId}},
		}},
	} {
		client := dialTestUrMailDaemon(t, startTestControlDaemon(t, served.target, nil), sidecar.DaemonModeControl)
		want := []string{}
		for _, call := range served.calls {
			for _, network := range []string{named, ""} {
				if network != "" {
					call.params["network"] = network
				} else {
					delete(call.params, "network")
				}
				if err := client.Call(t.Context(), call.method, call.params, call.confirmed, &json.RawMessage{}); err != nil {
					t.Fatalf("%s of network %q: %v", call.method, network, err)
				}
				want = append(want, call.method+" "+network)
			}
		}
		if !slices.Equal(*served.networks, want) {
			t.Errorf("the networks the calls reached: %q, want %q", *served.networks, want)
		}
	}

	// the command's own calls, each on the network its option names
	requests.networks = nil
	cli, stdout, _ := newTestUrCli(startTestControlDaemon(t, requests, nil).socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	for _, line := range [][]string{
		{"ur", "approve", "--network=alpha"},
		{"ur", "approve", approvalId.String(), "--network=alpha"},
		{"ur", "approve", "cancel", requestId.String(), "--network=alpha"},
	} {
		if code := cli.main(t.Context(), line); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", strings.Join(line, " "), code, stdout.String())
		}
	}
	if want := []string{
		urMethodApprovalsList + " alpha", urMethodApprovalsRequests + " alpha",
		urMethodApprovalsList + " alpha", urMethodApprovalsDecide + " alpha",
		urMethodApprovalsCancel + " alpha",
	}; !slices.Equal(requests.networks, want) {
		t.Errorf("the networks ur approve named: %q, want %q", requests.networks, want)
	}

	// the daemon's own target, over two networks whose Sidecars hold no log yet
	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil).daemon
	network := &urDaemonNetwork{daemon: daemon}
	firstId, secondId := sidecar.NewId(), sidecar.NewId()
	for _, networkId := range []sidecar.Id{firstId, secondId} {
		defer daemon.RemoveSidecar(networkId)
		if err := daemon.AddSidecar(networkId, &sidecar.Sidecar{}); err != nil {
			t.Fatal(err)
		}
	}
	var refusal *sidecar.DaemonNetworkError
	for _, networkId := range []sidecar.Id{firstId, secondId} {
		if _, err := network.pendingApprovals(t.Context(), networkId.String()); !errors.Is(err, sidecar.ErrSidecarActNoAuthority) {
			t.Errorf("a hosted network's approvals: %v", err)
		}
	}
	if _, err := network.pendingApprovals(t.Context(), ""); !errors.As(err, &refusal) || refusal.Reason != "ambiguous" {
		t.Errorf("the approvals of no network among several: %v", err)
	}
	if _, err := network.pendingApprovals(t.Context(), sidecar.NewId().String()); !errors.As(err, &refusal) || refusal.Reason != "unknown" {
		t.Errorf("the approvals of a network the daemon does not host: %v", err)
	}
}
