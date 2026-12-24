//go:build !ios_extension && !sidecar_http && !js

package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// Restarts the instance and moves the net's clock to the end of the stop's flush once the stop stands in it: what the
// record still owes may wait for a key the clock alone brings, and a stopped clock would hold the stop there for good.
func testUrRestartPastFlush(t *testing.T, ctx context.Context, net *sidecartest.Net, instance *sidecartest.TestInstance) {
	t.Helper()
	flushEnd := net.Clock().Now().Add(sidecar.DefaultRecordIndexSettings().FlushTimeout)
	restarted := make(chan error, 1)
	go func() {
		restarted <- instance.Restart()
	}()
	for {
		pending, added := net.Clock().WatchTimers()
		if slices.ContainsFunc(pending, flushEnd.Equal) {
			net.Clock().AdvanceTo(flushEnd)
		}
		select {
		case err := <-restarted:
			if err != nil {
				t.Fatal(err)
			}
			return
		case <-added:
		case <-ctx.Done():
			t.Fatal("the instance did not restart")
		}
	}
}

func TestMemberReplicaVerifiesApprovedPublishGrantAfterRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	engines.Api().SetConfigLogSpendCheck(sidecar.NewSpendCheck(nil))
	instance, err := net.StartInstance("publisher", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	net.Fakes().Quota.SetLimits(connect.Id(networkId), &sidecar.QuotaLimits{
		Tier: "team", Limits: map[string]int64{"acl_rules": 5000, "acl_requests": 1, sidecar.AclTlsEndpointsLimitKey: 1},
	})
	memberId := sidecar.NewId()
	publisher, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(publisher)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: publisher, Gkm: keys, OwnerMemberId: memberId}, nil)
	if err != nil {
		t.Fatal(err)
	}
	follower := startUrConfigFollower(publisher, sidecar.NewNoopLogger())
	if follower == nil {
		t.Fatal("the publisher did not start its config follower")
	}
	client, err := follower.WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	approver, approverClient := testUrJoinSecondOwnerDevice(t, ctx, net, engines, publisher, bootstrap)

	policy := []byte(`{"evidenceDefault":["device"],"requests":[{"src":["autogroup:member"],"dst":["dns:preview","sock:tls/443/preview"],"allow":["publish","listen"],"maxExpiry":"24h","approver":["autogroup:self"],"evidence":["device"]}]}`)
	plan, err := publisher.PlanAclPolicy(ctx, policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Tests.Err(); err != nil {
		t.Fatal(err)
	}
	policyPin, err := publisher.SaveAclPolicy(ctx, policy, plan.Digest, sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if err := engines.Sync(ctx, networkId); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WaitFor(ctx, policyPin.GetVersion()); err != nil {
		t.Fatal(err)
	}
	if _, err := approverClient.WaitFor(ctx, policyPin.GetVersion()); err != nil {
		t.Fatal(err)
	}

	const socketName = "tls/443/preview"
	audience := protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	mode := protocol.AclAppMode_ACL_APP_MODE_HTTP
	now := net.Clock().Now()
	publisherId := publisher.Identity().SidecarId
	subject := sidecar.AclSidecarSubject(publisherId)
	if _, decision := follower.AclEngine().State().PublishGrant(subject, socketName, mode, now); decision.Allowed {
		t.Fatal("the publish was granted before approval")
	}
	filer := sidecar.NewAclGrantFiler(publisher, follower.AclEngine())
	action, err := filer.Action(ctx, &protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionPublish), Version: 1, Host: "preview", Port: 443,
		Audience: uint32(audience), AppMode: uint32(mode),
	}, &sidecar.AclGrantRequest{
		Subject: publisherId, GrantDst: []string{"dns:preview", "sock:" + socketName},
		GrantAllow: []string{"publish", "listen"}, ExpiresMs: now.Add(time.Hour).UnixMilli(),
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	approvalId := sidecar.NewId()
	actionId := action.ActionId(approvalId)
	payload := action.PayloadSha256()
	deadline := now.Add(15 * time.Minute).UnixMilli()
	requestBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payload[:],
		Risk: uint32(sidecar.SidecarRiskNormal), RequesterSidecarId: publisherId.Bytes(), Approvers: [][]byte{memberId.Bytes()},
		NotAfterMillis: deadline, Version: 2, Uses: 1, LocalPort: 8443,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := sidecar.ParseStoredApprovalRequest(requestBytes)
	if err != nil {
		t.Fatal(err)
	}
	digest := request.Sha256()
	decisionBody, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalDecision{
		ApprovalId: approvalId.Bytes(), RequestSha256: digest[:], PayloadSha256: payload[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: deadline,
		ApproverMemberId: memberId.Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: publisherId.Bytes(), AuthPin: policyPin, Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	grantId := sidecar.AclGrantId(approvalId, payload)
	post := func(signer *sidecar.Sidecar) (*bridge.AuthPin, error) {
		decision, err := signer.Sign(sidecar.ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, decisionBody, nil)
		if err != nil {
			return nil, err
		}
		return engines.PostStatement(ctx, publisher, bridge.SignedType_SIGNED_GRANT_ACTIVATE, func(header *bridge.StatementHeader) proto.Message {
			return &protocol.GrantActivate{Header: header, GrantId: grantId[:], CanonicalAction: action.Bytes, Decisions: []*bridge.Signed{decision}}
		})
	}
	if pin, err := post(publisher); pin != nil || !errors.Is(err, sidecar.ErrSpendRefused) {
		t.Fatalf("the sequencer did not refuse the publisher's own device decision: %v", err)
	}
	grantPin, err := post(approver)
	if err != nil {
		t.Fatalf("file the grant signed by the other enrolled device: %v", err)
	}

	testUrRestartPastFlush(t, ctx, net, instance)
	reopened := instance.Sidecar(networkId)
	if reopened == nil || reopened.Identity() == nil || reopened.Identity().SidecarId != publisherId {
		t.Fatal("the restarted app lost the enrolled identity")
	}
	replica, err := reopened.OpenMemberReplica(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config, err := reopened.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.WaitFor(ctx, grantPin.GetVersion()); err != nil {
		t.Fatal(err)
	}
	chain, retained := config.ChainAt(grantPin.GetVersion())
	acl := reopened.ConfigFollower().AclEngine().State()
	if replica.Config() != config || !retained || !bytes.Equal(chain, grantPin.GetChain()) ||
		acl == nil || acl.Pin().GetVersion() < grantPin.GetVersion() {
		t.Fatal("the member replica did not have the verified config at the activation pin")
	}
	grant, verdict := acl.PublishGrant(subject, socketName, mode, now)
	if !verdict.Allowed || grant == nil || grant.Audience != audience || grant.AppMode != mode ||
		grant.ExpiresMs != action.Action.GetExpiresMillis() || len(grant.GrantIds) != 1 || !bytes.Equal(grant.GrantIds[0], grantId[:]) {
		t.Fatal("the member replica reached the signed activation but did not install the exact members-only grant")
	}
	if _, verdict := acl.PublishGrant(sidecar.AclSidecarSubject(approver.Identity().SidecarId), socketName, mode, now); verdict.Allowed {
		t.Fatal("the approver received the publisher's device grant")
	}
}
