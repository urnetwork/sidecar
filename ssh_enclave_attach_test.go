//go:build !ios_extension && !sidecar_http && !js

// The actual SSH handshake with an admitted agents' writer, a device
// and signed synthetic TDX evidence. No listener or machine is needed.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Admit a real signed agents' row and register the same Ed25519 key
// that its original provisioning evidence verified.
func testSshIncarnation(t *testing.T) (*testSshDevices, *testEnclaveVerifyWorld, *sshEnclaveInstance) {
	t.Helper()
	caller := newTestSshDevices(t)
	network := caller.net
	device := network.incarnation("attach agents")
	_, provision := testEnclaveBootstrap(t)
	provision.NetworkId, provision.SidecarId = network.networkId, network.sponsorDevice.sidecarId
	bootstrap, err := NewEnclaveBootstrap(provision, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	network.mustPost(network.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		network.enclaveAdmission(device, network.member, provision.EnclaveId))
	key := testConfigDeviceKey("measured host key")
	public := key.Public().(ed25519.PublicKey)
	testFileSshKey(network, device, testConfigId("measured agents key"), public)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuTdx, bootstrap)
	world.keys.SshHostPublicKey = public
	world.provider.Schemes = append(world.provider.Schemes, ComputePolicySchemeEnclaveSession)
	verified, err := world.verifier.Verify(t.Context(), world.args(world.evidence(world.nonce, bootstrap, world.keys, nil)))
	if err != nil {
		t.Fatal(err)
	}
	host := &sshEnclaveInstance{
		id: provision.EnclaveId, network: provision.NetworkId, device: device.sidecarId,
		incarnation: provision.Incarnation, bootstrap: bootstrap, keys: verified.Keys, result: verified.Result,
	}
	caller.server.local.device, caller.server.local.signer = device.sidecarId, signer
	caller.server.enclave = host
	caller.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
		report, err := AttestReportDataEnclaveSession(nonce, exchange)
		if err != nil {
			return nil, err
		}
		world.tdx.body.reportData = report
		return &protocol.EnclaveEvidenceAnswer{Evidence: world.tdx.quote(4)}, nil
	}
	return caller, world, host
}

// Verify the full session and refuse missing or misbound evidence
// before signing an origin or executing a command.
func TestSshEnclaveSessionAdmission(t *testing.T) {
	caller, world, host := testSshIncarnation(t)
	quote := caller.server.quote
	for _, mode := range []string{"missing", "other session", "current"} {
		caller.server.quote = quote
		switch mode {
		case "missing":
			caller.server.quote = nil
		case "other session":
			caller.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
				return quote(ctx, nonce, []byte("different session"))
			}
		}
		signed := false
		sign := func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
			signed = true
			return caller.sign(statement)
		}
		ctx, conn, done := caller.connect(t)
		args, err := caller.local.openAttachChannel(ctx, conn, host.device, Id{}, sign, HarnessPersonOrigin(), false, host, world.verifier)
		if mode != "current" {
			if err == nil || args != nil || signed || <-done == nil || len(caller.receipts) != 0 {
				t.Fatal("evidence failure admitted a session", mode)
			}
			continue
		}
		if err != nil || !signed || !args.enclaveEntry {
			t.Fatal("admitted session failed", err)
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := session.listAgents(ctx)
		session.Close()
		if err != nil || len(rows) != 1 || rows[0].Id != caller.agent.id {
			t.Fatal("missing verified agent listing", err)
		}
		if err := <-done; err != nil || len(caller.receipts) != 2 {
			t.Fatal("missing paired receipts", err)
		}
	}
}

// A matching key on a former incarnation cannot authorize the new one.
func TestSshEnclaveSettingsBindSelectedIncarnation(t *testing.T) {
	_, world, host := testSshIncarnation(t)
	keys, err := proto.Marshal(host.keys)
	if err != nil {
		t.Fatal(err)
	}
	result, err := proto.Marshal(host.result)
	if err != nil {
		t.Fatal(err)
	}
	last := &EnclaveProvisionState{
		Step: EnclaveStepRunning, SidecarId: &host.device, Incarnation: host.incarnation,
		Keys: keys, Attestation: result, Bootstrap: host.bootstrap,
	}
	file := &EnclaveSettingsFile{
		EnclaveId: host.id, Name: "test", Role: "agents", Provider: host.result.GetProvider(),
		Label: host.result.GetLabel(), Incarnations: []*EnclaveProvisionState{last},
	}
	target := RemoteHarnessTarget{
		NetworkId: host.network, writer: host.device, Name: "enclave:test",
		EnclaveId: host.id, Incarnation: host.incarnation,
	}
	if _, err := sshEnclaveFromSettings(file, target, world.verifier.formats); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*EnclaveSettingsFile){
		func(file *EnclaveSettingsFile) { file.Role = "indexer" },
		func(file *EnclaveSettingsFile) { file.Name = "other" },
		func(file *EnclaveSettingsFile) { file.Provider = "another" },
		func(file *EnclaveSettingsFile) {
			file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: host.incarnation + 1})
		},
	} {
		other := *file
		edit(&other)
		if _, err := sshEnclaveFromSettings(&other, target, world.verifier.formats); err == nil {
			t.Fatal("stale or substituted settings authorized a connection")
		}
	}
}

// Admission to this endpoint confers no ordinary ACL subject class or
// right to a different enclave, even under the same sponsor.
func TestSshEnclaveOnlyAdmittedSponsor(t *testing.T) {
	caller, _, host := testSshIncarnation(t)
	state, at := caller.local.registry.current()
	acl := testConsentReplayAcl(t, state)
	source := AclSidecarSubject(caller.local.device)
	destination := AclSidecarSubject(host.device)
	now := aclTime(at)
	if !acl.allowsSponsorAttach(source, destination, host.id, now) ||
		acl.sidecarState(host.device).valid || acl.allowsSponsorAttach(source, destination, NewId(), now) ||
		acl.allowsSponsorAttach(AclSidecarSubject(caller.net.owner.sidecarId), destination, host.id, now) ||
		acl.allowsSponsorAttach(source, destination, host.id, aclTime(state.SidecarRow(host.device).GetNotAfter())) {
		t.Fatal("the sponsor grant widened or lost its current incarnation")
	}
	source.Deny = AclReasonAbuseHalt
	if acl.allowsSponsorAttach(source, destination, host.id, now) {
		t.Fatal("caller denial ignored")
	}
	source.Deny = 0
	destination.Deny = AclReasonAbuseHalt
	if acl.allowsSponsorAttach(source, destination, host.id, now) {
		t.Fatal("destination denial ignored")
	}
}
