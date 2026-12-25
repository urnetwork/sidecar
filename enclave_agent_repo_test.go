//go:build !ios_extension && !sidecar_http && !js

// The one statement an agents' enclave files unasked (enclave_agent_repo.go): its agent's RepoCreate, over its real
// Sidecar's act on the test log.

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An agents' enclave files the RepoCreate of its own agent's repo by itself, with no person asked, while its admission
// stands, and nothing else.
func TestEnclaveFilesItsAgentReposCreateAlone(t *testing.T) {
	ctx := t.Context()
	net := newTestEnclaveAgentsNet(t)
	// its sponsor's vault, which an agents' enclave holds
	net.sponsorVaultRunner(true)
	incarnationId := testConfigId("agent repo filing incarnation")
	running := newTestBridgeFileSidecar(t, net.networkId, incarnationId)
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(net.timeMs)
	running.clock = clock
	api := &testBridgeFileApi{net: net.testConfigNet}
	sidecarApi, err := newSidecarApi(running.settings, api, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	sidecarApi.SetByJwt("a-synthetic-client-token-for-the-agent-repo")
	sidecarApi.setDpopSigner(func(method string, url string, ath string) (string, error) {
		return "a-synthetic-proof", nil
	})
	running.sidecarApi = sidecarApi
	t.Cleanup(running.InstallAuthority(&testBridgeFileAuthority{testActAuthority: newTestActAuthority(), net: net.testConfigNet}))
	create := func(label string) *protocol.RepoCreate {
		return &protocol.RepoCreate{RepoId: testConfigId(label).Bytes(), Kind: protocol.RepoKind_REPO_KIND_AGENT, LabelMac: testAgentRepoLabelMac(label)}
	}
	refuse := func(name string, kind bridge.SignedType, body proto.Message) {
		t.Helper()
		if err := running.fileEnclaveAgentRepo(ctx, kind, body); !errors.Is(err, ErrEvsNoStatementPoster) || len(api.posts) != 0 {
			t.Fatalf("%s: %v, %d posts", name, err, len(api.posts))
		}
	}
	refuse("a Sidecar following no config", bridge.SignedType_SIGNED_REPO_CREATE, create("builder"))
	testEnclaveDaemonFollow(t, running, net.testConfigNet)
	refuse("a sidecar never admitted", bridge.SignedType_SIGNED_REPO_CREATE, create("builder"))
	admit := net.enclaveAdmission(testConfigDevice{sidecarId: incarnationId, key: testConfigDeviceKey("agent repo filing incarnation")}, net.member, testConfigId("agent repo filing enclave"))
	admit.IdentityPublicKey = bytes.Clone(running.currentIdentity().IdentityPublicKey)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	clock.current = time.UnixMilli(net.timeMs)
	vault := create("a vault")
	vault.Kind, vault.LabelMac = protocol.RepoKind_REPO_KIND_VAULT, nil
	refuse("a vault's RepoCreate", bridge.SignedType_SIGNED_REPO_CREATE, vault)
	refuse("a RepoDelete", bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: testConfigId("builder").Bytes()})
	refuse("a RepoCreate under another type", bridge.SignedType_SIGNED_REPO_ADMIN, create("builder"))
	if !running.standsAsAgentsEnclave() {
		t.Fatal("the admitted incarnation does not stand")
	}

	if err := running.fileEnclaveAgentRepo(ctx, bridge.SignedType_SIGNED_REPO_CREATE, create("builder")); err != nil || len(api.posts) != 1 {
		t.Fatalf("its agent's repo: %v, %d posts", err, len(api.posts))
	}
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	if creatorId, ok := acl.AgentRepoEnclave(testConfigId("builder")); !ok || creatorId != incarnationId {
		t.Fatalf("the repo's creator: %v, %t", creatorId, ok)
	}
	if repoId, ok := acl.EnclaveAgentRepo(incarnationId, testAgentRepoLabelMac("builder")); !ok || repoId != testConfigId("builder") {
		t.Fatalf("the repo under its label: %v, %t", repoId, ok)
	}
	clock.current = time.UnixMilli(net.log.State().SidecarRow(incarnationId).GetNotAfter())
	if running.standsAsAgentsEnclave() {
		t.Error("an incarnation past its admission stands")
	}
}
