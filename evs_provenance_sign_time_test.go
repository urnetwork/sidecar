//go:build !ios_extension

// EVS attribution when selecting the agent's subkey advances the writer's clock.
package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"
)

// Gives each successive clock read a distinct millisecond without real-time waits.
type evsProvenanceTestClock struct {
	*evsTestClock
}

// Samples and advances the clock shared by the writer and signer.
func (self *evsProvenanceTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(time.Millisecond)
	return self.now
}

// The carrying statement and a freshly minted or renewed certificate must agree on the write's time.
func TestEvsProvenanceVerifiesAfterAgentSubkeyMintAndRenewal(t *testing.T) {
	world := newEvsTestWorld(t)
	sidecar, instance, keys := newIdentityTestSidecar(t)
	identity := sidecar.currentIdentity()
	world.signer = &evsTestSigner{sidecarId: identity.SidecarId, privateKey: ed25519.NewKeyFromSeed(keys.identitySeed)}
	world.config.identityKeys = map[Id][]byte{identity.SidecarId: identity.IdentityPublicKey}
	world.config.writers = []Id{identity.SidecarId}
	world.config.readers = []Id{identity.SidecarId}
	server := newEvsTestPushServer(t, world)
	server.know("first.md", "renewed.md", "indexed.md")
	transport := &evsTestTransport{handler: server}
	clock := &evsProvenanceTestClock{evsTestClock: newEvsTestClock()}
	sidecar.instance, sidecar.networkId = instance, &identity.NetworkId
	sidecar.settings.EvsUrl = "https://evs.example"
	// at the format's most, a new certificate covers no time before its mint
	sidecar.settings.AgentSubkeys.Lifetime = sidecar.settings.AgentSubkeys.MaxLifetime
	sidecar.sidecarApi = &SidecarApi{transport: transport}
	sidecar.clock = clock
	// a certificate with no slack before its making, so that a write timed first has to be planned again
	sidecar.settings.AgentSubkeys.Lifetime = sidecar.settings.AgentSubkeys.MaxLifetime
	gkm := newEvsTestWriteGkm()
	args, err := sidecar.EvsClientArgs(gkm, func() GkmAuthView { return world.config }, nil)
	if err != nil {
		t.Fatal(err)
	}
	args.ServiceToken = (&evsTestTokens{}).token
	args.ForgetServiceToken = nil
	writer, err := NewEvsClient(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	reader := world.reader(t, evsTestId("subkey time reader"))
	reader.client.args.Gkm = gkm
	reader.client.http.transport = wrapSidecarApiTransport(transport)
	ctx := context.Background()
	agentId := evsTestId("writing agent")
	writeAndRead := func(path string, agentId Id) {
		t.Helper()
		if _, err := writer.Repo(world.repoId).WritePaths(ctx, &EvsWritePathsArgs{
			AgentId: &agentId,
			Tainted: true,
			Writes:  []*EvsPathWrite{{Path: path, Content: bytes.NewReader([]byte("The agent recorded a reply.\n"))}},
		}); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		read, err := reader.client.Repo(world.repoId).Provenance(ctx, &EvsReadArgs{Path: path})
		if err != nil || read.State != EvsProvenanceVerified || read.AgentId == nil || *read.AgentId != agentId || !read.Tainted || read.Refused {
			t.Errorf("provenance of %s: %+v, %v", path, read, err)
		}
	}
	writeAndRead("first.md", agentId)
	firstCert, err := sidecar.AgentSubkey(agentId)
	if err != nil {
		t.Fatal(err)
	}
	clock.advance(sidecar.settings.AgentSubkeys.Lifetime - sidecar.settings.AgentSubkeys.RenewBefore)
	writeAndRead("renewed.md", agentId)
	renewedCert, err := sidecar.AgentSubkey(agentId)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstCert.KeyId, renewedCert.KeyId) {
		t.Fatal("the second write did not renew the subkey")
	}

	// The in-ref index writer fixes the timestamp before the builder selects a certificate.
	server.format2 = true
	for _, client := range []*EvsClient{writer, reader.client} {
		client.SetFormat2Source(func() bool { return true })
		client.EnableFormat2Reader()
	}
	index := testIndexWriterOn(t, &evsTestWriter{test: &evsTestClient{client: writer, clock: clock.evsTestClock}}, testNewIndexRef())
	plannedTimes := []int64{}
	writer.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
		if err := index.Prepare(ctx, plan); err != nil {
			return err
		}
		for _, write := range plan.indexWrites {
			server.know(write.Path)
		}
		plannedTimes = append(plannedTimes, plan.SignedTimeMs)
		return nil
	})
	writeAndRead("indexed.md", evsTestId("indexed writing agent"))
	if len(plannedTimes) != 2 || plannedTimes[0] == 0 || plannedTimes[1] <= plannedTimes[0] {
		t.Fatalf("expected a fresh index plan after selecting the certificate, timestamps %v", plannedTimes)
	}
	if len(world.commits) != 3 {
		t.Fatalf("expected one commit per write, got %d", len(world.commits))
	}
	if timeMs := world.commits[2].parsed.Push.GetTimeMs(); timeMs != plannedTimes[1] {
		t.Fatalf("the indexed statement's time is %d, want %d", timeMs, plannedTimes[1])
	}
}
