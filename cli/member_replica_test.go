//go:build !ios_extension && !sidecar_http && !js

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A signed-in app opens a previously provisioned network through its stock replica.
// The config and application readers must both decrypt the real EVS head with the
// generation kept by the enrolled instance, including after a full process restart.
func TestMemberReplicaReadsTheEnrolledNetworksEncryptedHeadAfterRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, testUrHostedEnginesSettings())
	instance, err := net.StartInstance("member", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	memberId := sidecar.NewId()
	engines.Api().SetPersonalOwner(networkId, memberId)
	provisioned, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: running, Gkm: keys, OwnerMemberId: memberId}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Provision a normal shared file before the app joins. Its own EVS reader must establish the searchable name.
	startUrConfigFollower(running, sidecar.NewNoopLogger())
	initial, err := running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fileRepo, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	tip := initial.Pin()
	evs, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	const path = "app-orchard.txt"
	content := []byte("the enrolled member's file")
	if _, err := evs.Repo(fileRepo).Write(ctx, &sidecar.EvsWriteArgs{Path: path, Content: bytes.NewReader(content), Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if err := instance.Restart(); err != nil {
		t.Fatal(err)
	}
	running = instance.Sidecar(networkId)
	open := func(running *sidecar.Sidecar) *sidecar.MemberReplica {
		t.Helper()
		replica, err := running.OpenMemberReplica(ctx)
		if err != nil {
			t.Fatal(err)
		}
		again, err := running.OpenMemberReplica(ctx)
		if err != nil || again != replica {
			t.Fatalf("the enrolled host opened a second replica: %v", err)
		}
		client, err := running.ConfigFollower().WaitStanding(ctx)
		if err != nil {
			t.Fatalf("the enrolled config head: %v (%+v)", err, running.ConfigFollower().Status())
		}
		if _, err := client.WaitFor(ctx, tip.GetVersion()); err != nil {
			t.Fatal(err)
		}
		config, evs := replica.Config(), replica.Evs()
		// the member's vault, which the replica makes, moves the network's log on
		if config == nil || evs == nil || config.Pin().GetVersion() < tip.GetVersion() {
			t.Fatal("the public clients did not open on the verified pin")
		}
		var content bytes.Buffer
		_, err = evs.Repo(provisioned.ConfigRepoId).ReadHead(ctx, &sidecar.EvsReadArgs{Path: sidecar.ConfigHeadGenesisPath}, &content)
		if err != nil || !bytes.Equal(content.Bytes(), provisioned.Bootstrap.SignedGenesis) {
			t.Fatalf("the public file read: %v", err)
		}
		return replica
	}
	first := open(running)
	// The replica makes the member's vault, and a search shows a file's name only at the policy it was read at. Read the
	// file once the network's log rests.
	(&testMemberVaultWorld{t: t, ctx: ctx, net: net, engines: engines, networkId: networkId, memberId: memberId}).awaitVault(running)
	fileRequest := &sidecar.SearchRequest{Text: "orchard", Repos: []sidecar.Id{fileRepo}}
	if _, err := first.Evs().Repo(fileRepo).ReadHead(ctx, &sidecar.EvsReadArgs{Path: path}, io.Discard); err != nil {
		t.Fatal(err)
	}
	assertFile := func(running *sidecar.Sidecar) {
		t.Helper()
		hits := hostedSearchHits(t, ctx, running, fileRequest)
		if len(hits) != 1 || hits[0].Path != path || hits[0].Signer != running.Identity().SidecarId {
			t.Fatalf("the app's verified file: %+v", hits)
		}
	}
	assertFile(running)
	request := &sidecar.SearchRequest{Text: "genesis", Repos: []sidecar.Id{provisioned.ConfigRepoId}}
	if hits := hostedSearchHits(t, ctx, running, request); len(hits) != 0 {
		t.Fatal("an app search exposed its config repository")
	}
	instance.Instance().Lock()
	if _, err := running.Search(ctx, request); err == nil {
		t.Fatal("the locked app opened a search")
	}
	if first.Config() != nil || first.Evs() != nil {
		t.Fatal("the locked instance still served member data")
	}
	if err := instance.Restart(); err != nil {
		t.Fatal(err)
	}
	if first.Config() != nil || first.Evs() != nil || running.MemberReplica() != nil {
		t.Fatal("the closed host still publishes the old replica")
	}
	restarted := instance.Sidecar(networkId)
	second := open(restarted)
	assertFile(restarted)
	if hits := hostedSearchHits(t, ctx, restarted, request); len(hits) != 0 {
		t.Fatal("a restarted app search exposed its config repository")
	}
	restarted.Close()
	if second.Config() != nil || second.Evs() != nil || restarted.MemberReplica() != nil {
		t.Fatal("the host still serves its replica after Close")
	}
}

// The daemon writes a versionless file under its network's rollout. After rollback and a full restart, the
// app replica still verifies that file while the same explicit versionless write is refused.
func TestHostedEvsRolloutWritesAndReadsAcrossRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	settings := testUrHostedEnginesSettings()
	settings.EvsInstanceFormat = sidecar.EvsRepoFormat2
	engines := enginenet.NewEngines(t, net, settings)
	instance, err := net.StartInstance("member", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	setRollout := func(on bool) {
		t.Helper()
		text := fmt.Sprintf("sidecar:\n  evs:\n    enabled: true\n    networks: [%s]\n  gkm:\n    enabled: true\n    networks: [%s]\n  format2:\n    enabled: %t\n    networks: [%s]\n", networkId, networkId, on, networkId)
		if err := net.Fakes().Gates.Set(text); err != nil {
			t.Fatal(err)
		}
	}
	setRollout(true)
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: running, Gkm: keys, OwnerMemberId: sidecar.NewId()}, nil); err != nil {
		t.Fatal(err)
	}
	startUrConfigFollower(running, sidecar.NewNoopLogger())
	if _, err := running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	daemon, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	waitRollout := func(client *sidecar.EvsClient, want bool) {
		t.Helper()
		for {
			// The reader arms its next fetch after publishing its result.
			_, changed := net.Clock().WatchTimers()
			if on, known := client.Format2Gate(); known && on == want {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("host never observed the authenticated rollout %t: %v", want, ctx.Err())
			case <-changed:
			}
		}
	}
	waitRollout(daemon, true)
	repoId, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	const content = "versionless member data"
	write := func(client *sidecar.EvsClient) error {
		_, err := client.Repo(repoId).Write(ctx, &sidecar.EvsWriteArgs{
			Path: "note", Content: strings.NewReader(content), Size: int64(len(content)), Versioning: sidecar.EvsVersioningOff,
		})
		return err
	}
	if err := write(daemon); err != nil {
		t.Fatalf("daemon's format-2 write: %v", err)
	}
	setRollout(false)
	if err := instance.Restart(); err != nil {
		t.Fatal(err)
	}
	if _, known := daemon.Format2Gate(); known {
		t.Fatal("the old daemon retained authenticated rollout after restart")
	}
	running = instance.Sidecar(networkId)
	replica, err := running.OpenMemberReplica(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	member := replica.Evs()
	if member == nil {
		t.Fatal("member did not open its signed network")
	}
	waitRollout(member, false)
	var read bytes.Buffer
	if _, err := member.Repo(repoId).ReadHead(ctx, &sidecar.EvsReadArgs{Path: "note"}, &read); err != nil || read.String() != content {
		t.Fatalf("member's verified read after rollback: %q, %v", read.String(), err)
	}
	if err := write(member); !errors.Is(err, sidecar.ErrEvsFormatUnsupported) {
		t.Fatalf("member's explicit format-2 write outside rollout: %v", err)
	}
}

// The rules that ur admin versioning saves reach the writers of the daemon and of the app's replica, with nothing set on
// their clients by hand: a new file under the network's rule keeps no older version, a file that stands keeps its
// setting, and a repo's own rules replace the network's, in the daemon and after a restart in the app.
func TestVersioningRulesReachTheDaemonsAndTheAppsWrites(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	settings := testUrHostedEnginesSettings()
	settings.EvsInstanceFormat = sidecar.EvsRepoFormat2
	engines := enginenet.NewEngines(t, net, settings)
	instance, err := net.StartInstance("member", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	gates := fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%[1]s]}\n  gkm: {enabled: true, networks: [%[1]s]}\n  format2: {enabled: true, networks: [%[1]s]}\n", networkId)
	if err := net.Fakes().Gates.Set(gates); err != nil {
		t.Fatal(err)
	}
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: running, Gkm: keys, OwnerMemberId: sidecar.NewId()}, nil); err != nil {
		t.Fatal(err)
	}
	startUrConfigFollower(running, sidecar.NewNoopLogger())
	if _, err := running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	daemon, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	waitFormat2 := func(client *sidecar.EvsClient) {
		t.Helper()
		for {
			_, changed := net.Clock().WatchTimers()
			if on, known := client.Format2Gate(); known && on {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("the host never saw the format-2 gate: %v", ctx.Err())
			case <-changed:
			}
		}
	}
	waitFormat2(daemon)
	createRepo := func() sidecar.Id {
		t.Helper()
		repoId, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
		if err != nil {
			t.Fatal(err)
		}
		return repoId
	}
	repoId, ownRepoId := createRepo(), createRepo()
	write := func(client *sidecar.EvsClient, repoId sidecar.Id, path string) {
		t.Helper()
		if _, err := client.Repo(repoId).Write(ctx, &sidecar.EvsWriteArgs{Path: path, Content: strings.NewReader(path), Size: int64(len(path))}); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	setting := func(client *sidecar.EvsClient, repoId sidecar.Id, directory string, name string) string {
		t.Helper()
		listing, err := client.Repo(repoId).List(ctx, &sidecar.EvsReadArgs{Path: directory, Settings: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range listing.Entries {
			if string(entry.Name) == name {
				return sidecar.EvsVersioningName(entry.Versioning)
			}
		}
		t.Fatalf("%s/%s is not listed", directory, name)
		return ""
	}
	off := func(glob string) *protocol.VersioningRules {
		return &protocol.VersioningRules{Rules: []*protocol.VersioningRule{{PathGlob: glob, Versioning: protocol.VersioningMode_VERSIONING_MODE_OFF}}}
	}

	// before any record the platform's rule holds, which keeps a small file's versions
	write(daemon, repoId, "logs/before")
	if err := running.SaveVersioningRules(ctx, off("logs/**"), sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	// the store learns the network's new head, as a server's does by itself
	if err := engines.Sync(ctx, networkId); err != nil {
		t.Fatal(err)
	}
	write(daemon, repoId, "logs/before")
	write(daemon, repoId, "logs/after")
	write(daemon, repoId, "media/after")
	if got := setting(daemon, repoId, "logs", "before"); got != sidecar.EvsVersioningOn {
		t.Errorf("a file that stood before the rule: %s", got)
	}
	if got := setting(daemon, repoId, "logs", "after"); got != sidecar.EvsVersioningOff {
		t.Errorf("a new file under the network's rule: %s", got)
	}
	if got := setting(daemon, repoId, "media", "after"); got != sidecar.EvsVersioningOn {
		t.Errorf("a new file that no rule matches: %s", got)
	}

	filer := sidecar.NewAclRepoVersioningFiler(running, keys.EnsureWritable)
	if err := filer.File(ctx, &sidecar.AclRepoVersioningRequest{RepoId: ownRepoId, Rules: off("media/**")}, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if err := engines.Sync(ctx, networkId); err != nil {
		t.Fatal(err)
	}
	tip := running.ConfigFollower().Client().State().Pin().GetVersion()
	own := func(client *sidecar.EvsClient, name string) {
		t.Helper()
		write(client, ownRepoId, "logs/"+name)
		write(client, ownRepoId, "media/"+name)
		if got := setting(client, ownRepoId, "logs", name); got != sidecar.EvsVersioningOn {
			t.Errorf("%s: the network's rule over a repo with its own: %s", name, got)
		}
		if got := setting(client, ownRepoId, "media", name); got != sidecar.EvsVersioningOff {
			t.Errorf("%s: a new file under the repo's own rule: %s", name, got)
		}
	}
	own(daemon, "daemon")

	if err := instance.Restart(); err != nil {
		t.Fatal(err)
	}
	running = instance.Sidecar(networkId)
	replica, err := running.OpenMemberReplica(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client, err := running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.WaitFor(ctx, tip); err != nil {
		t.Fatal(err)
	}
	member := replica.Evs()
	if member == nil {
		t.Fatal("the app did not open its signed network")
	}
	waitFormat2(member)
	write(member, repoId, "logs/app")
	if got := setting(member, repoId, "logs", "app"); got != sidecar.EvsVersioningOff {
		t.Errorf("the app's new file under the network's rule: %s", got)
	}
	own(member, "app")
}
