//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Use the existing sealed-inbox test world, checking the vault write option
// and reporting the resulting versioning on reads.
type testAttachedVaultRepo struct {
	AgentsRepoAccess
	t *testing.T
	// the network can't hold versionless files yet
	kept bool
}

// See agentsLatestVersioning.
func (self *testAttachedVaultRepo) KeepsVersions() bool {
	return self.kept
}

// Inspect the actual write options before giving the test repo the change.
func (self *testAttachedVaultRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	self.t.Helper()
	if len(args.Writes) != 1 || args.AgentId != nil || args.Tainted || args.LimitedUse {
		self.t.Fatal("unexpected writer")
	}
	options, ok := args.Writes[0].Options.(*EvsWriteOptions)
	if want, _ := agentsLatestVersioning(self); !ok || options.Versioning != want {
		self.t.Fatal("the device file isn't written as the network holds it")
	}
	return self.AgentsRepoAccess.WritePaths(ctx, args)
}

// Preserve what the test repo reports about each push while adding its file setting.
func (self *testAttachedVaultRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	self.t.Helper()
	if !args.Provenance || args.MaxByteCount <= 0 {
		self.t.Fatal("unbounded or unsigned read")
	}
	info, err := self.AgentsRepoAccess.ReadHead(ctx, args, out)
	if err == nil {
		info.Versioning = uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
		if self.kept {
			info.Versioning = uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
		}
	}
	return info, err
}

// Give a reader and a writer access to the same test member’s vault.
func testAttachedVault(t *testing.T, client *AgentsClient) *attachedVault {
	t.Helper()
	place, err := client.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	paths, err := parseAttachedPaths(attachedRelease)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range paths.Paths {
		if row.Path == "hook" {
			row.State = "pass"
		}
	}
	return &attachedVault{agents: client, place: place, paths: paths, repo: &testAttachedVaultRepo{AgentsRepoAccess: client.args.Repo(testConfigId("vault")), t: t}}
}

// An open fixture session with two effort choices.
func testAttachedSession() *attachedSession {
	return &attachedSession{Agent: "fix", Harness: "claude", Version: "2.1.334", Session: "session", Label: "project", Idle: true, Permissions: "ask",
		Path: "hook", Models: []*attachedModel{{Id: "claude-opus-5-5", Name: "Opus 5.5", Efforts: []string{"low", "max"}, By: "subagent"}}}
}

// Exercise exact expiry boundaries, cross-device replacement and the last relay closing.
func TestAttachedDeviceOffers(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	dark := testAttachedVault(t, env.laptop)
	dark.paths, _ = parseAttachedPaths(attachedRelease)
	if err := dark.publish(ctx, "laptop", []*attachedSession{testAttachedSession()}); err == nil {
		t.Fatal("open ledger row published an offer")
	}
	now := env.world.clock.Now()
	session := testAttachedSession()
	publish := func(sessions ...*attachedSession) {
		t.Helper()
		if err := writer.publish(ctx, "laptop", sessions); err != nil {
			t.Fatal(err)
		}
	}
	check := func(count int, stale bool) {
		t.Helper()
		offers, err := reader.offers(ctx)
		if err != nil || len(offers) != count || count == 1 && (offers[0].stale != stale || offers[0].hostId != env.world.laptop) {
			t.Fatalf("got %#v, %v", offers, err)
		}
	}
	publish(session)
	check(1, false)
	env.world.clock.Set(now.Add(75*time.Minute - time.Millisecond))
	check(1, false)
	env.world.clock.Set(now.Add(75 * time.Minute))
	check(1, true)
	env.world.clock.Set(now.Add(24 * time.Hour))
	check(0, false)
	publish(session)
	check(1, false)
	// Neither another member nor another one of this member's devices can
	// substitute its session on the first device's path.
	repo := writer.repo.(*testAttachedVaultRepo).AgentsRepoAccess.(*testAgentsRepoAs).repo
	path := attachedFilePath(env.world.laptop)
	bytes := repo.newest(path).data
	repo.put(env.world.phone, path, bytes)
	check(0, false)
	repo.put(env.world.otherDevice, path, bytes)
	check(0, false)
	publish(session)
	check(1, false)
	publish()
	check(0, false)
}
