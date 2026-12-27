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
	// The writes of the device's offers so far.
	writeCount int
}

// Inspect the actual write options before giving the test repo the change.
func (self *testAttachedVaultRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	self.t.Helper()
	if len(args.Writes) != 1 || args.AgentId != nil || args.Tainted || args.LimitedUse {
		self.t.Fatal("unexpected writer")
	}
	options, ok := args.Writes[0].Options.(*EvsWriteOptions)
	if !ok || options.Versioning != EvsVersioningOff {
		self.t.Fatal("device file retained old versions")
	}
	self.writeCount += 1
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

// A device's clock that is wrong by a set time.
type testAttachedWrongClock struct {
	Clock
	wrong time.Duration
}

func (self *testAttachedWrongClock) Now() time.Time {
	return self.Clock.Now().Add(self.wrong)
}

// D-HARN-21. A laptop whose clock is hours or days wrong still writes its file every 30 minutes. Both devices go by the
// sequencer's time there, so its sessions show as open while it writes, however wrong its clock is, and grey 75 minutes
// after it stopped, not again when the hour its clock showed comes round.
func TestAttachedOffersGoByTheSequencersTime(t *testing.T) {
	for _, wrong := range []time.Duration{-48 * time.Hour, -2 * time.Hour, 2 * time.Hour, 48 * time.Hour} {
		env := newTestAgentThreadEnv(t)
		ctx := t.Context()
		writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
		now := env.world.clock.Now()
		writer.agents.clock = &testAttachedWrongClock{Clock: env.world.clock, wrong: wrong}
		writer.fileClock, reader.fileClock = env.world.clock, env.world.clock
		if err := writer.publish(ctx, "laptop", []*attachedSession{testAttachedSession()}); err != nil {
			t.Fatal(err)
		}
		for _, read := range []struct {
			after time.Duration
			stale bool
		}{{}, {after: 74 * time.Minute}, {after: 76 * time.Minute, stale: true}, {after: 3 * time.Hour, stale: true}} {
			env.world.clock.Set(now.Add(read.after))
			if offers, err := reader.offers(ctx); err != nil || len(offers) != 1 || offers[0].stale != read.stale {
				t.Errorf("a laptop %s wrong, %s after it wrote: %d offers, want one, closed %t: %v", wrong, read.after, len(offers), read.stale, err)
			}
		}
	}
}

// D-HARN-21. The laptop dates its file by its own clock. One that runs ahead of the phone's hid every session it offers
// for as long as it is ahead, after each write. A file is as old as its time is far from now, either way, so a clock
// that is hours wrong greys the sessions and one a day wrong offers none.
func TestAttachedOffersOfAWriterWhoseClockIsAhead(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	writer, reader := testAttachedVault(t, env.laptop), testAttachedVault(t, env.phone)
	now := env.world.clock.Now()
	for _, written := range []struct {
		ahead time.Duration
		count int
		stale bool
	}{
		{ahead: time.Second, count: 1},
		{ahead: 10 * time.Minute, count: 1},
		{ahead: 75*time.Minute - time.Second, count: 1},
		{ahead: 75 * time.Minute, count: 1, stale: true},
		{ahead: 24 * time.Hour},
	} {
		env.world.clock.Set(now.Add(written.ahead))
		if err := writer.publish(ctx, "laptop", []*attachedSession{testAttachedSession()}); err != nil {
			t.Fatal(err)
		}
		env.world.clock.Set(now)
		offers, err := reader.offers(ctx)
		if err != nil || len(offers) != written.count || 0 < written.count && offers[0].stale != written.stale {
			t.Errorf("a laptop %s ahead offers %d sessions, want %d (closed: %t): %v", written.ahead, len(offers), written.count, written.stale, err)
		}
	}
}
