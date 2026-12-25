//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Every statement an EvsClient, the mail repos or the vault files for a repo.
func testRepoStatements() map[bridge.SignedType]proto.Message {
	repoId, subject := NewId().Bytes(), NewId().Bytes()
	return map[bridge.SignedType]proto.Message{
		bridge.SignedType_SIGNED_REPO_CREATE:  &protocol.RepoCreate{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_MAILBOX},
		bridge.SignedType_SIGNED_REPO_DELETE:  &protocol.RepoDelete{RepoId: repoId, DeletionId: NewId().Bytes()},
		bridge.SignedType_SIGNED_REPO_RESTORE: &protocol.RepoRestore{RepoId: repoId, DeletionId: NewId().Bytes()},
		bridge.SignedType_SIGNED_REPO_ADMIN:   &protocol.RepoAdmin{RepoId: repoId, SidecarId: subject, Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD},
		bridge.SignedType_SIGNED_REPO_GRANT:   &protocol.RepoGrant{RepoId: repoId, Subject: subject, Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER},
		bridge.SignedType_SIGNED_REPO_REVOKE:  &protocol.RepoRevoke{RepoId: repoId, Subject: subject},
		bridge.SignedType_SIGNED_EVS_SHARE:    &protocol.EvsShare{RepoId: repoId, Subject: subject},
	}
}

// A daemon's poster over sidecar, with check for the person's presence. No statement of these tests is posted, so its
// follower's client is never asked.
func testDaemonStatementPoster(sidecar *Sidecar, check SidecarPresenceCheck) EvsFileStatementFunction {
	return sidecar.StatementPoster(&StatementPosterArgs{
		Config:   func() *ConfigClient { return &ConfigClient{} },
		Origin:   DaemonStatementOrigin,
		Presence: func() SidecarPresenceCheck { return check },
	})
}

// Through the daemon's own dispatch, an agent's program files no repo's statement: not by a call it says is confirmed,
// nor by one it doesn't. A person's call files none either until it is confirmed.
func TestAnAgentsProgramFilesNoRepoStatement(t *testing.T) {
	sidecar, _, api := newActTestSidecar(t)
	poster := testDaemonStatementPoster(sidecar, nil)
	runs := &testContentRuns{}
	daemon := newTestRuledDaemon(t, runs)
	var origin SidecarActOrigin
	refusals := map[bridge.SignedType]error{}
	// a method any program may call: what the guard refuses outright never comes this far
	if err := daemon.RegisterMethod(&DaemonMethod{Name: "evs.versioning", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		origin = DaemonStatementOrigin(ctx)
		if origin != SidecarActConfirmed {
			for kind, statement := range testRepoStatements() {
				refusals[kind] = poster(ctx, kind, statement)
			}
		}
		return nil, nil
	}}); err != nil {
		t.Fatal(err)
	}
	for _, runs.under = range []bool{true, false} {
		for _, confirmed := range []bool{true, false} {
			clear(refusals)
			origin = 0
			response := dispatchTestFrom(daemon, DaemonModeControl, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"evs.versioning","ur_confirmed":%t}`, confirmed), 4242)
			if response.Error != nil {
				t.Fatalf("%+v", response.Error)
			}
			if confirmed && !runs.under {
				if origin != SidecarActConfirmed {
					t.Errorf("a person's confirmed call files as %d", origin)
				}
				continue
			}
			if origin != SidecarActUnconfirmed || len(refusals) != len(testRepoStatements()) {
				t.Errorf("under a harness %t, confirmed %t: files as %d, %d statements tried", runs.under, confirmed, origin, len(refusals))
			}
			for kind, err := range refusals {
				if !errors.Is(err, ErrSidecarActMode) {
					t.Errorf("under a harness %t, confirmed %t: %s: %v", runs.under, confirmed, kind, err)
				}
			}
		}
	}
	if posts := api.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements were posted", len(posts))
	}
}

// A call that an agent may confirm, as a cloud session's own sign-in, never files as the person's, and an MCP session's
// or a hook's never does whatever it says.
func TestAnAgentsConfirmedCallFilesAsNoPersons(t *testing.T) {
	const name = "evs.delete"
	runs := &testContentRuns{under: true}
	daemon := newTestRuledDaemon(t, runs)
	held, had := daemonAgentConfirms[name]
	daemonAgentConfirms[name] = "this test's"
	t.Cleanup(func() {
		delete(daemonAgentConfirms, name)
		if had {
			daemonAgentConfirms[name] = held
		}
	})
	var origin SidecarActOrigin
	if err := daemon.RegisterMethod(&DaemonMethod{Name: name, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		origin = DaemonStatementOrigin(ctx)
		return nil, nil
	}}); err != nil {
		t.Fatal(err)
	}
	for _, vector := range []struct {
		under bool
		want  SidecarActOrigin
	}{{under: true, want: SidecarActUnconfirmed}, {under: false, want: SidecarActConfirmed}} {
		runs.under, origin = vector.under, 0
		response := dispatchTestFrom(daemon, DaemonModeControl, `{"jsonrpc":"2.0","id":1,"method":"evs.delete","ur_confirmed":true}`, 4242)
		if response.Error != nil || origin != vector.want {
			t.Errorf("under a harness %t: files as %d, %+v", vector.under, origin, response.Error)
		}
	}
	runs.under = false
	for mode, want := range map[string]SidecarActOrigin{DaemonModeMcp: SidecarActMcp, DaemonModeHook: SidecarActHook} {
		call := &DaemonCall{daemon: daemon, Hello: &DaemonHello{Mode: mode, PeerPid: 4242}, Confirmed: true}
		if got := call.statementOrigin(t.Context(), "evs.status"); got != want {
			t.Errorf("mode %s files as %d", mode, got)
		}
	}
}

// A person's yes ends with its call: work the call started, and that goes on after the answer, files nothing under it.
// A context that names nobody files nothing, and the device's own upkeep names itself.
func TestAPersonsYesEndsWithItsCall(t *testing.T) {
	daemon := newTestRuledDaemon(t, &testContentRuns{})
	var called context.Context
	if err := daemon.RegisterMethod(&DaemonMethod{Name: "evs.delete", Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		called = ctx
		return DaemonStatementOrigin(ctx) == SidecarActConfirmed, nil
	}}); err != nil {
		t.Fatal(err)
	}
	response := dispatchTestFrom(daemon, DaemonModeControl, `{"jsonrpc":"2.0","id":1,"method":"evs.delete","ur_confirmed":true}`, 4242)
	if response.Error != nil || string(response.Result) != "true" {
		t.Fatalf("%s, %+v", response.Result, response.Error)
	}
	for what, ctx := range map[string]context.Context{"the call's": called, "work that outlives it": context.WithoutCancel(called), "nobody's": t.Context()} {
		if origin := DaemonStatementOrigin(ctx); origin != SidecarActUnconfirmed {
			t.Errorf("%s context files as %d", what, origin)
		}
	}
	if origin := DaemonStatementOrigin(withStatementUpkeep(t.Context())); origin != SidecarActConfirmed {
		t.Errorf("the device's upkeep files as %d", origin)
	}
}

// Where the log asks for the person's presence, a poster that can ask nobody files nothing and says why, and so does
// one whose person refuses.
func TestStatementPosterAsksForThePerson(t *testing.T) {
	sidecar, authority, api := newActTestSidecar(t)
	// a log with no presence key asks for none
	addTestPresenceKey(t, authority)
	authority.covered[bridge.SignedType_SIGNED_REPO_DELETE] = true
	refused := errors.New("the person said no")
	asked := 0
	for what, check := range map[string]SidecarPresenceCheck{
		"nobody to ask": nil,
		"a no": func([]byte) (*bridge.WebAuthnEvidence, error) {
			asked += 1
			return nil, refused
		},
	} {
		ctx, end := withStatementCall(t.Context(), SidecarActConfirmed)
		err := testDaemonStatementPoster(sidecar, check)(ctx, bridge.SignedType_SIGNED_REPO_DELETE, testRepoStatements()[bridge.SignedType_SIGNED_REPO_DELETE])
		end()
		if !errors.Is(err, ErrSidecarActPresence) || (check != nil) != errors.Is(err, refused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if posts := api.postsSoFar(); asked != 1 || len(posts) != 0 {
		t.Errorf("asked %d times, %d statements posted", asked, len(posts))
	}
}
