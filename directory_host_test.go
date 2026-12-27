//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// HostDirectory and FollowDirectory: whose log and evs client the directory stands on.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A grant whose post api did not answer is signed and goes again, so its decision is pending and never refused; one that
// api refuses is refused.
func TestDirectoryHostStatementAnswerLost(t *testing.T) {
	for answer, want := range map[string]error{"lost": ErrSidecarActPending, "refused": ErrSidecarActRefused} {
		sidecar, _, api := newActTestSidecar(t)
		api.answersNext(answer)
		body, err := proto.Marshal(&protocol.RepoGrant{Header: &bridge.StatementHeader{NotAfterMs: sidecar.clock.Now().Add(time.Hour).UnixMilli()}})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_REPO_GRANT), Body: body})
		if err != nil {
			t.Fatal(err)
		}
		position, err := (&directoryHost{sidecar: sidecar}).FileStatement(t.Context(), signed)
		if position != 0 || !errors.Is(err, want) || errors.Is(err, ErrSidecarActPending) == errors.Is(err, ErrSidecarActRefused) {
			t.Errorf("a grant whose answer was %s stands at %d with %v, want %v", answer, position, err, want)
		}
		pending, err := sidecar.pendingStatements()
		if err != nil || (len(pending) == 1) != (want == ErrSidecarActPending) {
			t.Errorf("a grant whose answer was %s leaves %d statements to post again: %v", answer, len(pending), err)
		}
	}
}

// A grant whose answer was lost is posted again by itself, and the directory hears of it once that post is answered, the
// log having taken the grant or refused it: not while the answer is lost again, and of nothing that an act signed.
func TestDirectoryHostHearsOnceItsGrantIsAnswered(t *testing.T) {
	heard := [][]byte{}
	goOn := directoryGrantAnswered
	t.Cleanup(func() { directoryGrantAnswered = goOn })
	directoryGrantAnswered = func(self *Sidecar, signed []byte) { heard = append(heard, signed) }
	for _, answer := range []string{"ok", "refused"} {
		sidecar, _, api := newActTestSidecar(t)
		heard = heard[:0]
		body, err := proto.Marshal(&protocol.RepoGrant{Header: &bridge.StatementHeader{NotAfterMs: sidecar.clock.Now().Add(time.Hour).UnixMilli()}})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_REPO_GRANT), Body: body})
		if err != nil {
			t.Fatal(err)
		}
		api.answersNext("lost", "lost", "lost", answer)
		if _, err := (&directoryHost{sidecar: sidecar}).FileStatement(t.Context(), signed); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a grant whose answer was lost: %v", err)
		}
		act, err := sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		if err := act.Add(bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{RepoId: NewId().Bytes(), Subject: NewId().Bytes()}); err != nil {
			t.Fatal(err)
		}
		if _, err := act.Run(t.Context(), nil); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("an act whose answer was lost: %v", err)
		}
		// the act's goes first, and its answer is lost once more; the directory's grant is answered
		if err := sidecar.PostPendingStatements(t.Context()); err == nil {
			t.Fatal("a post whose answer is lost answered no error")
		}
		if len(heard) != 1 || !bytes.Equal(heard[0], signed) {
			t.Fatalf("the directory hears of %d grants once the log answered %s", len(heard), answer)
		}
		if err := sidecar.PostPendingStatements(t.Context()); err != nil {
			t.Fatal(err)
		}
		if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 || len(heard) != 1 {
			t.Fatalf("%d statements pending, and the directory heard of %d: %v", len(pendings), len(heard), err)
		}
	}
}

// Ends a wait at the first line of a log that holds text.
type testHeardLogger struct {
	Logger
	text  string
	heard func()
}

func (self *testHeardLogger) Infof(format string, args ...any) {
	if strings.Contains(format, self.text) {
		self.heard()
	}
}

// An app's host takes up, as it starts, a decision that its last run left unfinished: it reads the directory for it, here
// one that no longer admits this device, which the log is told of. A daemon's host leaves that to its loop's first sync.
func TestFollowDirectoryTakesUpDecisionsAtAnAppsStart(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	networkId := testNetworkId
	ctx, cancel := context.WithTimeout(t.Context(), removeTestAwaitTimeout)
	defer cancel()
	heard := false
	sidecar := &Sidecar{instance: instance, settings: validSidecarSettings(), networkId: &networkId, log: &testHeardLogger{
		Logger: NewNoopLogger(), text: "a decision made before this start", heard: func() {
			heard = true
			cancel()
		},
	}}
	sidecar.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), IdentityPublicKey: make([]byte, bridge.SigningPublicKeySize)}
	ledger, err := sidecar.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := sidecar.settings.ClockOrReal().Now()
	intent := &directoryDecideIntent{Outcome: uint32(DirectoryOutcomeDenied), NotAfterMillis: now.Add(time.Hour).UnixMilli()}
	if err := NewDirectoryDecideJournal(ledger).append(NewId(), DirectoryDecideStepIntent, intent, NewId(), now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	world := newTestConfigClientWorld(t)
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.net.header(), RepoId: testConfigId("directory repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY,
	})
	world.publish()
	config := world.client(nil)
	world.caughtUp(config)
	evs := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	if err := sidecar.FollowDirectory(ctx, &DirectoryHostArgs{Config: config, Evs: evs}); err != nil {
		t.Fatal(err)
	}
	if !heard {
		t.Fatal("the app's start left a decision of its last run to the next ask")
	}
}

// A grant that meets the store's holder away is no refusal: the decision's journal files the same bytes once the holder
// answers, so its person is told that it goes again, and nothing of it waits among the pending statements.
func TestDirectoryHostStatementHolderAway(t *testing.T) {
	sidecar, _, api := newActTestSidecar(t)
	api.answersNext("away")
	body, err := proto.Marshal(&protocol.RepoGrant{Header: &bridge.StatementHeader{NotAfterMs: sidecar.clock.Now().Add(time.Hour).UnixMilli()}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_REPO_GRANT), Body: body})
	if err != nil {
		t.Fatal(err)
	}
	host := &directoryHost{sidecar: sidecar}
	if position, err := host.FileStatement(t.Context(), signed); position != 0 || !errors.Is(err, ErrSidecarActPending) || errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("a grant with the holder away stands at %d with %v", position, err)
	}
	if pending, err := sidecar.pendingStatements(); err != nil || len(pending) != 0 {
		t.Fatalf("%d statements wait with the holder away: %v", len(pending), err)
	}
	if position, err := host.FileStatement(t.Context(), signed); err != nil || position == 0 {
		t.Fatalf("filed once the holder answers: %d, %v", position, err)
	}
	if posts := api.postsSoFar(); len(posts) != 2 || !bytes.Equal(posts[0], signed) || !bytes.Equal(posts[1], signed) {
		t.Fatalf("%d posts, not the signed bytes twice", len(posts))
	}
}

// A grant that landed while its answer was lost is held by the log at the entry it took, however late this device asks
// again; past its not_after one that the log does not hold is refused.
func TestDirectoryHostStatementLandedBeforeItsAnswerWasLost(t *testing.T) {
	for _, landedAt := range []uint64{0, 41} {
		sidecar, authority, api := newActTestSidecar(t)
		t.Cleanup(sidecar.InstallAuthority(&ownProposalProgress{SidecarAuthority: authority, landedAt: landedAt}))
		api.answersNext("lost")
		body, err := proto.Marshal(&protocol.RepoGrant{Header: &bridge.StatementHeader{NotAfterMs: sidecar.clock.Now().Add(time.Hour).UnixMilli()}})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_REPO_GRANT), Body: body})
		if err != nil {
			t.Fatal(err)
		}
		host := &directoryHost{sidecar: sidecar}
		if position, err := host.FileStatement(t.Context(), signed); position != 0 || !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a grant whose answer was lost stands at %d with %v", position, err)
		}
		sidecar.clock.(*identityTestClock).advance(2 * time.Hour)
		position, err := host.FileStatement(t.Context(), signed)
		if position != landedAt || errors.Is(err, ErrSidecarActRefused) != (landedAt == 0) || (err == nil) != (landedAt != 0) {
			t.Fatalf("past its not_after a grant that landed at %d stands at %d with %v", landedAt, position, err)
		}
	}
}

// An authority that knows where a statement landed only once it has read the log to its end.
type directoryLateLog struct {
	*ownProposalProgress
	// where the log holds the statement, 0 for nowhere
	atEnd   uint64
	readErr error
}

func (self *directoryLateLog) newestState(ctx context.Context) (*ConfigState, error) {
	if self.readErr != nil {
		return nil, self.readErr
	}
	self.landedAt = self.atEnd
	return nil, nil
}

// A device that comes back after a grant's not_after has not read the log to its end yet, which may hold the grant whose
// answer it lost: it says neither way until it has read it, so nobody is told that a grant which stands was refused.
func TestDirectoryHostLooksForAStatementAtTheLogsEnd(t *testing.T) {
	for _, atEnd := range []uint64{0, 41} {
		sidecar, authority, api := newActTestSidecar(t)
		log := &directoryLateLog{ownProposalProgress: &ownProposalProgress{SidecarAuthority: authority}, atEnd: atEnd, readErr: errors.New("the log does not answer")}
		t.Cleanup(sidecar.InstallAuthority(log))
		api.answersNext("lost")
		body, err := proto.Marshal(&protocol.RepoGrant{Header: &bridge.StatementHeader{NotAfterMs: sidecar.clock.Now().Add(time.Hour).UnixMilli()}})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_REPO_GRANT), Body: body})
		if err != nil {
			t.Fatal(err)
		}
		host := &directoryHost{sidecar: sidecar}
		if position, err := host.FileStatement(t.Context(), signed); position != 0 || !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("a grant whose answer was lost stands at %d with %v", position, err)
		}
		sidecar.clock.(*identityTestClock).advance(2 * time.Hour)
		if position, err := host.FileStatement(t.Context(), signed); position != 0 || !errors.Is(err, ErrSidecarActPending) || errors.Is(err, ErrSidecarActRefused) {
			t.Fatalf("with a log that does not read, a grant past its not_after stands at %d with %v", position, err)
		}
		log.readErr = nil
		position, err := host.FileStatement(t.Context(), signed)
		if position != atEnd || errors.Is(err, ErrSidecarActRefused) != (atEnd == 0) || (err == nil) != (atEnd != 0) {
			t.Fatalf("once the log is read, a grant that landed at %d stands at %d with %v", atEnd, position, err)
		}
	}
}

// A second host takes the directory over from the first, whose end then ends nothing of the second's; with the last
// one gone the directory reads as unavailable, and a host with no log or no evs client is refused.
func TestHostDirectoryEndsOnlyItsOwnHost(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := &Sidecar{instance: instance, settings: validSidecarSettings()}
	networkId := testNetworkId
	sidecar.networkId = &networkId
	sidecar.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), IdentityPublicKey: make([]byte, bridge.SigningPublicKeySize)}
	world := newTestConfigClientWorld(t)
	config := world.client(nil)
	evs := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client

	for _, args := range []*DirectoryHostArgs{nil, {Evs: evs}, {Config: config}} {
		if _, err := sidecar.HostDirectory(args); !errors.Is(err, ErrDirectoryHostUnavailable) {
			t.Fatalf("a host over %+v: %v", args, err)
		}
	}
	host := func(harness string) func() {
		t.Helper()
		end, err := sidecar.HostDirectory(&DirectoryHostArgs{Config: config, Evs: evs, Harnesses: func() []string { return []string{harness} }})
		if err != nil {
			t.Fatal(err)
		}
		return end
	}
	endFirst, endSecond := host("first"), host("second")
	client, err := sidecar.DirectoryClient()
	if err != nil {
		t.Fatal(err)
	}
	standing := client.part(directoryHostPartName, func() any { return nil }).(*directoryHost)
	endFirst()
	if args, err := standing.hosted(); err != nil || args.Harnesses()[0] != "second" {
		t.Fatalf("after the first host's end: %+v, %v", args, err)
	}
	if sidecar.effectLookup(SidecarActionAccessRequest) == nil {
		t.Fatal("the first host's end took the second's lookup of an uncertain endorsement")
	}
	endSecond()
	endSecond()
	if args, err := standing.hosted(); args != nil || !errors.Is(err, ErrDirectoryHostUnavailable) {
		t.Fatalf("after the last host's end: %+v, %v", args, err)
	}
	if _, named := standing.auth().Directory(); named || sidecar.effectLookup(SidecarActionAccessRequest) != nil {
		t.Fatal("the directory stands with no host")
	}
}

// A network whose log names no team directory hosts none, and the wait for one ends with its context.
func TestFollowDirectoryHostsNoneInAPersonalNetwork(t *testing.T) {
	sidecar := &Sidecar{settings: validSidecarSettings()}
	if err := sidecar.FollowDirectory(t.Context(), nil); !errors.Is(err, ErrDirectoryHostUnavailable) {
		t.Fatalf("a wait with no log: %v", err)
	}
	world := newTestConfigClientWorld(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// hosting anything would ask this Sidecar, which has no identity, for its record, and fail
	if err := sidecar.FollowDirectory(ctx, &DirectoryHostArgs{Config: world.client(nil)}); err != nil {
		t.Fatalf("a personal network's wait: %v", err)
	}
}

// An agent's ask takes one decision of the member's while the request filed under it stands, however often it is asked,
// and another once that has ended; a worker's port, sealed anew at each ask, as a repo.
func TestDirectoryHostAsksTheMemberAnewOnceARequestEnded(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.lookups[SidecarActionAccessRequest] = sidecarAccessRequestLookup(nil)
	world.open()
	sidecar := newTestApproverWorld(t).sidecar
	t.Cleanup(sidecar.InstallConfigKeys(&testConfigKeys{key: testConfigSealKey(testActionDetailGeneration)}))
	t.Cleanup(sidecar.InstallGate(world.gate))
	host := &directoryHost{sidecar: sidecar}
	for name, access := range map[string]*DirectoryAccess{
		"a repo": {
			Target: &protocol.RequestTarget{RepoId: NewId().Bytes()}, Subject: NewId(), Role: uint32(protocol.RepoGrantRole_REPO_GRANT_ROLE_READER),
		},
		"a worker's port": {
			Target: &protocol.RequestTarget{SidecarId: NewId().Bytes(), TcpPorts: []uint32{8080}}, Subject: NewId(),
			Role: uint32(protocol.AclAction_ACL_ACTION_DIAL), Ports: []uint32{8080},
		},
	} {
		ended := map[string]bool{}
		ask := func() (*DirectoryEndorsed, error) {
			action, detail, err := DirectoryAccessAction(access)
			if err != nil {
				t.Fatal(err)
			}
			stored := &StoredCanonicalAction{}
			if detail == nil {
				stored, err = NewCanonicalAction(action)
			} else {
				stored, err = sidecar.SealActionDetail(t.Context(), action, detail)
			}
			if err != nil {
				t.Fatal(err)
			}
			return host.endorse(t.Context(), &DirectoryEndorsement{
				RequestId: NewId(), Action: stored, RunId: &world.runId, AgentId: &world.agentId, FiledBy: DirectoryFiledByAgent,
				Ended: func(decisionSha256 []byte) bool { return ended[string(decisionSha256)] },
			})
		}
		before := map[Id]bool{}
		var spent []byte
		for range 3 {
			_, err := ask()
			request := world.pendingRequest(err)
			if len(access.Ports) != 0 && bytes.Equal(request.Action.Bytes, spent) {
				t.Fatalf("%s: the ports are asked with as sealed to those who decided before", name)
			}
			spent = request.Action.Bytes
			if before[request.ApprovalId()] {
				t.Fatalf("%s: a request that ended is asked for under the decision it spent", name)
			}
			before[request.ApprovalId()] = true
			if again := world.pendingRequest(func() error { _, err := ask(); return err }()); again.ApprovalId() != request.ApprovalId() {
				t.Fatalf("%s: one ask waits for two decisions", name)
			}
			world.log.putDecision(request.ApprovalId(), world.approve(request))
			if err := world.inbox.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			endorsed, err := ask()
			if err != nil || !endorsed.Once || ended[string(endorsed.DecisionSha256)] {
				t.Fatalf("%s: endorsed anew: %+v, %v", name, endorsed, err)
			}
			if again, err := ask(); err != nil || !bytes.Equal(again.DecisionSha256, endorsed.DecisionSha256) {
				t.Fatalf("%s: asked again while the request stands: %+v, %v", name, again, err)
			}
			ended[string(endorsed.DecisionSha256)] = true
		}
	}
}

// A team's first directory is filed by its owner's device, once api puts the network in the team tier: not before, and
// not by another member's device.
func TestHostedDirectoryFilesATeamsFirstDirectory(t *testing.T) {
	net := newTestConfigNet(t)
	_, member := net.consentedMember("a teammate")
	owner := newTestTeamRepoDevice(t, net, net.owner, newEvsTestStore(t))
	wait := owner.filer.settings.TeamRepoTierWait
	owner.tierErr = errors.New("a synthetic api that does not answer")
	owner.requirePass(t, "before api answered", "", wait, nil, nil)
	owner.tier, owner.tierErr = "personal", nil
	owner.clock.Advance(wait)
	owner.requirePass(t, "a personal network", "personal", 0, nil, nil)
	another := newTestTeamRepoDevice(t, net, member, newEvsTestStore(t))
	another.requirePass(t, "a member's device", quotaTierTeam, 0, nil, nil)
	owner.requirePass(t, "a team", quotaTierTeam, 0, testTeamRepoKinds, testTeamRepoKinds)
	if owner.filed[0] != protocol.RepoKind_REPO_KIND_DIRECTORY {
		t.Errorf("filed %v first", owner.filed[0])
	}
}
