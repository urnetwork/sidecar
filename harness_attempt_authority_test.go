//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// Check cleanup authority after a run loses its signed session claim.
package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Simulate dispatch and loss of authority before a successful result.
// No shell or filesystem operation runs.
type testAttemptAuthorityContainer struct {
	harnessAttemptContainer
	view      *harnessCrossingView
	stateLock sync.Mutex
	commands  []string
	after     func()
}

// The measured role and the lease refer to the same synthetic guest.
func (self *testAttemptAuthorityContainer) crossingView(ctx context.Context) (*harnessCrossingView, error) {
	return self.view, ctx.Err()
}

// Record the exact authorized command at the execution boundary.
func (self *testAttemptAuthorityContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	self.stateLock.Lock()
	self.commands = append(self.commands, spec.Argv[len(spec.Argv)-1])
	after := self.after
	self.stateLock.Unlock()
	result, err := self.harnessAttemptContainer.Exec(ctx, spec)
	if after != nil {
		after()
	}
	return result, err
}

// A live lease is tested through the real opening, signing and checking
// paths, with separate signing devices and independent clocks.
func testAttemptAuthorityAgent(t *testing.T) (*harnessAgent, *testAttemptAuthorityContainer, *harnessSessionClaims) {
	t.Helper()
	// The signing device must be known before the Harness allocates its run
	// and registers the planner. Register both vault paths once it does.
	writer, claims, second := testSessionClaimPair(t, NewId())
	vault, err := claims.openCurrent()
	if err != nil {
		t.Fatal(err)
	}
	cards := newTestAgentsEnclaveEnv(t)
	cards.world.addIncarnation(vault.device, cards.enclave)
	client := cards.world.client(vault.device)
	owner := &Sidecar{}
	component := newSidecarComputeRegistration(agentsComponentName, func(*Sidecar) (*AgentsClient, error) {
		return client, nil
	}, nil)
	owner.compute.Store(newSidecarComputeComponents(owner, []*sidecarComputeRegistration{component}))
	enclaveId := NewId()
	container := &testAttemptAuthorityContainer{view: &harnessCrossingView{
		owner: owner, guest: vault.device, sponsor: cards.enclave.SponsorId, mode: EnclaveEgressNone,
		read: &EnclaveSettingsRead{EnclaveId: enclaveId, vaultId: vault.repo.RepoId()},
		pin:  &bridge.AuthPin{}, enclave: &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes(), Incarnation: 2},
	}}
	registry := newHarnessTestOpenRuns()
	tools := map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: registry, Container: container})
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{Client: owner.AgentsClient, Harness: agentsHarnessName("test")})
	original := world.agent(t, &HarnessAgentSpec{Name: "planner", Tools: []string{harnessToolBash}})
	runId := original.Run().Id()
	writer.server.know(sessionClaimPath(runId), sessionEnclaveDirectory+"/"+runId.String())
	restart, err := NewHarness(&HarnessArgs{Router: world.router, Journal: world.journal, Skill: world.harness.skill, Runs: world.runs,
		Clock: world.clock, Tools: tools, Container: container, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restart.Close)
	restart.sessionClaims = claims
	opened, err := restart.Reopen(t.Context())
	if err != nil || len(opened) != 1 {
		t.Fatalf("reopen %d: %v", len(opened), err)
	}
	agent := opened[0].(*harnessAgent)
	if agent.run.Id() != runId || !agent.sessionHeld(t.Context()) {
		t.Fatal("wrong session after reopening")
	}
	held, version, err := vault.enclaveRun(t.Context(), runId, claims.settings.SessionEnclaveRunByteCount)
	if err != nil || held == nil || version != agent.lease.enclaveVersion || held.Agent != original.Id() ||
		held.Card != agent.statusCardId || held.Holder != vault.device || held.Claim != sessionEnclaveClaim(agent.lease.claim) {
		t.Fatal("missing matching enclave claim and card", err)
	}
	return agent, container, second
}

// Cleanup uses the original authorization and does not run for a
// canceled request, a locally expired claim or a successor's session.
func TestHarnessAttemptsCleanupAuthority(t *testing.T) {
	const cleanup = "rm -rf -- /tmp/ur-attempt-00000000000000000000000000000001"
	for _, scenario := range []string{"current", "canceled", "expired", "successor", "during"} {
		t.Logf("cleanup case %s", scenario)
		agent, container, second := testAttemptAuthorityAgent(t)
		ctx, cancel := context.WithCancel(agent.lifeCtx)
		wantDispatch := scenario == "current" || scenario == "during"
		switch scenario {
		case "canceled":
			cancel()
		case "expired":
			// Simulate wake before the timer delivery. Neither renewal nor
			// expiry has run, but the local wall clock is already at the limit.
			clock := agent.lease.claims.clock.(*harnessTestClock)
			wall, stop := context.WithTimeout(t.Context(), 20*time.Second)
			err := clock.AwaitTimers(wall, 2)
			stop()
			if err != nil {
				t.Fatal(err)
			}
			agent.lease.stateLock.Lock()
			clock.stateLock.Lock()
			clock.now = agent.lease.until
			clock.stateLock.Unlock()
			agent.lease.stateLock.Unlock()
			if ctx.Err() != nil || agent.lease.live() {
				t.Fatal("did not isolate an expired claim before cancellation")
			}
		case "successor", "during":
			runId := agent.run.Id()
			if _, err := second.acquire(t.Context(), runId); !errors.Is(err, ErrSessionClaimHeld) {
				t.Fatalf("missing original holder: %v", err)
			}
			take := func() {
				second.clock.(*harnessTestClock).Advance(91 * time.Second)
				next, err := second.acquire(t.Context(), runId)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(next.release)
				if ctx.Err() != nil || !agent.lease.live() {
					t.Fatal("local clock must remain frozen while the other device takes over")
				}
			}
			if scenario == "successor" {
				take()
			} else {
				container.stateLock.Lock()
				container.after = take
				container.stateLock.Unlock()
			}
		}
		_, accepted := agent.attemptCommand(ctx, cleanup)
		cancel()
		container.stateLock.Lock()
		commands := append([]string(nil), container.commands...)
		container.stateLock.Unlock()
		if (len(commands) != 0) != wantDispatch || len(commands) > 1 || len(commands) == 1 && commands[0] != cleanup || accepted != (scenario == "current") {
			t.Fatalf("%s: dispatched %q and accepted %t", scenario, commands, accepted)
		}
		if (scenario == "successor" || scenario == "during") && agent.lease.live() {
			t.Fatal("the original claim survived a newer signed version")
		}
	}
}
