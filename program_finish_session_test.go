//go:build !ios_extension && !sidecar_http && !js && !sidecar_page && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Closing a registered agent cancels the read first and may release its
// session only after the reader has stopped using that exact lease.
func TestProgramFinishSessionLifetime(t *testing.T) {
	ctx := t.Context()
	registry := newHarnessTestOpenRuns()
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: registry})
	before := world.agent(t, &HarnessAgentSpec{Name: "registered"})
	runId := before.Run().Id()
	_, claims, _ := testSessionClaimPair(t, runId)
	restart, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: claims.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restart.Close)
	restart.sessionClaims = claims
	opened, err := restart.Reopen(ctx)
	if err != nil || len(opened) != 1 {
		t.Fatal("open registered session", err)
	}
	agent := opened[0].(*harnessAgent)
	place := threadArchivePlace{Holder: agent.lease.claim.Holder, Vault: agent.lease.vault.repo.RepoId()}
	if !agent.holdsProgramSession(ctx, place) {
		t.Fatal("current session refused")
	}
	wrong := place
	wrong.Holder = NewId()
	if agent.holdsProgramSession(ctx, wrong) {
		t.Fatal("wrong holder accepted")
	}
	wrong = place
	wrong.Vault = NewId()
	if agent.holdsProgramSession(ctx, wrong) {
		t.Fatal("wrong vault accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, lifetime := range []context.Context{nil, context.Background(), canceled} {
		missing := &harnessAgent{run: agent.run, lease: agent.lease, lifeCtx: lifetime}
		if _, finish, err := missing.beginProgramThreadRead(ctx); !errors.Is(err, ErrSessionClaimUnavailable) || finish != nil {
			t.Fatal("unusable lifetime acquired an observer", err)
		}
	}
	read, finish, err := agent.beginProgramThreadRead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.Close()
	}()
	limit, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	select {
	case <-read.Done():
	case <-limit.Done():
		finish()
		t.Fatal("close did not cancel a registered reader")
	}
	stillHeld := agent.lease.live()
	finish()
	select {
	case <-done:
	case <-limit.Done():
		t.Fatal("close did not drain the registered reader")
	}
	if !stillHeld || agent.lease.live() || agent.holdsProgramSession(ctx, place) {
		t.Fatal("wrong order of claim release and reader shutdown")
	}
	if _, finish, err := agent.beginProgramThreadRead(ctx); err == nil || finish != nil {
		t.Fatal("a retired agent acquired a reader")
	}
}
