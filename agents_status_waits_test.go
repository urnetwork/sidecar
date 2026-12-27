//go:build !ios_extension && !sidecar_http && !js

// Local status and native Harness fixtures for the two sealed representations of Needs you.
// No approval, prompt or model leaves this test.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Both forms use the old whole-file bound and the old plan grammar. The wire carries no
// target, even when a wait is seen by more than one live operation.
func TestAgentStatusWaitSummary(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	settings := env.world.settings
	now := env.world.now()
	member := &AgentWorkMember{Attention: []AgentWorkAttention{
		{Kind: AgentWorkAttentionQuestion, Id: "secret-request", At: now},
		{Kind: AgentWorkAttentionApproval, Id: "secret-id", At: now.Add(-time.Minute)},
		{Kind: AgentWorkAttentionQuestion, Id: "secret-request", At: now.Add(-time.Hour)},
	}}
	waits := agentStatusObservedWaits(member)
	if waits == nil || waits.NeedsYou != 2 || waits.Oldest.Kind != AgentWorkAttentionQuestion || !waits.Oldest.At.Equal(now.Add(-time.Hour)) {
		t.Fatal("no stable oldest distinct wait")
	}
	status := env.working("reviewing")
	status.WorkWaits = waits
	raw, err := encodeCompatibleAgentStatus(status, settings)
	if err != nil || len(raw) > settings.StatusMaxByteCount || bytes.Contains(raw, []byte("secret")) || bytes.Contains(raw, []byte(`"work":`)) {
		t.Fatal("unbounded or private status", err)
	}
	decoded, err := ParseAgentStatus(raw, settings)
	if err != nil || decoded.Work != nil || decoded.WorkWaits == nil || decoded.WorkWaits.NeedsYou != 2 ||
		*decoded.WorkWaits.Oldest != *waits.Oldest {
		t.Fatal("wait without a plan lost", err)
	}
	legacy := struct {
		Work  json.RawMessage `json:"work"`
		State string          `json:"state"`
	}{}
	if json.Unmarshal(raw, &legacy) != nil || legacy.Work != nil || legacy.State != string(status.State) {
		t.Fatal("older reader lost its status")
	}
	smaller := *settings
	smaller.StatusMaxByteCount = len(raw) - 1
	if _, err := ParseAgentStatus(raw, &smaller); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatal("work_waits enlarged the legacy bound", err)
	}
	bare, err := encodeCompatibleAgentStatus(status, &smaller)
	if err != nil || bytes.Contains(bare, []byte("work_waits")) || len(bare) > smaller.StatusMaxByteCount {
		t.Fatal("small writer failed to preserve base fields", err)
	}
	for _, r := range [][2]string{
		{`"needs_you":2`, `"needs_you":-1`}, {`"needs_you":2`, `"needs_you":0`},
		{`"needs_you":2`, `"needs_you":65536`}, {`"needs_you":2`, `"needs_you":2,"needs_you":4`},
		{`"kind":"question"`, `"kind":"paused_schedule"`},
		{`"kind":"question"`, `"kind":"arbitrary"`},
		{`"kind":"question"`, `"kind":"question","id":"secret"`},
		{`"at":`, `"ignored":`}, {`"oldest":`, `"request":`},
	} {
		wrong := strings.Replace(string(raw), r[0], r[1], 1)
		if wrong == string(raw) {
			t.Fatal("bad synthetic case", r)
		}
		if _, err := ParseAgentStatus([]byte(wrong), settings); !errors.Is(err, ErrAgentStatusInvalid) {
			t.Fatal("malformed wait passed", r)
		}
	}
	status.Work = testAgentStatusLargeWork(t, now)
	if _, err := encodeCompatibleAgentStatus(status, settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatal("accepted two representations")
	}
	status.WorkWaits = nil
	status.Work.NeedsYou, status.Work.Oldest = waits.NeedsYou, waits.Oldest
	encoded, err := encodeCompatibleAgentStatus(status, settings)
	if err != nil || len(encoded) > settings.StatusMaxByteCount || bytes.Contains(encoded, []byte("work_waits")) {
		t.Fatal("large plan", err)
	}
	decoded, err = ParseAgentStatus(encoded, settings)
	if err != nil || decoded.Work == nil || !decoded.Work.Truncated || decoded.Work.NeedsYou != 2 || *decoded.Work.Oldest != *waits.Oldest {
		t.Fatal("lost waits while truncating", err)
	}
	duplicate := bytes.Replace(encoded, []byte(`"needs_you":2`), []byte(`"needs_you":1,"needs_you":2`), 1)
	if _, err := ParseAgentStatus(duplicate, settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatal("accepted duplicate count in checked plan")
	}
	status.Work.Oldest = nil
	if _, err := encodeCompatibleAgentStatus(status, settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatal("count without oldest accepted")
	}
}

// A second device sees the native writer's outstanding wait without a goal. Resolving it refreshes
// the same line through the existing minute gate. The writer's current agent identity is required.
func TestAgentStatusWaitNativeWriter(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	env := newTestAgentStatusEnv(t)
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
		Client:       func() (*AgentsClient, error) { return env.laptop, nil },
		StatusWriter: func() (*AgentStatusWriter, error) { return env.writer, nil },
		Harness:      "ur test",
	})
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	operation := agent.beginWorkOperation("waiting", true)
	defer operation.finish()
	resolve := operation.wait("waiting for approval", &AgentWorkAttention{Kind: AgentWorkAttentionApproval, Id: "private-id"}, agent.id)
	work := &agentStatusWork{agentId: agent.statusCardId, run: agent.run, settings: agent.harness.workSettings(), agent: agent}
	note := func() {
		status := env.working("reviewing")
		status.RunId = agent.run.Id()
		env.writer.Note(&AgentStatusNote{Name: "planner", Status: status, work: work, Tainted: true})
	}
	read := func() *AgentStatusRead {
		t.Helper()
		select {
		case written := <-env.written:
			if written.err != nil || written.name != "planner" {
				t.Fatal(written.err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		got, err := env.phone.Status(ctx, "planner")
		if err != nil || got.Status == nil || got.Status.RunId != agent.run.Id() || got.Provenance == nil || got.Provenance.AgentId == nil || *got.Provenance.AgentId != agent.statusCardId || got.Trusted {
			t.Fatal("lost run, writer or taint", err)
		}
		return got
	}
	note()
	got := read()
	if got.Status.Work != nil || got.Status.WorkWaits == nil || got.Status.WorkWaits.NeedsYou != 1 || got.Status.WorkWaits.Oldest.Kind != AgentWorkAttentionApproval {
		t.Fatal("missing native wait")
	}
	repo := env.world.agentsRepo()
	env.world.stateLock.Lock()
	version := repo.newest(agentStatusPath("planner"))
	id := version.agentId
	other := NewId()
	version.agentId = &other
	env.world.stateLock.Unlock()
	wrong, err := env.phone.Status(ctx, "planner")
	if err != nil || wrong.Status == nil || wrong.Status.WorkWaits != nil {
		t.Fatal("a previous agent's wait leaked through a reused name")
	}
	env.world.stateLock.Lock()
	version.agentId = id
	env.world.stateLock.Unlock()
	resolve()
	note()
	if env.statusVersions("planner") != 1 {
		t.Fatal("clear bypassed the minute gate")
	}
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	if clear := read(); clear.Status.Work != nil || clear.Status.WorkWaits != nil || env.statusVersions("planner") != 2 {
		t.Fatal("stale pending wait")
	}

	plan := &AgentWorkPlan{Goal: "Review changes", Steps: []AgentWorkStep{{Id: "read", Title: "Read changes", State: AgentWorkDoing}}}
	if _, err := agent.run.work.apply(ctx, "plan", &agentWorkUpdate{Plan: plan}, world.clock.Now(), work.settings); err != nil {
		t.Fatal(err)
	}
	answer := operation.wait("waiting for question", &AgentWorkAttention{Kind: AgentWorkAttentionQuestion, Id: "another-private-id"}, agent.id)
	note()
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	reported := read().Status
	if reported.WorkWaits != nil || reported.Work == nil || reported.Work.Goal != plan.Goal || reported.Work.NeedsYou != 1 ||
		reported.Work.Oldest == nil || reported.Work.Oldest.Kind != AgentWorkAttentionQuestion || env.statusVersions("planner") != 3 {
		t.Fatal("the native plan lost a wait or duplicated it in the fallback")
	}
	answer()
	note()
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	clear := read().Status
	if clear.WorkWaits != nil || clear.Work == nil || clear.Work.NeedsYou != 0 || clear.Work.Oldest != nil || env.statusVersions("planner") != 4 {
		t.Fatal("clearing the wait lost the plan or left a stale target")
	}

	// what the writer measures as it writes calls an idle agent idle, as every other status does
	operation.finish()
	note()
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	if idle := read().Status; idle.State != AgentStateIdle || idle.Activity != "idle" {
		t.Fatalf("the finished agent's status reads %s, %q", idle.State, idle.Activity)
	}
}
