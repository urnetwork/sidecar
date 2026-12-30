//go:build !ios_extension && !sidecar_http

// Program grouping on agent cards (§29.5). The in-memory history supplies existing
// card versions. A card's program never establishes the identity of a signed run.

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Old cards remain readable and old readers can ignore the trailing program.
func TestCardCarriesProgram(t *testing.T) {
	settings := DefaultSkillSettings()
	const legacy = `{"v":1,"name":"editor","agent_id":"0123456789abcdef0123456789abcdef","sidecar_id":"fedcba9876543210fedcba9876543210","host":"","harness":"ur 1.0","model":"","agent_repo":"","started":"2026-12-01T10:00:00Z","parent":null,"retired":"2026-12-02T10:00:00Z"}`
	card, err := ParseAgentCard([]byte(legacy), settings)
	if err != nil || card.Program != (Id{}) {
		t.Fatalf("legacy card = %+v, %v", card, err)
	}
	const program = "0102030405060708090a0b0c0d0e0f10"
	card.Program, err = ParseId(program)
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodeAgentCard(card, settings)
	if err != nil || string(data) != strings.TrimSuffix(legacy, "}")+`,"program":"`+program+`"}`+"\n" {
		t.Fatalf("encoded card = %s, %v", data, err)
	}
	read, err := ParseAgentCard(data, settings)
	if err != nil || *read != *card {
		t.Fatalf("round trip = %+v, %v", read, err)
	}
	var old struct {
		Name    string `json:"name"`
		Retired string `json:"retired"`
	}
	if err := json.Unmarshal(data, &old); err != nil || old.Name != "editor" || old.Retired != "2026-12-02T10:00:00Z" {
		t.Fatalf("legacy fields = %+v, %v", old, err)
	}
	for _, raw := range []string{
		`null`, `3`, `"invalid"`, `"00000000000000000000000000000000"`,
		`"0102030405060708090A0B0C0D0E0F10"`, `"01020304-0506-0708-090a-0b0c0d0e0f10"`,
		`"","program":"` + program + `"`,
	} {
		bad := strings.TrimSuffix(legacy, "}") + `,"program":` + raw + "}"
		if _, err := ParseAgentCard([]byte(bad), settings); !errors.Is(err, ErrAgentCardInvalid) {
			t.Errorf("bad program %s returned %v", raw, err)
		}
	}
	me := &AgentCard{Name: AgentNameMe, MemberId: testConfigId("member"), Started: card.Started, Program: card.Program}
	if _, err := EncodeAgentCard(me, settings); !errors.Is(err, ErrAgentCardInvalid) {
		t.Errorf("person's program returned %v", err)
	}
}

// A second device may retire an idle card. That write has no right to change its program.
func TestCardProgramSurvivesRetirement(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	card := *env.fix.Card
	card.Program = testConfigId("editor program")
	world.forge(world.laptop, &card)
	world.clock.Set(world.clock.Now().Add(world.settings.RetireAfterIdle))
	forged := card
	forged.Retired = world.clock.Now()
	forged.Program = testConfigId("replacement")
	world.forge(world.phone, &forged)
	view, err := env.phone.Card(world.ctx, card.Name)
	if err != nil || view.Card.IsRetired() || view.Card.Program != card.Program || len(view.PassedOver) != 1 {
		t.Fatalf("after a substituted program = %+v, %v", view, err)
	}
	if _, err := env.phone.Retire(world.ctx, card.Name); err != nil {
		t.Fatal(err)
	}
	view, err = env.laptop.Card(world.ctx, card.Name)
	if err != nil || !view.Card.IsRetired() || view.Card.Program != card.Program || view.WriterSidecarId != world.phone {
		t.Fatalf("after an idle retirement = %+v, %v", view, err)
	}
}

// A new session on the same durable label has no inherited program, even with identical registration fields.
func TestCardRegistrationDoesNotInheritProgram(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	card := *env.fix.Card
	card.Program = testConfigId("earlier program")
	world.forge(world.laptop, &card)
	again, err := env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: string(card.Name), Harness: card.Harness, Model: card.Model})
	if err != nil || again.Created || again.Card.Program != (Id{}) || again.AgentId != card.AgentId ||
		again.Card.AgentRepo != card.AgentRepo || !again.Card.Started.Equal(card.Started) {
		t.Fatalf("registration = %+v, %v", again, err)
	}
	if view, err := env.phone.Card(world.ctx, card.Name); err != nil || *view.Card != *again.Card {
		t.Fatalf("new session's card = %+v, %v", view, err)
	}
}

// Two programs whose definitions name an agent alike each have one of their own on the device or enclave that runs their
// schedules, in every later run too. A person's own session takes the name as before.
func TestCardOfScheduledProgram(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	register := func(program string, scheduled bool) *AgentRegistration {
		t.Helper()
		got, err := env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: "fixer", Program: testConfigId(program), Scheduled: scheduled, Harness: "native", Model: "example"})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	first, second := register("guardrails", true), register("sweep", true)
	if first.Name != "fixer" || second.Name != "fixer-2" || first.AgentId == second.AgentId || first.Card.AgentRepo == second.Card.AgentRepo {
		t.Fatalf("two programs' agents are %+v and %+v", first, second)
	}
	for _, again := range []struct {
		program string
		card    *AgentRegistration
	}{{program: "sweep", card: second}, {program: "guardrails", card: first}} {
		if got := register(again.program, true); got.Created || got.Name != again.card.Name || got.AgentId != again.card.AgentId || got.Card.Program != testConfigId(again.program) {
			t.Fatalf("the next run of %s got %+v", again.program, got)
		}
	}
	if got := register("her own", false); got.Name != "fixer" || got.AgentId != first.AgentId {
		t.Fatalf("her own session got %+v", got)
	}
}

// The first send fills a child's repo. A concurrent registration cannot redirect that write to another program.
func TestCardProgramOnChildRepoCreation(t *testing.T) {
	for _, moved := range []bool{false, true} {
		env := newTestAgentThreadEnv(t)
		world := env.world
		child, err := env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: "editor", Parent: string(env.boss.Name),
			ChildOfHarness: true, Harness: env.boss.Card.Harness})
		if err != nil {
			t.Fatal(err)
		}
		card := *child.Card
		card.Program = testConfigId("child program")
		world.forge(world.laptop, &card)
		if moved {
			world.beforeWrite = func() {
				card.Program = testConfigId("other program")
				world.forge(world.laptop, &card)
			}
		}
		_, err = env.laptop.Send(world.ctx, &AgentSendArgs{From: child.Name, To: env.fix.Name, Body: "example"})
		if moved && !errors.Is(err, ErrAgentsNotWriter) || !moved && err != nil {
			t.Fatalf("first send with moved=%t returned %v", moved, err)
		}
		view, err := env.phone.Card(world.ctx, child.Name)
		if err != nil || view.Card.Program != card.Program || (view.Card.AgentRepo == (Id{})) != moved {
			t.Fatalf("child card with moved=%t = %+v, %v", moved, view, err)
		}
	}
}

// The Harness's own registration says that a schedule started the agent: two programs whose agents ask for one name get
// a card each, and neither run writes over the other's.
func TestHarnessRegistersScheduledProgramsApart(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	skill := NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil }, Harness: "ur test"})
	names := []string{}
	for _, program := range []Id{testConfigId("sweep"), testConfigId("guardrails")} {
		name, err := skill.Register(env.world.ctx, &HarnessAgentRegistration{AgentId: NewId(), RunId: NewId(), Name: "fixer",
			Model: "local-gemma", Program: &program, scheduled: true})
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if !slices.Equal(names, []string{"fixer", "fixer-2"}) {
		t.Fatalf("two programs' agents registered as %q", names)
	}
}

// A session that nobody named is named by what its person said first, and never as the person's own agent.
func TestHarnessRegistersAnUnnamedAgentByItsFirstWords(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	skill := NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil }, Harness: "ur test"})
	for _, c := range []struct{ asked, words, want string }{
		{words: "Fix the login, please", want: string(DeriveAgentName("Fix the login, please", DefaultSkillSettings()))},
		{asked: "helper", words: "Fix the login, please", want: "helper"},
		{words: "me", want: "me-2"},
		{want: agentNameDerivedFallback},
	} {
		name, err := skill.Register(env.world.ctx, &HarnessAgentRegistration{AgentId: NewId(), RunId: NewId(), Name: c.asked, firstWords: c.words, Model: "local-gemma"})
		if err != nil || name != c.want {
			t.Errorf("%q, which said %q, registered as %q, %v", c.asked, c.words, name, err)
		}
	}
	if first := DeriveAgentName("Fix the login, please", DefaultSkillSettings()); !strings.HasPrefix(string(first), "fix-the-login") {
		t.Errorf("the first words name it %q", first)
	}
}

// Takeover changes the two incarnation ids and keeps the program recorded on the card.
func TestCardProgramSurvivesEnclaveTakeover(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	card := *env.builder.Card
	card.Program = testConfigId("enclave program")
	world.forge(env.first, &card)
	second := testConfigId("next incarnation")
	world.addIncarnation(second, env.enclave)
	world.revoke(env.first)
	forged := card
	forged.SidecarId, forged.AgentId, forged.Program = second, testConfigId("new agent"), Id{}
	world.forge(second, &forged)
	view, err := env.laptop.Card(world.ctx, card.Name)
	if err != nil || view.Card.SidecarId != env.first || view.Card.Program != card.Program || len(view.PassedOver) != 1 {
		t.Fatalf("after a substituted takeover = %+v, %v", view, err)
	}
	taken, err := world.client(second).TakeOverEnclaveCards(world.ctx)
	if err != nil || len(taken) != 1 || taken[0] != card.Name {
		t.Fatalf("takeover returned %v, %v", taken, err)
	}
	view, err = env.laptop.Card(world.ctx, card.Name)
	if err != nil || view.Card.SidecarId != second || view.Card.Program != card.Program {
		t.Fatalf("after takeover = %+v, %v", view, err)
	}
}
