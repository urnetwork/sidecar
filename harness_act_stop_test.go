//go:build !ios_extension && !sidecar_http && !js

// An outward act whose turn ended before its result was in the record, in an app that goes on running (DESIGN-COMPUTE §7.10, §24.7;
// harness_act_mark.go): the model doesn't know that it was done.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// The name of a tool whose calls run beside others.
const testActWait = "ls"

// The mail's tool runs beside others, and a second tool waits until its turn ends.
func newTestActBatchWorld(t *testing.T) (world *testActWorld, waits <-chan struct{}) {
	t.Helper()
	started := make(chan struct{})
	start := sync.OnceFunc(func() { close(started) })
	return newTestActWorld(t, func(world *testActWorld, args *HarnessArgs) {
		world.tool.mode = HarnessToolParallel
		world.tools[testActWait] = harnessTestSpec(&harnessTestTool{name: testActWait, mode: HarnessToolParallel, tier: HarnessToolTierRead,
			execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
				start()
				<-ctx.Done()
				return nil, ctx.Err()
			}}, false, HarnessProfileLocal)
	}), started
}

func (self *testActWorld) setAnswered(answered func()) {
	self.tool.stateLock.Lock()
	defer self.tool.stateLock.Unlock()
	self.tool.answered = answered
}

func (self *testActWorld) setGate(gate func(node *HarnessJournalNode) error) {
	self.journal.stateLock.Lock()
	defer self.journal.stateLock.Unlock()
	self.journal.gate = gate
}

// The journal takes no result of a call.
func (self *testActWorld) refuseResults() {
	self.setGate(func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			return errors.New("the disk is full")
		}
		return nil
	})
}

// What the record of the agent's run holds last as the result of the call, empty for none.
func (self *testActWorld) resultOf(agent HarnessAgent, callId string) string {
	self.t.Helper()
	nodes, _ := (&harnessTestRunReader{journal: self.journal}).Nodes(self.t.Context(), agent.Run().Id())
	// a restart may have given an earlier call of the same id a result of its own (harness_reopen_calls.go)
	result := ""
	for _, node := range nodes {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == callId {
			result = message.Text()
		}
	}
	return result
}

// A turn is stopped after a mail went out, while another call of the same answer runs, or in the moment before the mail's result is
// written. The person says "go on", and the agent asks for the same mail. Its result is in the record, or the person is asked.
func TestHarnessStoppedTurnRepeatsNoActUnasked(t *testing.T) {
	for _, c := range []struct {
		name string
		// the mail is the only call of the answer
		isAlone bool
		// the mail is sent by an agent that the keeper launched, and the keeper is asked for it afterwards
		byChild bool
		// the journal refuses the results too
		isRefused bool
	}{
		{name: "while the second call runs"},
		{name: "while the second call runs, and the journal refuses the result", isRefused: true},
		{name: "before the only result is written", isAlone: true},
		{name: "before the only result is written, and the journal refuses it", isAlone: true, isRefused: true},
		{name: "a child agent's turn, and the journal refuses the result", byChild: true, isRefused: true},
	} {
		func() {
			t.Log(c.name)
			world, waits := newTestActBatchWorld(t)
			sender := world.keeper
			if c.byChild {
				sender = world.launch("helper")
			}
			if c.isRefused {
				world.refuseResults()
			}
			calls := [][3]string{{"mail", world.tool.Name(), `{"to":"` + testActTo + `"}`}}
			if c.isAlone {
				world.setAnswered(sender.Abort)
			} else {
				calls = append(calls, [3]string{"second", testActWait, `{}`})
			}
			world.scriptOf(sender, harnessToolsCall(calls...))
			harnessPromptIdle(t, sender, "Send it")
			if !c.isAlone {
				evsTestAwait(t, "the second call runs", func() bool {
					select {
					case <-waits:
						return true
					default:
						return false
					}
				})
				sender.Abort()
			}
			world.idleOf(sender)
			world.wantSent(1, "before the stop")
			world.setGate(nil)
			world.setAnswered(nil)

			result := world.resultOf(sender, "mail")
			world.ask(testActTo)
			if world.sent() == 2 && result == "" && len(world.requests()) == 0 {
				t.Fatal("the mail went out again and nobody was asked, though its result isn't in the record")
			}
			if !c.isRefused {
				if result != testActResult {
					t.Fatalf("the record says of the mail that went out: %q", result)
				}
				world.wantSent(2, "the model knew that the mail had gone, and asked for another")
				world.wantNobodyAsked("the result is in the record")
				return
			}
			world.wantSent(1, "nobody has decided")
			world.wantSettledBy(world.wantAsked(testActNoResult, true), world.keeper)
		}()
	}
}

// A turn that ends with its results in the record leaves nothing open: the model fails after them, or the person writes while it runs.
func TestHarnessEndedTurnAsksNobodyAboutARecordedAct(t *testing.T) {
	for _, isSteered := range []bool{false, true} {
		func() {
			t.Log("a message while the turn runs", isSteered)
			world, _ := newTestActBatchWorld(t)
			calls := []*harnessScriptedCall{harnessToolsCall([3]string{"mail", world.tool.Name(), `{"to":"` + testActTo + `"}`})}
			sent := 1
			if isSteered {
				world.setAnswered(sync.OnceFunc(func() { world.keeper.Steer("And to Bob.") }))
				calls = append(calls, harnessToolsCall([3]string{"mail", world.tool.Name(), `{"to":"bob@example.test"}`}), harnessTextCall("Both."))
				sent = 2
			} else {
				calls = append(calls, &harnessScriptedCall{refuse: newInferError(InferErrorModelRefused, "no")})
			}
			world.script(calls...)
			harnessPromptIdle(t, world.keeper, "Send it")
			world.idle()
			world.wantSent(sent, "the turn")
			world.ask("carol@example.test")
			world.wantSent(sent+1, "after the turn")
			world.wantNobodyAsked("every result is in the record")
		}()
	}
}

// The process ends between a mail and its result. Later calls have the same id, as from a provider that gives none, and their results say
// nothing of the mail.
func TestHarnessCallIdThatComesAgainSettlesNothing(t *testing.T) {
	world := newTestActWorld(t, func(world *testActWorld, args *HarnessArgs) {
		world.tools["look"] = harnessTestSpec(&harnessTestTool{name: "look", mode: HarnessToolParallel, tier: HarnessToolTierRead,
			execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
				return &HarnessToolResult{Text: "nothing new", Trust: HarnessToolTrusted}, nil
			}}, false, HarnessProfileLocal)
	})
	mail := [3]string{"call_0", world.tool.Name(), `{"to":"` + testActTo + `"}`}
	world.dieAfterAct()
	world.script(harnessToolsCall(mail))
	harnessPromptIdle(t, world.keeper, "Send it")
	world.idle()
	world.wantSent(1, "before the restart")
	world.clock.Advance(1)
	world.restart()
	world.script(harnessToolsCall([3]string{"call_0", "look", `{}`}), harnessTextCall("Nothing new."))
	harnessPromptIdle(t, world.keeper, "Is there anything new?")
	world.idle()
	if result := world.resultOf(world.keeper, "call_0"); result != "nothing new" {
		t.Fatalf("the later call's result is %q", result)
	}
	world.clock.Advance(1)
	world.restart()
	world.ask(testActTo)
	world.wantSent(1, "nobody has decided")
	world.wantAsked(testActNoResult, true)
}

// What stands open of an act without a result, by where its call is: at work, on as a job, over, or answered late.
func TestHarnessOpenActsOfThisProcess(t *testing.T) {
	calls := func(callId string) *HarnessPiMessage {
		return testActEntryMessage(t, `{"role":"assistant","content":[{"type":"toolCall","id":"`+callId+`","name":"send_mail","arguments":{}}]}`)
	}
	result := func(callId string) *HarnessPiMessage {
		return testActEntryMessage(t, `{"role":"toolResult","toolCallId":"`+callId+`","toolName":"send_mail","content":[{"type":"text","text":"sent"}]}`)
	}
	begin := func(job *harnessJob) (*harnessOpenActs, *harnessOpenAct) {
		openActs := &harnessOpenActs{}
		openActs.recorded(calls("call_0"))
		act := &harnessOpenAct{id: NewId(), call: "call_0", job: job, evidence: testActNoResult}
		openActs.begin(act)
		return openActs, act
	}
	want := func(when string, openActs *harnessOpenActs, isRunning bool, count int) {
		t.Helper()
		if open := openActs.now(isRunning); len(open) != count {
			t.Errorf("%s: %d acts are open, want %d", when, len(open), count)
		}
	}

	openActs, act := begin(nil)
	want("its effect runs", openActs, false, 0)
	openActs.ended(act, true)
	want("the batch goes on", openActs, true, 0)
	want("the agent isn't at work", openActs, false, 1)
	openActs.recorded(result("call_0"))
	want("the result came late", openActs, false, 0)

	openActs, act = begin(nil)
	openActs.ended(act, true)
	openActs.recorded(calls("call_0"))
	want("the next batch", openActs, true, 1)
	openActs.recorded(result("call_0"))
	want("the result of another call with its id", openActs, true, 1)
	openActs.settle(act.id)
	want("the person has decided", openActs, false, 0)

	job := &harnessJob{done: make(chan struct{})}
	openActs, act = begin(job)
	openActs.ended(act, true)
	openActs.recorded(calls("call_1"))
	want("its call runs on as a job", openActs, true, 0)
	close(job.done)
	want("the job is over", openActs, true, 1)

	openActs, act = begin(nil)
	openActs.ended(act, false)
	want("it wasn't done", openActs, false, 0)
}

func testActEntryMessage(t *testing.T, encoded string) *HarnessPiMessage {
	t.Helper()
	message := &HarnessPiMessage{}
	if err := message.UnmarshalJSON([]byte(encoded)); err != nil {
		t.Fatal(err)
	}
	return message
}
