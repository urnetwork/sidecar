// ur agents for the team's shared sessions (cmd_agents_team.go): each act is asked on the terminal and goes confirmed on a
// yes alone, says before it what it gives, and nothing of a teammate's is printed off a terminal.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The team's sessions as a daemon has them, and what it was asked.
type testUrSharedDaemon struct {
	stateLock sync.Mutex
	calls     []testUrAgentsCall
	answers   map[string]any
	// what a call that opens the way to a session is answered with, nil for the method's own answer
	refusal error
}

func (self *testUrSharedDaemon) register(daemon *sidecar.Daemon) {
	for _, method := range []struct {
		name    string
		confirm bool
	}{
		{sidecar.DaemonMethodTeamAgents, false}, {sidecar.DaemonMethodTeamAgentPage, false}, {sidecar.DaemonMethodTeamAgentAnswers, false},
		{sidecar.DaemonMethodTeamAgentUse, false}, {sidecar.DaemonMethodApprovalsAppRequests, false}, {urMethodApprovalsRequests, false}, {urMethodApprovalsList, false},
		{urMethodApprovalsRequest, true}, {sidecar.DaemonMethodTeamAgentAsk, true}, {sidecar.DaemonMethodTeamAgentCancel, true},
		{sidecar.DaemonMethodTeamAgentShow, true}, {sidecar.DaemonMethodTeamAgentEnd, true}, {sidecar.DaemonMethodTeamAgentTask, true},
		{sidecar.DaemonMethodTeamAgentStop, true}, {sidecar.DaemonMethodTeamAgentAnswer, true},
	} {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method.name, Confirm: method.confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if method.confirm {
				self.calls = append(self.calls, testUrAgentsCall{method: method.name, params: append(json.RawMessage{}, call.Params...), confirmed: call.Confirmed})
			}
			if self.refusal != nil && (method.name == sidecar.DaemonMethodTeamAgentUse || method.name == sidecar.DaemonMethodTeamAgentTask) {
				return nil, self.refusal
			}
			return self.answers[method.name], nil
		}}); err != nil {
			panic(err)
		}
	}
}

// The acts since the last time, with the params of the last in params.
func (self *testUrSharedDaemon) take(t *testing.T, params any) string {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for _, call := range self.calls {
		names = append(names, call.method)
		if !call.confirmed {
			t.Errorf("%s went unconfirmed", call.method)
		}
		if params != nil {
			if err := json.Unmarshal(call.params, params); err != nil {
				t.Error(err)
			}
		}
	}
	self.calls = nil
	return strings.Join(names, " ")
}

type testUrShared struct {
	t      *testing.T
	daemon *testUrSharedDaemon
	cli    *urCli
	stdout *strings.Builder
	stderr *strings.Builder
}

func openTestUrShared(t *testing.T) *testUrShared {
	t.Helper()
	fake := &testUrSharedDaemon{answers: map[string]any{}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	self := &testUrShared{t: t, daemon: fake, cli: cli, stdout: &strings.Builder{}, stderr: &strings.Builder{}}
	cli.stdout, cli.stderr = self.stdout, self.stderr
	cli.stdoutIsTerminal = func() bool { return true }
	return self
}

// Runs ur agents args with answer typed at each question, and answers its exit code, what it asked and what it printed.
func (self *testUrShared) run(answer string, args ...string) (code int, asked string, printed string) {
	self.t.Helper()
	return self.runUr(answer, append([]string{"agents"}, args...)...)
}

// run for any command of ur's.
func (self *testUrShared) runUr(answer string, args ...string) (code int, asked string, printed string) {
	self.t.Helper()
	tty := &testTty{lines: []string{answer, answer}}
	self.cli.openTty = func() (urTty, error) { return tty, nil }
	self.stdout.Reset()
	self.stderr.Reset()
	code = testUrRun(self.cli, args...)
	return code, tty.written.String(), self.stdout.String() + self.stderr.String()
}

func testUrSharedAgent(name string, memberName string) *sidecar.TeamAgent {
	return &sidecar.TeamAgent{
		TeamAgentRef: sidecar.TeamAgentRef{DeviceId: sidecar.NewId(), AgentId: sidecar.NewId()}, Name: name, HarnessName: "ur", DeviceName: "laptop",
		MemberId: sidecar.NewId(), MemberName: memberName, Open: true,
	}
}

func testUrSharedGiven(level sidecar.TeamAgentLevel) *sidecar.TeamAgentGiven {
	given := &sidecar.TeamAgentGiven{GrantKey: "a1", Level: level, UntilMillis: time.Now().Add(time.Hour).UnixMilli()}
	if level == sidecar.TeamAgentLevelPrompt {
		given.LimitNanoUsd = 25_000_000_000
	}
	return given
}

// A request says what it asks before it goes, has a limit with tasks and none without, and always ends.
func TestAgentsAskSaysWhatItAsks(t *testing.T) {
	shared := openTestUrShared(t)
	build := testUrSharedAgent("build\x1b[31m", "ana@example.com")
	shared.daemon.answers[sidecar.DaemonMethodTeamAgents] = &sidecar.TeamAgents{Agents: []*sidecar.TeamAgent{build, testUrSharedAgent("docs", "ana@example.com"), testUrSharedAgent("docs", "ben@example.com")}}
	shared.daemon.answers[sidecar.DaemonMethodTeamAgentAsk] = &sidecar.DaemonTeamAgentAskReply{RequestId: sidecar.NewId()}
	ref := build.TeamAgentRef.String()

	for _, args := range [][]string{
		{"ask", ref, "--prompt"}, {"ask", ref, "--limit=5"}, {"ask", ref, "--prompt", "--limit=0"}, {"ask", ref, "--for=31d"}, {"ask", "docs"}, {"ask", "none"}, {"ask"},
	} {
		if code, _, printed := shared.run("y", args...); code == urExitOk || shared.daemon.take(t, nil) != "" {
			t.Errorf("%v was asked: %s", args, printed)
		}
	}
	if _, _, printed := shared.run("y", "ask", "docs"); !strings.Contains(printed, "2 sessions are named docs") {
		t.Errorf("two of one name: %s", printed)
	}
	if code, _, _ := shared.run("n", "ask", ref); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("a no was sent")
	}
	shared.cli.stdoutIsTerminal = func() bool { return false }
	if code, _, _ := shared.run("y", "ask", ref); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("it was asked off a terminal")
	}
	shared.cli.stdoutIsTerminal = func() bool { return true }

	began := time.Now()
	code, asked, printed := shared.run("y", "ask", ref, "--prompt", "--limit=25", "--for=1h", "--reason=to fix the build")
	params := &sidecar.DaemonTeamAgentAskParams{}
	if code != urExitOk || shared.daemon.take(t, params) != sidecar.DaemonMethodTeamAgentAsk {
		t.Fatalf("exit %d: %s", code, printed)
	}
	if params.Ref != build.TeamAgentRef || params.Level != sidecar.TeamAgentLevelPrompt || params.LimitNanoUsd != 25_000_000_000 || params.Reason != "to fix the build" ||
		params.UntilMillis < began.Add(time.Hour).UnixMilli() || time.Now().Add(time.Hour).UnixMilli() < params.UntilMillis || params.UntilMillis < params.NotAfterMillis {
		t.Errorf("it asks %+v", params)
	}
	for _, said := range []string{"ana@example.com, URnetwork on laptop", "at most $25.00", "to fix the build", "it can't run shell commands", "ana@example.com reads its answer first"} {
		if !strings.Contains(asked, said) {
			t.Errorf("the question lacks %q: %s", said, asked)
		}
	}
	if strings.ContainsAny(asked+printed, "\x1b") {
		t.Errorf("an unsafe name was printed: %q", asked+printed)
	}
	*params = sidecar.DaemonTeamAgentAskParams{}
	if code, _, printed := shared.run("y", "ask", ref); code != urExitOk || shared.daemon.take(t, params) == "" || params.Level != sidecar.TeamAgentLevelLook || params.LimitNanoUsd != 0 ||
		params.UntilMillis < began.Add(24*time.Hour).UnixMilli() {
		t.Errorf("to look alone: %+v, %s", params, printed)
	}
}

// A teammate's request is decided by its own id alone, after the person read what a yes gives.
func TestAgentsAnswerDecidesATeammatesRequest(t *testing.T) {
	shared := openTestUrShared(t)
	approvalId, otherId, sha256 := sidecar.NewId(), sidecar.NewId(), strings.Repeat("ab", 32)
	facts := &sidecar.TeamAgentRequestFacts{
		AgentName: "build", MemberName: "ana@example.com", DeviceName: "phone", TeamAgentGiven: *testUrSharedGiven(sidecar.TeamAgentLevelPrompt), Reason: "to fix\x1b it",
		Replaces: testUrSharedGiven(sidecar.TeamAgentLevelLook),
	}
	shared.daemon.answers[sidecar.DaemonMethodTeamAgents] = &sidecar.TeamAgents{}
	shared.daemon.answers[sidecar.DaemonMethodApprovalsAppRequests] = &sidecar.DaemonApprovalsAppReply{Items: []*sidecar.DaemonApprovalsAppItem{
		{ApprovalId: &otherId, Kind: "mail_send"}, {ApprovalId: &approvalId, TeamAgent: facts},
	}}
	items := []*urRequestItem{}
	for _, id := range []*sidecar.Id{&otherId, &approvalId} {
		items = append(items, &urRequestItem{ApprovalId: id, RequestSha256: sha256, Kind: "agent_access", Text: "a request", Channel: "device", Uses: 1,
			Decisions: []string{sidecar.SidecarDecisionApprove, sidecar.SidecarDecisionDeny}})
	}
	items[0].Kind, items[1].TeamAgent = "mail_send", facts
	shared.daemon.answers[urMethodApprovalsRequests] = &urRequestsReply{Items: items}
	shared.daemon.answers[urMethodApprovalsList] = &urApprovalsReply{}

	_, _, printed := shared.run("y", "asked")
	for _, said := range []string{approvalId.String(), "ana@example.com on phone asks to use your session build", "at most $25.00", "to fix it", "the new access replaces that"} {
		if !strings.Contains(printed, said) {
			t.Errorf("the list lacks %q: %s", said, printed)
		}
	}
	if strings.Contains(printed, otherId.String()) {
		t.Errorf("another request stands there: %s", printed)
	}
	if code, _, _ := shared.run("y", "answer", otherId.String(), "--yes"); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("a request of another kind was answered here")
	}
	// a daemon that couldn't read the requests has none in its answer, which isn't that none waits
	waiting := shared.daemon.answers[sidecar.DaemonMethodApprovalsAppRequests]
	shared.daemon.answers[sidecar.DaemonMethodApprovalsAppRequests] = &sidecar.DaemonApprovalsAppReply{Items: []*sidecar.DaemonApprovalsAppItem{}, Unread: true}
	for _, args := range [][]string{{"asked"}, {"answer", approvalId.String(), "--yes"}} {
		if code, _, printed := shared.run("y", args...); code == urExitOk || !strings.Contains(printed, errUrAgentsTeamUnread.Error()) || shared.daemon.take(t, nil) != "" {
			t.Errorf("%v while the requests can't be read: exit %d, %s", args, code, printed)
		}
	}
	shared.daemon.answers[sidecar.DaemonMethodApprovalsAppRequests] = waiting
	// ur approve decides the same request, and says the same before its question
	for _, command := range []struct {
		yes []string
		no  []string
	}{
		{[]string{"agents", "answer", approvalId.String(), "--yes"}, []string{"agents", "answer", approvalId.String(), "--no"}},
		{[]string{"approve", approvalId.String()}, []string{"approve", approvalId.String(), "--deny"}},
	} {
		params := &urRequestDecideParams{}
		code, asked, printed := shared.runUr("y", command.yes...)
		if code != urExitOk || shared.daemon.take(t, params) != urMethodApprovalsRequest || params.ApprovalId != approvalId || params.Decision != sidecar.SidecarDecisionApprove || params.RequestSha256 != sha256 {
			t.Fatalf("%v: exit %d, %+v, %s", command.yes, code, params, printed)
		}
		_, after, said := strings.Cut(asked, urAgentsCantYours+"\n")
		if !said || !strings.HasPrefix(after, "approve it?") || strings.Contains(after, urAgentsCantYours) {
			t.Errorf("%v doesn't say once, right above its question, what they can do: %s", command.yes, asked)
		}
		if !strings.Contains(asked, "ana@example.com on phone asks to use your session build") || strings.Contains(asked, "\x1b") {
			t.Errorf("%v doesn't say who asks for what: %q", command.yes, asked)
		}
		code, asked, printed = shared.runUr("y", command.no...)
		if code != urExitOk || shared.daemon.take(t, params) != urMethodApprovalsRequest || params.Decision != sidecar.SidecarDecisionDeny || strings.Contains(asked, urAgentsCantYours) {
			t.Errorf("%v: exit %d, %+v, %s%s", command.no, code, params, asked, printed)
		}
		if _, asked, _ := shared.runUr("n", command.yes...); !strings.Contains(asked, urAgentsCantYours) || shared.daemon.take(t, nil) != "" {
			t.Errorf("%v: a no at the question was sent: %s", command.yes, asked)
		}
	}
	// nothing of it stands over a request of another kind, nor over one to look alone
	if _, asked, _ := shared.runUr("y", "approve", otherId.String()); strings.Contains(asked, urAgentsCantYours) || strings.Contains(asked, "asks to use") {
		t.Errorf("another kind: %s", asked)
	}
	facts.TeamAgentGiven = *testUrSharedGiven(sidecar.TeamAgentLevelLook)
	if _, asked, _ := shared.runUr("y", "approve", approvalId.String()); strings.Contains(asked, urAgentsCantYours) || !strings.Contains(asked, "asks to use your session build") {
		t.Errorf("to look alone: %s", asked)
	}
}

// An answer goes out only once the person saw the whole of it, by the digest of that very text; what can't go or can't be
// shown is refused before anybody is asked.
func TestAgentsAnswersGoOutAsTheyWereRead(t *testing.T) {
	shared := openTestUrShared(t)
	until := time.Now().Add(time.Hour).UnixMilli()
	answer := &sidecar.TeamAgentWaitingAnswer{AnswerId: sidecar.NewId(), AgentName: "build", MemberName: "ana@example.com", Task: "fix it", Text: "Done.\n\n\tAll of it.", Digest: "d1", UntilMillis: until}
	hidden, long, late := *answer, *answer, *answer
	hidden.AnswerId, hidden.Text = sidecar.NewId(), "Do\u202ene"
	long.AnswerId, long.Blocked = sidecar.NewId(), sidecar.TeamAgentBlockedLong
	late.AnswerId, late.UntilMillis = sidecar.NewId(), time.Now().Add(-time.Minute).UnixMilli()
	shared.daemon.answers[sidecar.DaemonMethodTeamAgentAnswers] = &sidecar.DaemonTeamAgentAnswersReply{Answers: []*sidecar.TeamAgentWaitingAnswer{answer, &hidden, &long, &late}}
	id := answer.AnswerId.String()

	if code, asked, printed := shared.run("y", "answers", id); code != urExitOk || asked != "" || !strings.Contains(printed, "All of it.") || shared.daemon.take(t, nil) != "" {
		t.Errorf("shown alone: %q, %s", asked, printed)
	}
	if code, asked, _ := shared.run("n", "answers", id, "--send"); code == urExitOk || !strings.Contains(asked, "    Done.\n    \n        All of it.") || shared.daemon.take(t, nil) != "" {
		t.Errorf("a no was sent: %s", asked)
	}
	params := &sidecar.DaemonTeamAgentAnswerParams{}
	if code, _, printed := shared.run("y", "answers", id, "--send"); code != urExitOk || shared.daemon.take(t, params) != sidecar.DaemonMethodTeamAgentAnswer ||
		params.AnswerId != answer.AnswerId || !params.Send || params.Digest != "d1" {
		t.Fatalf("exit %d, %+v, %s", code, params, printed)
	}
	for _, other := range []*sidecar.TeamAgentWaitingAnswer{&hidden, &long, &late} {
		if code, asked, _ := shared.run("y", "answers", other.AnswerId.String(), "--send"); code == urExitOk || asked != "" || shared.daemon.take(t, nil) != "" {
			t.Errorf("%+v was sent", other)
		}
		if code, _, printed := shared.run("y", "answers", other.AnswerId.String(), "--keep"); code != urExitOk || shared.daemon.take(t, params) == "" || params.Send {
			t.Errorf("%+v can't be kept: %s", other, printed)
		}
	}
	if code, _, _ := shared.run("y", "answers", "--send"); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("no answer was named")
	}
}

// A task goes once after a yes, by who may give tasks alone, and what came of it is printed.
func TestAgentsUse(t *testing.T) {
	shared := openTestUrShared(t)
	looks, prompts, none := testUrSharedAgent("looks", "ana@example.com"), testUrSharedAgent("build", "ana@example.com"), testUrSharedAgent("none", "ana@example.com")
	looks.Given, prompts.Given = testUrSharedGiven(sidecar.TeamAgentLevelLook), testUrSharedGiven(sidecar.TeamAgentLevelPrompt)
	shared.daemon.answers[sidecar.DaemonMethodTeamAgents] = &sidecar.TeamAgents{Agents: []*sidecar.TeamAgent{looks, prompts, none}}
	shared.daemon.answers[sidecar.DaemonMethodTeamAgentUse] = &sidecar.TeamAgentUse{Work: sidecar.TeamAgentWaits, Held: sidecar.TeamAgentHeldLimit,
		Answer: &sidecar.TeamAgentAnswer{State: sidecar.TeamAgentAnswerSent, Text: "Fixed.\x1b[2J"}}
	for _, args := range [][]string{{"use", "none"}, {"use", "looks", "fix it"}, {"use", "looks", "--stop"}, {"use", "build", "fix it", "--stop"}} {
		if code, _, printed := shared.run("y", args...); code == urExitOk || shared.daemon.take(t, nil) != "" {
			t.Errorf("%v: %s", args, printed)
		}
	}
	if code, _, printed := shared.run("y", "use", "build"); code != urExitOk || !strings.Contains(printed, "waits for a task") || !strings.Contains(printed, "spending limit") ||
		!strings.Contains(printed, "    Fixed.") || strings.Contains(printed, "\x1b") {
		t.Errorf("what it does: %q", printed)
	}
	shared.daemon.answers[sidecar.DaemonMethodTeamAgentUse] = &sidecar.TeamAgentUse{Work: sidecar.TeamAgentWaits, Held: "a_later_one"}
	if _, _, printed := shared.run("y", "use", "build"); !strings.Contains(printed, "it stopped and does no more for you now") {
		t.Errorf("a reason of a later version: %s", printed)
	}
	params := &sidecar.DaemonTeamAgentTaskParams{}
	code, asked, printed := shared.run("y", "use", "build", "fix it")
	if code != urExitOk || shared.daemon.take(t, params) != sidecar.DaemonMethodTeamAgentTask || params.Text != "fix it" || params.Ref != prompts.TeamAgentRef || params.TaskId == (sidecar.Id{}) {
		t.Fatalf("exit %d, %+v, %s", code, params, printed)
	}
	if !strings.Contains(asked, "fix it") || !strings.Contains(asked, "$25.00") || !strings.Contains(asked, "it can't run shell commands") {
		t.Errorf("the question: %s", asked)
	}
	if code, _, _ := shared.run("y", "use", "build", "--stop"); code != urExitOk || shared.daemon.take(t, nil) != sidecar.DaemonMethodTeamAgentStop {
		t.Error("it wasn't stopped")
	}
	// ur daemon opens the way to the session with this computer's unlock, and says why there is none
	shared.daemon.refusal = &sidecar.HarnessLinkRefusal{Reason: sidecar.HarnessLinkUnlockPrefix + string(sidecar.PersonUnlockUnsupported)}
	for _, args := range [][]string{{"use", "build"}, {"use", "build", "fix it"}} {
		if code, _, printed := shared.run("y", args...); code == urExitOk || !strings.Contains(printed, "ur can't ask for this computer's unlock here") {
			t.Errorf("%v without the unlock: exit %d, %q", args, code, printed)
		}
	}
	shared.daemon.refusal = nil
	shared.daemon.take(t, nil)
	// without a terminal to ask on, nothing goes
	shared.cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	if code := testUrRun(shared.cli, "agents", "use", "build", "fix it"); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("a task went with nobody asked")
	}
}

// An own session is shown, hidden, and one person's access ended on every device of theirs; what was given is given up.
func TestAgentsShareAndEnd(t *testing.T) {
	shared := openTestUrShared(t)
	page := &sidecar.TeamAgentPage{Name: "build", AgentId: sidecar.NewId(), HarnessName: "ur", Here: true, Offered: true}
	for i, person := range []string{"ana@example.com", "ben@example.com", "ana@example.com"} {
		access := &sidecar.TeamAgentAccess{TeamAgentGiven: *testUrSharedGiven(sidecar.TeamAgentLevelPrompt), MemberName: person, DeviceName: "phone"}
		access.GrantKey = string(rune('a' + i))
		page.Access = append(page.Access, access)
	}
	shared.daemon.answers[sidecar.DaemonMethodTeamAgentPage] = page
	shown := &sidecar.DaemonTeamAgentShowParams{}
	if code, asked, printed := shared.run("y", "share", "build", "on"); code != urExitOk || shared.daemon.take(t, shown) != sidecar.DaemonMethodTeamAgentShow || !shown.Shown ||
		shown.AgentId != page.AgentId || !strings.Contains(asked, "can ask to use it") {
		t.Errorf("exit %d, %+v, %s, %s", code, shown, asked, printed)
	}
	if code, _, _ := shared.run("y", "share", "build", "off"); code != urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("one that isn't shown was hidden")
	}
	if code, _, _ := shared.run("y", "share", "build", "maybe"); code == urExitOk {
		t.Error("neither on nor off")
	}
	if code, _, _ := shared.run("n", "end", "build", "ana@example.com"); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("it ended on a no")
	}
	ended := &sidecar.DaemonTeamAgentEndParams{}
	if code, _, printed := shared.run("y", "end", "build", "ana@example.com"); code != urExitOk ||
		shared.daemon.take(t, ended) != sidecar.DaemonMethodTeamAgentEnd+" "+sidecar.DaemonMethodTeamAgentEnd || ended.GrantKey != "c" {
		t.Errorf("exit %d, %+v, %s", code, ended, printed)
	}
	if code, _, _ := shared.run("y", "end", "build", "cleo@example.com"); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("nobody of that name has access")
	}

	// of another maker's harness a copy is shown, and the question says of what
	page.HarnessName, page.Copied, page.Folder = "claude", true, "/work/build"
	page.Copy = &sidecar.TeamAgentCopyMade{AgentId: sidecar.NewId(), FileCount: 7, LeftOutCount: 2}
	if code, asked, printed := shared.run("y", "share", "build", "on"); code != urExitOk || shared.daemon.take(t, shown) != sidecar.DaemonMethodTeamAgentShow || shown.AgentId != page.AgentId ||
		!strings.Contains(asked, "on a copy made now") || !strings.Contains(asked, "git tracks in /work/build") || !strings.Contains(asked, "doesn't use Claude Code") ||
		!strings.Contains(printed, "copied files: 7") || !strings.Contains(printed, "a secret in them: 2") {
		t.Errorf("exit %d, %s, %s", code, asked, printed)
	}
	page.Folder = ""
	if _, asked, _ := shared.run("n", "share", "build", "on"); !strings.Contains(asked, "No files are copied") || shared.daemon.take(t, nil) != "" {
		t.Errorf("a session with no folder: %s", asked)
	}
	page.NotShown = sidecar.TeamAgentNotShownClosed
	if code, _, printed := shared.run("y", "share", "build", "on"); code == urExitOk || !strings.Contains(printed, "isn't open now") || shared.daemon.take(t, nil) != "" {
		t.Errorf("one that isn't open was shown: %s", printed)
	}
	page.Here = false
	if code, _, _ := shared.run("y", "end", "build", "ana@example.com"); code == urExitOk || shared.daemon.take(t, nil) != "" {
		t.Error("access ended from another device")
	}

	theirs := testUrSharedAgent("docs", "ana@example.com")
	theirs.Given = testUrSharedGiven(sidecar.TeamAgentLevelLook)
	shared.daemon.answers[sidecar.DaemonMethodTeamAgents] = &sidecar.TeamAgents{Agents: []*sidecar.TeamAgent{theirs}}
	if code, _, printed := shared.run("y", "end", "docs"); code != urExitOk || shared.daemon.take(t, ended) != sidecar.DaemonMethodTeamAgentEnd || ended.GrantKey != "a1" {
		t.Errorf("given up: %+v, %s", ended, printed)
	}
}

// The words of these commands are theirs, not a task to search for, and a harness may run none of them.
func TestAgentsSharedWordsAreNoTasks(t *testing.T) {
	for word := range urAgentsTeamSubcommands {
		if urAgentsSubcommands[word] == nil {
			t.Errorf("%s is searched for", word)
		}
		if !slices.ContainsFunc(urAgentsTeamUsage, func(line string) bool { return strings.HasPrefix(line, "  ur agents "+word+" ") }) {
			t.Errorf("%s has no usage", word)
		}
	}
}
