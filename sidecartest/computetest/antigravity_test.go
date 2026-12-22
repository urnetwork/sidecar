//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package computetest

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// This test's binary is also the `agy` the fixture installs.
func init() { RunFakeAntigravity() }

var _ sidecar.GooglePlanCodec = (*FakeAntigravityCodec)(nil)

const testAntigravityEmail = "dana@mail.example"

// Google with Dana's account, and her computer with Antigravity on it. Her browser signs in as she does.
func newTestAntigravity(t *testing.T) (*FakeAntigravityGoogle, *FakeAntigravity) {
	t.Helper()
	google, err := NewFakeAntigravityGoogle(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(google.Close)
	google.SetAccount(&FakeAntigravityAccount{Email: testAntigravityEmail, Plan: "Google AI Pro",
		Models: []sidecar.GooglePlanModel{{Id: "gemini-4-carbon", Name: "Gemini 4 Carbon", Efforts: []sidecar.InferEffort{sidecar.InferEffortLow, sidecar.InferEffortHigh}}},
		Limits: []sidecar.GooglePlanLimit{FakeAntigravityLimit("gemini", "5h", 0.2, time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC))}})
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	antigravity, err := NewFakeAntigravity(&FakeAntigravityArgs{Directory: folder, Google: google, Browser: func(page string) {
		signedIn, err := google.SignIn(t.Context(), "browser/1", page, testAntigravityEmail)
		if err != nil {
			t.Errorf("sign in on Google's page: %v", err)
			return
		}
		response, err := http.Get(signedIn.ReturnUrl)
		if err != nil {
			t.Errorf("return to Antigravity: %v", err)
			return
		}
		response.Body.Close()
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(antigravity.Close)
	return google, antigravity
}

// One started `agy`, its two streams joined.
type testAntigravityProcess struct {
	io.ReadCloser
	io.WriteCloser
	command *exec.Cmd
}

// Ends the process.
func (self *testAntigravityProcess) Close() error {
	self.WriteCloser.Close()
	self.command.Process.Kill()
	self.ReadCloser.Close()
	return self.command.Wait()
}

func testAntigravityCommand(ctx context.Context, antigravity *FakeAntigravity, folder string, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, antigravity.Binary(), args...)
	command.Dir, command.Env = folder, []string{"HOME=" + antigravity.Home(), "PATH=" + os.Getenv("PATH")}
	return command
}

func startTestAntigravity(t *testing.T, antigravity *FakeAntigravity, folder string, args ...string) *testAntigravityProcess {
	t.Helper()
	command := testAntigravityCommand(t.Context(), antigravity, folder, args...)
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	process := &testAntigravityProcess{ReadCloser: output, WriteCloser: input, command: command}
	t.Cleanup(func() { process.Close() })
	return process
}

// Nobody is signed in until Dana's own browser did it, and the codec reads the account the process names.
func signInTestAntigravity(t *testing.T, antigravity *FakeAntigravity) {
	t.Helper()
	if antigravity.SignedIn() {
		t.Fatal("somebody is signed in on a new computer")
	}
	process := startTestAntigravity(t, antigravity, antigravity.Work(), "acp")
	account, err := NewFakeAntigravityCodec().Account(t.Context(), process, true)
	if err != nil {
		t.Fatal(err)
	}
	if account.Account != testAntigravityEmail || account.Plan != "Google AI Pro" || len(account.Models) != 1 || account.Models[0].By != "session" || !antigravity.SignedIn() {
		t.Fatalf("the signed-in account reads %+v", account)
	}
}

// Speaks the protocol as a client does, one line a message.
type testAntigravityClient struct {
	t      *testing.T
	stream *testAntigravityProcess
	lines  *bufio.Scanner
	called int
}

func (self *testAntigravityClient) send(message map[string]any) {
	self.t.Helper()
	message["jsonrpc"] = "2.0"
	line, err := json.Marshal(message)
	if err == nil {
		_, err = self.stream.Write(append(line, '\n'))
	}
	if err != nil {
		self.t.Fatal(err)
	}
}

func (self *testAntigravityClient) read() *fakeAntigravityFrame {
	self.t.Helper()
	frame := &fakeAntigravityFrame{}
	if !self.lines.Scan() {
		self.t.Fatalf("Antigravity ended: %v", self.lines.Err())
	}
	if err := json.Unmarshal(self.lines.Bytes(), frame); err != nil {
		self.t.Fatal(err)
	}
	return frame
}

// The next message that is no report of a tool call.
func (self *testAntigravityClient) next() *fakeAntigravityFrame {
	self.t.Helper()
	for {
		frame := self.read()
		if frame.Method != "session/update" || !strings.Contains(string(frame.Params), `"sessionUpdate":"tool_call`) {
			return frame
		}
	}
}

// Sends one request and reads its answer, which nothing else comes before.
func (self *testAntigravityClient) call(method string, params, result any) {
	self.t.Helper()
	self.called++
	self.send(map[string]any{"id": self.called, "method": method, "params": params})
	frame := self.read()
	if len(frame.Error) != 0 || frame.Method != "" {
		self.t.Fatalf("%s answered %s %s", method, frame.Method, frame.Error)
	}
	if err := json.Unmarshal(frame.Result, result); err != nil {
		self.t.Fatal(err)
	}
}

func openTestAntigravitySession(t *testing.T, antigravity *FakeAntigravity, folder, mode string) (*testAntigravityClient, string) {
	t.Helper()
	process := startTestAntigravity(t, antigravity, antigravity.Work(), "acp", "--sandbox")
	client := &testAntigravityClient{t: t, stream: process, lines: bufio.NewScanner(process)}
	var opened struct {
		SessionId string `json:"sessionId"`
	}
	client.call("initialize", map[string]any{"protocolVersion": 1}, &struct{}{})
	client.call("session/new", map[string]any{"cwd": folder, "mcpServers": []any{}}, &opened)
	client.call("session/set_mode", map[string]string{"sessionId": opened.SessionId, "modeId": mode}, &struct{}{})
	client.call("session/set_config_option", map[string]string{"sessionId": opened.SessionId, "configId": "model", "value": "gemini-4-carbon"}, &struct{}{})
	client.call("session/set_config_option", map[string]string{"sessionId": opened.SessionId, "configId": "thinking", "value": "high"}, &struct{}{})
	return client, opened.SessionId
}

// The sign-in goes through Google's page and stays in Antigravity's folder. A task edits a file and runs a command only
// as the client allows each, and Google hears of it from Antigravity alone.
func TestFakeAntigravityRunsATask(t *testing.T) {
	google, antigravity := newTestAntigravity(t)
	signInTestAntigravity(t, antigravity)
	google.Script(&FakeAntigravityScript{Task: "add a test", Answer: "Added.", Steps: []*FakeAntigravityStep{
		{Kind: FakeAntigravityEdit, Path: "parser_test.go", Text: "package parser\n"},
		{Kind: FakeAntigravityCommand, Command: "touch ran"},
	}})
	folder := t.TempDir()
	client, session := openTestAntigravitySession(t, antigravity, folder, fakeAntigravityModeDefault)
	client.send(map[string]any{"id": 100, "method": "session/prompt", "params": map[string]any{"sessionId": session,
		"prompt": []map[string]string{{"type": "text", "text": "add a test for the parser"}}}})
	for _, answer := range []string{"allow", "reject"} {
		asked := client.next()
		if asked.Method != "session/request_permission" {
			t.Fatalf("Antigravity sent %s before it asked", asked.Method)
		}
		client.send(map[string]any{"id": asked.Id, "result": map[string]any{"outcome": map[string]string{"outcome": "selected", "optionId": answer}}})
	}
	said := client.next()
	if said.Method != "session/update" || !strings.Contains(string(said.Params), "Added.") {
		t.Fatalf("Antigravity's last message is %s %s", said.Method, said.Params)
	}
	var ended struct {
		Reason string `json:"stopReason"`
	}
	if done := client.next(); json.Unmarshal(done.Result, &ended) != nil || ended.Reason != "end_turn" {
		t.Fatalf("the turn ended as %s %s", done.Result, done.Error)
	}
	if data, err := os.ReadFile(filepath.Join(folder, "parser_test.go")); err != nil || string(data) != "package parser\n" {
		t.Fatalf("the allowed edit wrote %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(folder, "ran")); !os.IsNotExist(err) {
		t.Fatalf("the denied command ran: %v", err)
	}
	if commands, err := antigravity.Commands(); err != nil || len(commands) != 0 {
		t.Fatalf("Antigravity ran %q, %v", commands, err)
	}
	if prompts, err := antigravity.Prompts(); err != nil || !slices.Equal(prompts, []string{"add a test for the parser"}) {
		t.Fatalf("Antigravity was sent %q, %v", prompts, err)
	}
	generated := 0
	for _, request := range google.Requests() {
		browser := request.Host == FakeAntigravitySignInHost
		if browser != (request.Agent == "browser/1") || !browser && request.Agent != fakeAntigravityAgent+FakeAntigravityPinned {
			t.Errorf("%s sent %s %s%s", request.Agent, request.Method, request.Host, request.Path)
		}
		if request.Path == "/v1/generate" {
			generated++
			if request.Email != testAntigravityEmail || request.Model != "gemini-4-carbon" || request.Thinking != "high" || request.Status != http.StatusOK {
				t.Errorf("a model call reads %+v", request)
			}
		}
	}
	if generated != 3 || len(google.Secrets()) != 3 {
		t.Errorf("%d model calls and %d secrets, want 3 and 3", generated, len(google.Secrets()))
	}
}

// A computer with no browser prints Google's page and takes the code it shows. A plan with nothing left ends a task on
// its limit, headless mode does nothing that would ask, and an old release reports no usage.
func TestFakeAntigravityRelayLimitAndReleases(t *testing.T) {
	google, antigravity := newTestAntigravity(t)
	login := startTestAntigravity(t, antigravity, antigravity.Work(), "acp", "--login")
	lines := bufio.NewReader(login)
	page := ""
	for !strings.HasPrefix(page, "https://") {
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		page = strings.TrimSpace(line)
	}
	shown, err := google.SignIn(t.Context(), "phone/1", page, testAntigravityEmail)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(login, shown.Code+"\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, lines); err != nil {
		t.Fatal(err)
	}
	if err := login.command.Wait(); err != nil || !antigravity.SignedIn() {
		t.Fatalf("the relayed sign-in ended with %v", err)
	}

	usage := func() ([]byte, error) {
		return testAntigravityCommand(t.Context(), antigravity, antigravity.Work(), "usage", "--json").Output()
	}
	if err := antigravity.SetCredits(true); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Limits  []sidecar.GooglePlanLimit `json:"limits"`
		Credits bool                      `json:"useG1Credits"`
	}
	if output, err := usage(); err != nil || json.Unmarshal(output, &report) != nil || len(report.Limits) != 1 || report.Limits[0].Left != 0.2 || !report.Credits {
		t.Fatalf("the usage reads %s, %v", output, err)
	}

	google.Script(&FakeAntigravityScript{Task: "plan it", Answer: "The plan.", Steps: []*FakeAntigravityStep{{Kind: FakeAntigravityEdit, Path: "plan.md", Text: "written"}}})
	folder := t.TempDir()
	headless := startTestAntigravity(t, antigravity, folder, fakeAntigravityHeadless...)
	if answer, err := NewFakeAntigravityCodec().ReadOnly(t.Context(), headless, "plan it"); err != nil || answer != "The plan." {
		t.Fatalf("headless mode answered %q, %v", answer, err)
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 {
		t.Fatalf("headless mode left %v, %v", entries, err)
	}

	if err := google.SetLimits(testAntigravityEmail, FakeAntigravityLimit("gemini", "5h", 0, time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	spent := startTestAntigravity(t, antigravity, folder, fakeAntigravityHeadless...)
	if _, err := NewFakeAntigravityCodec().ReadOnly(t.Context(), spent, "plan it"); err != sidecar.ErrGooglePlanLimit {
		t.Fatalf("a spent plan answered %v", err)
	}

	if err := antigravity.SetRelease(FakeAntigravityOld); err != nil {
		t.Fatal(err)
	}
	if output, err := usage(); err == nil {
		t.Fatalf("%s reports its usage: %s", FakeAntigravityOld, output)
	}
	version, err := testAntigravityCommand(t.Context(), antigravity, antigravity.Work(), "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	if release, err := NewFakeAntigravityCodec().Release(version); err != nil || release.Version != FakeAntigravityOld {
		t.Fatalf("the version reads %+v, %v", release, err)
	}
	if _, err := NewFakeAntigravityCodec().Release([]byte("agy 9.9.9\n")); err != sidecar.ErrGooglePlanVersion {
		t.Fatalf("an unknown release answered %v", err)
	}
}
