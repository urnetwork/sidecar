//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// FakeAntigravity is one computer's Google Antigravity CLI: an executable named agy, the home its login and settings
// live in, and a recorder of what it was sent. The executable is a small script that starts the test's own binary as
// RunFakeAntigravity's process (antigravity_process.go), so the daemon under test finds, starts, talks to and kills a
// real program. FakeAntigravityGoogle is the company it calls.
//
// A computer keeps its Antigravity across releases, as an update does: SetRelease changes what the next start is.
//
// Safe for concurrent use.

package computetest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

const (
	// The release the fixtures pin, the least one a policy here asks for, and one below it.
	FakeAntigravityPinned = "1.5.24"
	FakeAntigravityLeast  = "1.5.22"
	FakeAntigravityOld    = "1.5.2"
	// A later release whose permission requests changed shape.
	FakeAntigravityChanged = "1.6.0"
)

// A computer with Antigravity installed and nobody signed in.
type FakeAntigravityArgs struct {
	// An absolute folder of the test's own. The binary, the home and the recorder are made in it.
	Directory string
	// The test's binary. Empty takes the running one.
	Executable string
	Google     *FakeAntigravityGoogle
	// The person's browser on this computer, which is given a page to open. Nil where there is none.
	Browser func(page string)
	// The address this computer's calls leave from. Zero takes the system's.
	Source netip.Addr
}

// See the file's header.
type FakeAntigravity struct {
	directory string
	browser   *http.Server

	stateLock sync.Mutex
	config    fakeAntigravityConfig
}

// Installs the pinned release.
func NewFakeAntigravity(args *FakeAntigravityArgs) (*FakeAntigravity, error) {
	if args == nil || args.Google == nil || !filepath.IsAbs(args.Directory) || strings.ContainsRune(args.Directory, '\'') {
		return nil, errors.New("computetest: a fake Antigravity needs a folder and a Google")
	}
	executable := args.Executable
	if executable == "" {
		var err error
		if executable, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	if strings.ContainsRune(executable, '\'') {
		return nil, fmt.Errorf("computetest: %q cannot be named in a script", executable)
	}
	self := &FakeAntigravity{directory: args.Directory}
	self.config = fakeAntigravityConfig{Version: FakeAntigravityPinned, Usage: true, Home: filepath.Join(args.Directory, "home"), Hosts: args.Google.hosts(),
		RootPem: args.Google.rootPem(), Source: args.Source, Recorder: filepath.Join(args.Directory, "recorder")}
	for _, folder := range []string{fakeAntigravityFolder(self.config.Home), self.config.Recorder, filepath.Join(args.Directory, "bin"), self.Work()} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return nil, err
		}
	}
	script := fmt.Sprintf("#!/bin/sh\nexport %s='%s'\nexec '%s' \"$@\"\n", fakeAntigravityEnv, self.configPath(), executable)
	if err := os.WriteFile(self.Binary(), []byte(script), 0o755); err != nil {
		return nil, err
	}
	if args.Browser != nil {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		self.browser = &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			page, err := io.ReadAll(io.LimitReader(request.Body, 1<<16))
			if err != nil {
				http.Error(writer, "no page", http.StatusBadRequest)
				return
			}
			writer.WriteHeader(http.StatusNoContent)
			go args.Browser(string(page))
		})}
		self.config.Browser = "http://" + listener.Addr().String() + "/open"
		go self.browser.Serve(listener)
	}
	if err := self.writeConfig(self.config); err != nil {
		self.Close()
		return nil, err
	}
	return self, nil
}

// Closes the computer's browser. The daemon under test ends the processes it started.
func (self *FakeAntigravity) Close() {
	if self.browser != nil {
		self.browser.Close()
	}
}

// The executable's absolute path.
func (self *FakeAntigravity) Binary() string { return filepath.Join(self.directory, "bin", "agy") }

// The home the login lives under.
func (self *FakeAntigravity) Home() string { return filepath.Join(self.directory, "home") }

// A folder of the daemon's own, for runs that name none.
func (self *FakeAntigravity) Work() string { return filepath.Join(self.directory, "work") }

// Antigravity's settings folder, which sidecar never opens.
func (self *FakeAntigravity) SettingsFolder() string { return fakeAntigravityFolder(self.Home()) }

// Where the script finds what the binary is.
func (self *FakeAntigravity) configPath() string { return filepath.Join(self.directory, "agy.json") }

// Replaces the configuration whole, so a start reads one release or the other.
func (self *FakeAntigravity) writeConfig(config fakeAntigravityConfig) error {
	data, err := json.Marshal(&config)
	if err != nil {
		return err
	}
	if err := os.WriteFile(self.configPath()+".next", data, 0o600); err != nil {
		return err
	}
	return os.Rename(self.configPath()+".next", self.configPath())
}

// Installs another release. The next start is that one.
func (self *FakeAntigravity) SetRelease(version string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	next := self.config
	next.Version, next.Usage, next.ChangedPermissions = version, version != FakeAntigravityOld, version == FakeAntigravityChanged
	if err := self.writeConfig(next); err != nil {
		return err
	}
	self.config = next
	return nil
}

// The person turns Google One AI credits on or off in Antigravity itself.
func (self *FakeAntigravity) SetCredits(on bool) error {
	self.stateLock.Lock()
	config := self.config
	self.stateLock.Unlock()
	return useFakeAntigravitySettings(&config, fakeAntigravitySettings, func(path string) error {
		data, err := json.Marshal(&fakeAntigravityPreferences{UseG1Credits: on, EnableTelemetry: true})
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
		(&fakeAntigravityProcess{config: &config}).record(&fakeAntigravityRecord{Kind: "open", Text: fakeAntigravitySettings})
		return nil
	})
}

// Whether somebody is signed in on this computer. It looks without opening the login.
func (self *FakeAntigravity) SignedIn() bool {
	_, err := os.Stat(filepath.Join(self.SettingsFolder(), fakeAntigravityLogin))
	return err == nil
}

// One start of the binary.
type FakeAntigravityStart struct {
	Pid    int
	Args   []string
	Folder string
	// The names of the variables it was started with.
	Env []string
}

// Every start so far, oldest first.
func (self *FakeAntigravity) Starts() ([]FakeAntigravityStart, error) {
	records, err := self.records("start")
	starts := []FakeAntigravityStart{}
	for _, record := range records {
		starts = append(starts, FakeAntigravityStart{Pid: record.Pid, Args: record.Args, Folder: record.Folder, Env: record.Env})
	}
	return starts, err
}

// One message a client sent over Antigravity's standard input, as the bytes it was.
type FakeAntigravityFrame struct {
	Pid  int
	Line string
	// Empty for an answer to one of Antigravity's own requests.
	Method string
	Params json.RawMessage
	Result json.RawMessage
}

// Every message of the protocol so far, oldest first, or only method's.
func (self *FakeAntigravity) Frames(method string) ([]FakeAntigravityFrame, error) {
	records, err := self.records("frame")
	if err != nil {
		return nil, err
	}
	frames := []FakeAntigravityFrame{}
	for _, record := range records {
		message := &fakeAntigravityFrame{}
		if err := json.Unmarshal([]byte(record.Text), message); err != nil {
			return nil, err
		}
		if method == "" || message.Method == method {
			frames = append(frames, FakeAntigravityFrame{Pid: record.Pid, Line: record.Text, Method: message.Method, Params: message.Params, Result: message.Result})
		}
	}
	return frames, nil
}

// The text of each prompt so far, oldest first.
func (self *FakeAntigravity) Prompts() ([]string, error) {
	frames, err := self.Frames("session/prompt")
	if err != nil {
		return nil, err
	}
	prompts := []string{}
	for _, frame := range frames {
		params := &fakeAntigravityParams{}
		if err := json.Unmarshal(frame.Params, params); err != nil {
			return nil, err
		}
		if len(params.Prompt) != 1 || params.Prompt[0].Type != "text" {
			return nil, fmt.Errorf("computetest: a prompt is not one text: %s", frame.Line)
		}
		prompts = append(prompts, params.Prompt[0].Text)
	}
	return prompts, nil
}

// Every command Antigravity ran, oldest first.
func (self *FakeAntigravity) Commands() ([]string, error) {
	records, err := self.records("command")
	commands := []string{}
	for _, record := range records {
		commands = append(commands, record.Text)
	}
	return commands, err
}

// How often Antigravity, or the person in it, opened each file of its settings folder.
func (self *FakeAntigravity) opens() (map[string]int, error) {
	records, err := self.records("open")
	names := map[string]int{}
	for _, record := range records {
		names[record.Text]++
	}
	return names, err
}

// The recorder's lines of one kind.
func (self *FakeAntigravity) records(kind string) ([]*fakeAntigravityRecord, error) {
	data, err := os.ReadFile(filepath.Join(self.directory, "recorder", "records.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	records := []*fakeAntigravityRecord{}
	for line := range bytes.Lines(data) {
		record := &fakeAntigravityRecord{}
		if err := json.Unmarshal(line, record); err != nil {
			return nil, err
		}
		if record.Kind == kind {
			records = append(records, record)
		}
	}
	return records, nil
}

// FakeAntigravityCodec stands for the record a conformance run keeps of each pinned release: which of them speak the
// protocol as sidecar does, and the names the release gives its login method and its account. No real release has one.
type FakeAntigravityCodec struct {
	// What passed, by version. A version without a row is refused.
	Releases map[string]sidecar.GooglePlanRelease
}

// The rows the fixtures' releases earn: the pinned and the least one speak the protocol, the changed one runs
// headless alone. The old one has a row too, so only the policy's least version refuses it.
func NewFakeAntigravityCodec() *FakeAntigravityCodec {
	return &FakeAntigravityCodec{Releases: map[string]sidecar.GooglePlanRelease{
		FakeAntigravityPinned:  {Version: FakeAntigravityPinned, Acp: true},
		FakeAntigravityLeast:   {Version: FakeAntigravityLeast, Acp: true},
		FakeAntigravityOld:     {Version: FakeAntigravityOld, Acp: true},
		FakeAntigravityChanged: {Version: FakeAntigravityChanged, ReadOnly: true},
	}}
}

// See sidecar.GooglePlanCodec.
func (self *FakeAntigravityCodec) Release(output []byte) (sidecar.GooglePlanRelease, error) {
	version, named := strings.CutPrefix(strings.TrimSpace(string(output)), "agy ")
	release, checked := self.Releases[version]
	if !named || !checked {
		return sidecar.GooglePlanRelease{}, sidecar.ErrGooglePlanVersion
	}
	return release, nil
}

// See sidecar.GooglePlanCodec.
func (self *FakeAntigravityCodec) Account(ctx context.Context, stream io.ReadWriteCloser, authenticate bool) (*sidecar.GooglePlanAccount, error) {
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	defer stop()
	lines := bufio.NewReaderSize(stream, fakeAntigravityMaxLine)
	id := 0
	call := func(method string, params any, result any) error {
		id++
		request, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		if err != nil {
			return err
		}
		if _, err := stream.Write(append(request, '\n')); err != nil {
			return err
		}
		line, err := lines.ReadBytes('\n')
		if err != nil {
			return err
		}
		reply := &fakeAntigravityFrame{}
		if err := json.Unmarshal(line, reply); err != nil {
			return err
		}
		if string(reply.Id) != fmt.Sprint(id) || len(reply.Error) != 0 {
			return sidecar.ErrGooglePlanProtocol
		}
		return json.Unmarshal(reply.Result, result)
	}
	var methods struct {
		AuthMethods []struct {
			Id string `json:"id"`
		} `json:"authMethods"`
	}
	if err := call("initialize", map[string]any{"protocolVersion": 1, "clientCapabilities": map[string]any{}}, &methods); err != nil {
		return nil, err
	}
	if authenticate {
		if len(methods.AuthMethods) != 1 || methods.AuthMethods[0].Id != fakeAntigravityMethod {
			return nil, sidecar.ErrGooglePlanProtocol
		}
		if err := call("authenticate", map[string]string{"methodId": fakeAntigravityMethod}, &struct{}{}); err != nil {
			return nil, err
		}
	}
	var named struct {
		Email     string                    `json:"email"`
		Plan      string                    `json:"plan"`
		Workspace bool                      `json:"workspace"`
		Models    []sidecar.GooglePlanModel `json:"models"`
	}
	if err := call(fakeAntigravityAccount, map[string]any{}, &named); err != nil {
		return nil, err
	}
	account := &sidecar.GooglePlanAccount{Account: named.Email, Plan: named.Plan, Workspace: named.Workspace}
	for _, model := range named.Models {
		account.Models = append(account.Models, sidecar.GooglePlanModel{Id: model.Id, Name: model.Name, Efforts: slices.Clone(model.Efforts), By: "session"})
	}
	return account, nil
}

// See sidecar.GooglePlanCodec.
func (self *FakeAntigravityCodec) ReadOnly(ctx context.Context, stream io.ReadWriteCloser, task string) (string, error) {
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	defer stop()
	message, err := json.Marshal(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": []map[string]string{{"type": "text", "text": task}}}})
	if err != nil {
		return "", err
	}
	if _, err := stream.Write(append(message, '\n')); err != nil {
		return "", err
	}
	lines := bufio.NewReaderSize(stream, fakeAntigravityMaxLine)
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			return "", err
		}
		var event struct {
			Type   string `json:"type"`
			Reason string `json:"stop_reason"`
			Result string `json:"result"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			return "", err
		}
		if event.Type != "result" {
			continue
		}
		if event.Reason == "quota_exceeded" {
			return "", sidecar.ErrGooglePlanLimit
		}
		return event.Result, nil
	}
}
