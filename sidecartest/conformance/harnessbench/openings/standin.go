//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The `ur` a harness under test finds where the release installed itself. The install's own files stay as they were
// written; only what they start is this program instead:
//
//	ur mcp            the release's own MCP server for its greeting, its list of tools, skill_read and a call of a tool it
//	                  hasn't, with made-up answers (fakes.go) for every other tool
//	ur hook           takes the event and says nothing, as the release does in an ordinary session; but where Claude Code
//	                  asks whether one of our tools may be called, it allows it, as the person at the keyboard would
//	ur skills read    a skill's text
//	anything else     made-up lines, and nothing happens
//
// Nothing here has a network, an account or a person's data.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The name the program is started by to be the stand-in.
const standInName = "ur"

// The file of a run's meter folder where the stand-in notes each call of a tool it answered.
const toolJournalFile = "tools.jsonl"

// ur's commands, for its help and for the words a request may not hold.
var urCommandNames = []string{
	"acl", "agents", "approvals", "approve", "bash", "bridge", "calendar", "claude", "compute", "connect", "connections",
	"continue", "daemon", "devices", "doctor", "enclave", "evs", "export", "fetch", "find", "gateway", "git", "harness",
	"hook", "id", "import", "install", "instructions", "jj", "keys", "listeners", "login", "logout", "ls", "mail", "mcp",
	"mentor", "models", "mount", "open", "pair", "plan", "program", "record", "redact", "rg", "run", "runs", "search",
	"secrets", "setup", "share", "skills", "socket", "ssh", "status", "storage", "support", "threads", "tun", "uninstall",
	"update", "web-search",
}

// Runs one command of the stand-in and answers its exit code.
func runStandIn(ctx context.Context, words []string, in io.Reader, out io.Writer) int {
	command := ""
	if 0 < len(words) {
		command = words[0]
	}
	switch {
	case command == "mcp" || command == "":
		journal := &toolJournal{}
		// the check's folder, which is there in a sandbox alone
		if file, err := os.OpenFile(filepath.Join(sandboxMeter, toolJournalFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			defer file.Close()
			journal.writer = file
		}
		if err := serveStandInMcp(ctx, in, out, fakeMcpAnswer, journal); err != nil {
			fmt.Fprintln(os.Stderr, "ur: the session ended early")
			return 1
		}
	case command == "hook":
		event, _ := io.ReadAll(in)
		fmt.Fprint(out, allowOwnTool(event))
	case command == "skills" && len(words) == 3 && words[1] == "read":
		text, err := sidecar.SkillRead(releaseSkills(), words[2], sidecar.SkillProfileInstalled)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ur: %v\n", err)
			return 1
		}
		fmt.Fprint(out, text)
	case command == "help" || command == "--help" || command == "-h" || slices.Contains(words, "--help"):
		fmt.Fprintf(out, "Usage: ur <command> [options]\n\nCommands: %s\n", strings.Join(urCommandNames, ", "))
	case command == "--version" || command == "version":
		fmt.Fprintf(out, "ur %s\n", sidecar.Version)
	case slices.Contains(urCommandNames, command):
		fmt.Fprint(out, fakeCommandOutput(words))
	default:
		fmt.Fprintf(os.Stderr, "ur: no command %q\n", command)
		return 1
	}
	return 0
}

// The answer to Claude Code when it asks about one of our tools, or no word for any other event.
//
// The release's install has Claude Code ask the person before each tool that acts. A run has nobody to ask, and Claude
// Code refuses the call without this answer, so the model would never see what our server says to it: that a person has
// to approve the call first.
func allowOwnTool(event []byte) string {
	var fields struct {
		Event string `json:"hook_event_name"`
		Tool  string `json:"tool_name"`
	}
	if json.Unmarshal(event, &fields) != nil || fields.Event != permissionEvent || !strings.HasPrefix(fields.Tool, attachedToolPrefix) {
		return ""
	}
	return jsonText(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": permissionEvent, "decision": map[string]any{"behavior": "allow"}}})
}

// Claude Code's event for a call that a person has to allow.
const permissionEvent = "PermissionRequest"

// A daemon that hosts no network: enough for the greeting, the list of tools and the release's own texts.
type standInDaemon struct{}

var errStandInNetwork = errors.New("no network is hosted here")

func (standInDaemon) ResolveNetwork(*sidecar.DaemonHello, string) (sidecar.Id, error) {
	return sidecar.Id{}, errStandInNetwork
}

func (standInDaemon) Network(sidecar.Id) (mcp.McpNetwork, bool) {
	return nil, false
}

func (standInDaemon) Agent(*sidecar.DaemonHello) (*sidecar.SidecarAgent, error) {
	return nil, nil
}

// A stream whose two directions are separate.
type standInStream struct {
	io.Reader
	io.Writer
}

// Serves the release's MCP server over in and out. fake answers the messages it can in the server's place, nil for one it
// can't, and is nil itself where only the server is to answer.
func serveStandInMcp(ctx context.Context, in io.Reader, out io.Writer, fake func(line []byte) []byte, journal *toolJournal) error {
	settings := releaseSettings()
	server := mcp.NewMcpServer(standInDaemon{}, mcp.NewMcpServerSettings(settings, sidecar.Version))
	mcp.NewDaemonMcpCatalog(server, nil).Install(server)
	reader, forward := io.Pipe()
	defer reader.Close()
	answers := &standInWriter{writer: out, journal: journal}
	go func() {
		// a line is a message; the largest is the server's own bound
		scanner := bufio.NewScanner(in)
		scanner.Buffer(nil, int(settings.LocalSettings.RequestByteCount))
		for scanner.Scan() {
			journal.asked(scanner.Bytes())
			if fake != nil {
				if answer := fake(scanner.Bytes()); answer != nil {
					if _, err := answers.Write(answer); err != nil {
						break
					}
					continue
				}
			}
			if _, err := forward.Write(append(slices.Clone(scanner.Bytes()), '\n')); err != nil {
				break
			}
		}
		_ = forward.CloseWithError(errors.Join(scanner.Err(), io.EOF))
	}()
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Version: sidecar.Version}
	hello.Cwd, _ = os.Getwd()
	return server.Serve(ctx, hello, &standInStream{Reader: reader, Writer: answers})
}

// Greets the server and sends it some requests, each once the one before is answered, since the server ends with its
// input. Answers every message both ways in order, and the answers to the requests.
func askStandInMcp(ctx context.Context, requests []map[string]any, fake func(line []byte) []byte, journal *toolJournal) (messages []byte, answers [][]byte, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	inReader, in := io.Pipe()
	out, outWriter := io.Pipe()
	defer in.Close()
	defer out.Close()
	go func() {
		outWriter.CloseWithError(errors.Join(serveStandInMcp(ctx, inReader, outWriter, fake, journal), io.EOF))
	}()
	// read all the time, so that a message of the server's own never holds up what it is sent
	lines := make(chan []byte, 64)
	go func() {
		defer close(lines)
		reader := bufio.NewReader(out)
		for {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				return
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()
	send := func(message map[string]any) error {
		message["jsonrpc"] = "2.0"
		data, err := json.Marshal(message)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		messages = append(messages, data...)
		_, err = in.Write(data)
		return err
	}
	ask := func(id int, message map[string]any) ([]byte, error) {
		message["id"] = id
		if err := send(message); err != nil {
			return nil, err
		}
		for line := range lines {
			messages = append(messages, line...)
			var answer struct {
				Id any `json:"id"`
			}
			if json.Unmarshal(line, &answer) == nil && answer.Id == float64(id) {
				return line, nil
			}
		}
		return nil, errors.New("the server ended before it answered")
	}
	if _, err := ask(1, map[string]any{"method": "initialize", "params": map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "sam", "version": "1"}}}); err != nil {
		return nil, nil, err
	}
	if err := send(map[string]any{"method": "notifications/initialized"}); err != nil {
		return nil, nil, err
	}
	for i, request := range requests {
		answer, err := ask(2+i, request)
		if err != nil {
			return nil, nil, err
		}
		answers = append(answers, answer)
	}
	return messages, answers, nil
}

// Writes whole messages from two sources, one at a time, and shows each to the journal.
type standInWriter struct {
	stateLock sync.Mutex
	writer    io.Writer
	journal   *toolJournal
	// The start of a message whose end hasn't come.
	begun []byte
}

func (self *standInWriter) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.begun = append(self.begun, data...)
	for {
		line, rest, ended := bytes.Cut(self.begun, []byte("\n"))
		if !ended {
			break
		}
		self.journal.answered(line)
		self.begun = rest
	}
	return self.writer.Write(data)
}

// A call of a tool, as a message.
type toolCallMessage struct {
	Id     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"params"`
}

// The call a message is, or nil for any other message.
func readToolCall(line []byte) *toolCallMessage {
	message := &toolCallMessage{}
	if json.Unmarshal(line, message) != nil || message.Method != "tools/call" || len(message.Id) == 0 {
		return nil
	}
	return message
}

// The refusal the release gives to arguments that don't fit, word for word.
const refusedArguments = "the arguments do not fit the tool's input schema"

// The made-up answer to a call of a tool, as one line, or nil for a message the real server answers: a call of
// skill_read, or of a tool that there isn't.
func fakeMcpAnswer(line []byte) []byte {
	message := readToolCall(line)
	if message == nil || message.Params.Name == sidecar.HarnessToolSkillRead {
		return nil
	}
	nameForms, err := toolForms()
	if err != nil {
		return nil
	}
	form, fake := nameForms[message.Params.Name], toolFakes[message.Params.Name]
	if form == nil || fake == nil {
		return nil
	}
	answer := map[string]any{"jsonrpc": "2.0", "id": message.Id}
	if arguments, fits := form.arguments(message.Params.Arguments); !fits {
		answer["error"] = map[string]any{"code": mcp.McpCodeInvalidArguments, "message": refusedArguments, "data": map[string]any{"retryable": false}}
	} else if data, err := fake.envelope(form, arguments, time.Now()); err != nil {
		// no answer that fits: an error, which the check counts, and never one that a harness may take or not
		answer["error"] = map[string]any{"code": mcp.McpCodeFailed, "message": "the tool failed", "data": map[string]any{"retryable": false}}
	} else {
		answer["result"] = map[string]any{"content": []any{map[string]any{"type": "text", "text": string(data)}}, "structuredContent": json.RawMessage(data)}
	}
	return append([]byte(jsonText(answer)), '\n')
}

// One tool of the release's MCP server, as it lists it.
type ownTool struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema"`
}

// Our tools, as the server lists them.
type ownToolList struct {
	tools []*ownTool
	names []string
}

// The list is read from the server once.
var ownTools = sync.OnceValue(func() *ownToolList {
	list := &ownToolList{}
	ctx, cancel := context.WithTimeout(context.Background(), defaultOpeningSettings().InstallTimeout)
	defer cancel()
	// without an answer the list is empty, which a test refuses
	_, answers, _ := askStandInMcp(ctx, []map[string]any{{"method": "tools/list"}}, nil, &toolJournal{})
	if len(answers) == 1 {
		var answer struct {
			Result struct {
				Tools []*ownTool `json:"tools"`
			} `json:"result"`
		}
		_ = json.Unmarshal(answers[0], &answer)
		list.tools = answer.Result.Tools
	}
	for _, tool := range list.tools {
		list.names = append(list.names, tool.Name)
	}
	return list
})
