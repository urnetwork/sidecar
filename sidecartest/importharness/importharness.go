// Package importharness stands in for the programs an import runs headless, Claude Code and Codex (DESIGN-COMPUTE
// §43.11). Each speaks on its input and output what the real one was recorded speaking there: Claude Code 2.1.355 with
// stream-json, Codex 0.179.0 as app-server. A Script takes the model's place and says what each message starts. What a
// program was sent and how each of its prompts was answered is kept for the test to read. No model, account or network
// is behind either, and no command is run: a call's output is the script's.
//
// The package imports nothing of sidecar's, so sidecar's own tests can use it.
package importharness

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
)

const (
	// The programs' names, as an import's row has them.
	Claude = "claude"
	Codex  = "codex"

	// The longest line a stand-in reads.
	lineMaxByteCount = 32 * 1024 * 1024
	// The exit status for a command line the real program would not serve this way.
	exitUsage = 2
)

// One command of the pack's, as the program lists it.
type Command struct {
	Name  string `json:"name"`
	About string `json:"about"`
	// Where Codex has its skill file. Empty is a path made from Name.
	Path string `json:"path,omitempty"`
	// The program's own, which is no command of the pack's.
	Builtin bool `json:"builtin,omitempty"`
}

// One response of the model's, and what comes of it.
type Step struct {
	Think string `json:"think,omitempty"`
	Say   string `json:"say,omitempty"`
	// Its calls, all in one response.
	Calls []*Call `json:"calls,omitempty"`
	// Questions of its own to the person.
	Ask []*Question `json:"ask,omitempty"`
	// Goes on until it is stopped.
	Wait bool `json:"wait,omitempty"`
	// Ends the turn as failed, for this reason.
	Fail string `json:"fail,omitempty"`
	// Ends the program here, with this exit status less one.
	Exit int `json:"exit,omitempty"`
	// Codex alone, as a message's first step: it starts no turn on the message, for this reason.
	Refuse string `json:"refuse,omitempty"`
}

// One call of a tool.
type Call struct {
	Tool  string          `json:"tool"`
	Input json.RawMessage `json:"input"`
	// Whether the person must allow it first, and whether Codex asks once more, to run it outside its sandbox.
	Permission bool `json:"permission,omitempty"`
	Retry      bool `json:"retry,omitempty"`
	// What it answers once allowed.
	Output string `json:"output,omitempty"`
	Failed bool   `json:"failed,omitempty"`
}

// One question.
type Question struct {
	Question string    `json:"question"`
	Header   string    `json:"header"`
	Multi    bool      `json:"multi,omitempty"`
	Secret   bool      `json:"secret,omitempty"`
	Options  []*Option `json:"options"`
}

// One choice.
type Option struct {
	Label       string `json:"label"`
	Description string `json:"description"`
}

// Answers what the model does with a message, one Step for each response.
type Script func(message string) []*Step

// The answer one prompt got.
type Decision struct {
	// The tool it was about, "question" for the program's own.
	Tool    string `json:"tool"`
	Allowed bool   `json:"allowed"`
	// Why not, where Claude Code was told.
	Why string `json:"why,omitempty"`
	// Each question's answer, by its words.
	Answers map[string]string `json:"answers,omitempty"`
}

// One program.
type Program struct {
	// Claude or Codex.
	Name     string
	Commands []*Command
	Script   Script
	// What Claude Code says its permission mode is. Empty is "default", in which it asks.
	Mode string
	// Never reads a request to stop.
	Deaf bool
	// Codex alone: after its first message's turn it starts one of its own, which works until it is stopped.
	Own bool

	stateLock sync.Mutex
	argv      []string
	messages  []string
	decisions []*Decision
	stops     int
}

// The command line it was last started with.
func (self *Program) Argv() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.argv)
}

// The messages it got, in order.
func (self *Program) Messages() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.messages)
}

// How its prompts were answered, in the order the answers came.
func (self *Program) Decisions() []*Decision {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.decisions)
}

// How often it was asked to stop a turn.
func (self *Program) Stops() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stops
}

func (self *Program) got(message string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.messages = append(self.messages, message)
}

func (self *Program) decided(decision *Decision) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.decisions = append(self.decisions, decision)
}

func (self *Program) stopped() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stops += 1
}

// Runs the program over argv until its input ends, ctx ends or a Step ends it, answering its exit status.
func (self *Program) Run(ctx context.Context, argv []string, stdin io.Reader, stdout io.Writer) int {
	self.stateLock.Lock()
	self.argv = slices.Clone(argv)
	self.stateLock.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wire := &wire{ctx: ctx, stdout: stdout, lines: make(chan map[string]json.RawMessage), waiting: map[string]chan json.RawMessage{}, stop: make(chan string, 1), deaf: self.Deaf}
	var err error
	switch {
	case self.Name == Claude && claudeServes(argv):
		go wire.read(stdin, wire.claude)
		err = (&claude{program: self, wire: wire}).run()
	case self.Name == Codex && slices.Equal(argv[min(1, len(argv)):], []string{"app-server"}):
		go wire.read(stdin, wire.codex)
		err = (&codex{program: self, wire: wire}).run()
	default:
		return exitUsage
	}
	var exit exitError
	if errors.As(err, &exit) {
		return int(exit)
	}
	return 0
}

// A Step that ends the program, with its exit status.
type exitError int

func (self exitError) Error() string {
	return "the script ends the program"
}

// The person stopped the turn.
var errStopped = errors.New("stopped")

// The two sides of a program's interface: its messages, the answers to what it asked, and its stops, each apart, as
// they come while a turn waits.
type wire struct {
	ctx    context.Context
	stdout io.Writer
	// closed once the input ends
	lines chan map[string]json.RawMessage
	// the id of a request to stop
	stop chan string
	deaf bool

	writeLock sync.Mutex
	stateLock sync.Mutex
	waiting   map[string]chan json.RawMessage
}

// Sorts the input's lines: take says whether it kept one for itself.
func (self *wire) read(stdin io.Reader, take func(line map[string]json.RawMessage) bool) {
	defer close(self.lines)
	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(nil, lineMaxByteCount)
	for scanner.Scan() {
		line := map[string]json.RawMessage{}
		if json.Unmarshal(scanner.Bytes(), &line) != nil || take(line) {
			continue
		}
		select {
		case self.lines <- line:
		case <-self.ctx.Done():
			return
		}
	}
}

// Hands on the id of a request to stop.
func (self *wire) stopAsked(id string) {
	if self.deaf {
		return
	}
	select {
	case self.stop <- id:
	case <-self.ctx.Done():
	}
}

// Writes one line.
func (self *wire) write(value any) {
	line, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.stdout.Write(append(line, '\n'))
}

// Where the answer to the program's own request id comes. Asked for before the request is written.
func (self *wire) await(id string) <-chan json.RawMessage {
	answered := make(chan json.RawMessage, 1)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.waiting[id] = answered
	return answered
}

func (self *wire) answered(id string, answer json.RawMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if answered := self.waiting[id]; answered != nil {
		delete(self.waiting, id)
		answered <- answer
	}
}

// Whether argv has flag with this value after it.
func hasFlag(argv []string, flag string, value string) bool {
	at := slices.Index(argv, flag)
	return 0 <= at && at+1 < len(argv) && argv[at+1] == value
}

// Decodes one member of a line, its zero value where it is not there or of another kind.
func member[T any](line map[string]json.RawMessage, name string) T {
	var value T
	_ = json.Unmarshal(line[name], &value)
	return value
}

// The name a path to a program ends with.
func Base(path string) string {
	return path[strings.LastIndex(path, "/")+1:]
}
