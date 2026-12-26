//go:build !ios_extension && !sidecar_http

package tuning

// program.go -- the tunings of ur.io's page are a program of their own (DESIGN-COMPUTE.md, 55.17), since few people tune
// and the page's own program has no room for it. Both are of one build and one origin, so nothing here is a format that
// another release reads:
//
//	program_page.go   the page's side, which has the person's Sidecar: it says what a model is, plays a run in its
//	                  Harness, and keeps the tunings' files in its store
//	program_serve.go  the program's side, a Tuner: the tasks, the search, the verdicts, the limit and the file that is sent
//
// The program has no key, no network and nothing of the person's but their tunings. A call of a run is made only once
// the program said that the limit admits it, which it does after the reservation is in the page's store. So whichever of
// the two ends first, nothing is spent that no ledger has.
//
// Each side asks and answers in whole messages, many at once.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

var (
	// The program ended, or never ran.
	ErrProgramGone = errors.New("the tuning's program is gone")
	// It isn't in this browser yet and can't be fetched now.
	ErrProgramOffline = errors.New("the tuning's program could not be loaded")
	// The site has a newer release than this page, which has to be loaded again.
	ErrProgramOutdated = errors.New("the page has to be loaded again")
)

// The way to the other program. Send is safe for concurrent use.
type ProgramPort interface {
	Send(message []byte)
	// The next message, for one goroutine. An error says why the other program is gone. Nothing comes after it.
	Next() ([]byte, error)
	Close()
}

// An ask, its end before its answer, or its answer.
type programMessage struct {
	// the asker's own number of it
	Id uint64 `json:"id"`
	// what is asked, empty in an answer
	Call string `json:"call,omitempty"`
	// who asked doesn't wait for it any more. It is answered all the same
	Over  bool            `json:"over,omitempty"`
	Body  json.RawMessage `json:"body,omitempty"`
	Error *programError   `json:"error,omitempty"`
}

// What the callers compare an error with, by the id that crosses, beside refusals.
var programErrors = map[string]error{
	"canceled": context.Canceled, "deadline": context.DeadlineExceeded, "reached": ErrLimit, "claim": ErrClaim, "params": errParams,
	"absent": sidecar.ErrSidecarStoreAbsent,
}

type programError struct {
	Text string   `json:"text"`
	Is   []string `json:"is,omitempty"`
	// a model's failure
	Model *programFailure `json:"model,omitempty"`
}

// All that a tuner needs of a model's failure. What a provider said stays where it was heard.
type programFailure struct {
	Code      sidecar.InferErrorCode `json:"code"`
	RetryAtMs int64                  `json:"retry_at_ms,omitempty"`
}

func newProgramFailure(failure *sidecar.InferError) *programFailure {
	if failure == nil {
		return nil
	}
	return &programFailure{Code: failure.Code, RetryAtMs: failure.RetryAtMs}
}

func (self *programFailure) failure() *sidecar.InferError {
	if self == nil {
		return nil
	}
	return &sidecar.InferError{Code: self.Code, RetryAtMs: self.RetryAtMs, Message: "the model gave no answer"}
}

// The error as it crosses.
func newProgramError(err error) *programError {
	crossing := &programError{Text: err.Error()}
	for _, known := range []map[string]error{refusals, programErrors} {
		for id, is := range known {
			if errors.Is(err, is) {
				crossing.Is = append(crossing.Is, id)
			}
		}
	}
	var failure *sidecar.InferError
	if errors.As(err, &failure) {
		crossing.Text, crossing.Model = "the model gave no answer", newProgramFailure(failure)
	}
	return crossing
}

// The error on the side that asked.
func (self *programError) err() error {
	crossed := &programCrossed{text: self.Text}
	for _, id := range self.Is {
		if is := refusals[id]; is != nil {
			crossed.is = append(crossed.is, is)
		} else if is := programErrors[id]; is != nil {
			crossed.is = append(crossed.is, is)
		}
	}
	if self.Model != nil {
		crossed.is = append(crossed.is, self.Model.failure())
	}
	return crossed
}

type programCrossed struct {
	text string
	is   []error
}

func (self *programCrossed) Error() string {
	return self.text
}

func (self *programCrossed) Unwrap() []error {
	return self.is
}

// Answers one ask of the program at the other end of peer.
type programServe func(ctx context.Context, peer *programPeer, call string, body json.RawMessage) (any, error)

// One side of the port. Safe for concurrent use.
type programPeer struct {
	// ends once the other program is gone
	ctx    context.Context
	cancel context.CancelFunc
	port   ProgramPort
	serve  programServe

	stateLock sync.Mutex
	next      uint64
	asked     map[uint64]chan *programMessage
	serving   map[uint64]context.CancelFunc
	// why the other program is gone
	gone error
}

// This side of port, which answers the other one by serve, each ask on a goroutine of its own.
func newProgramPeer(ctx context.Context, port ProgramPort, serve programServe) *programPeer {
	self := &programPeer{port: port, serve: serve, asked: map[uint64]chan *programMessage{}, serving: map[uint64]context.CancelFunc{}}
	self.ctx, self.cancel = context.WithCancel(ctx)
	go self.receive()
	return self
}

func (self *programPeer) send(message *programMessage) {
	// numbers, texts and bytes: it always encodes
	data, _ := json.Marshal(message)
	self.port.Send(data)
}

// Asks the other program, and reads its answer into answer, nil for none. An ask whose ctx ends is told so, and still
// answered: nothing that it started is left behind.
func (self *programPeer) ask(ctx context.Context, call string, args any, answer any) error {
	body, err := json.Marshal(args)
	if err != nil {
		return err
	}
	answers := make(chan *programMessage, 1)
	self.stateLock.Lock()
	if gone := self.gone; gone != nil {
		self.stateLock.Unlock()
		return gone
	}
	self.next++
	id := self.next
	self.asked[id] = answers
	self.stateLock.Unlock()
	self.send(&programMessage{Id: id, Call: call, Body: body})
	stop := context.AfterFunc(ctx, func() { self.send(&programMessage{Id: id, Call: call, Over: true}) })
	defer stop()
	message := <-answers
	switch {
	case message == nil:
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.gone
	case message.Error != nil:
		return message.Error.err()
	case answer == nil:
		return nil
	}
	return json.Unmarshal(message.Body, answer)
}

// Takes what comes until the other program is gone. Then every ask still open is over, on both sides.
func (self *programPeer) receive() {
	for {
		data, err := self.port.Next()
		if err != nil {
			self.stateLock.Lock()
			self.gone = err
			for id, answers := range self.asked {
				delete(self.asked, id)
				close(answers)
			}
			self.stateLock.Unlock()
			self.cancel()
			return
		}
		message := &programMessage{}
		if json.Unmarshal(data, message) != nil {
			continue
		}
		self.stateLock.Lock()
		switch {
		case message.Over:
			if over := self.serving[message.Id]; over != nil {
				over()
			}
		case message.Call != "":
			ctx, cancel := context.WithCancel(self.ctx)
			self.serving[message.Id] = cancel
			go self.answer(ctx, cancel, message)
		default:
			if answers := self.asked[message.Id]; answers != nil {
				delete(self.asked, message.Id)
				answers <- message
			}
		}
		self.stateLock.Unlock()
	}
}

func (self *programPeer) answer(ctx context.Context, cancel context.CancelFunc, message *programMessage) {
	defer cancel()
	reply := &programMessage{Id: message.Id}
	answer, err := self.serve(ctx, self, message.Call, message.Body)
	if err == nil {
		reply.Body, err = json.Marshal(answer)
	}
	if err != nil {
		reply.Body, reply.Error = nil, newProgramError(err)
	}
	self.stateLock.Lock()
	delete(self.serving, message.Id)
	self.stateLock.Unlock()
	self.send(reply)
}

// What an ask's body holds, or errParams.
func programArgs[T any](body json.RawMessage) (*T, error) {
	args := new(T)
	if json.Unmarshal(body, args) != nil {
		return nil, errParams
	}
	return args, nil
}

// What the page is asked.
const (
	programSubject = "subject"
	programListed  = "listed"
	programTrial   = "trial"
	programList    = "list"
	programRead    = "read"
	programWrite   = "write"
	programRemove  = "remove"
)

// What the program is asked beside the tuner's own methods.
const (
	// first of all, with a programOpen
	programStart = "start"
	// a call of a run wants to be made, and it was made
	programAdmit  = "admit"
	programSettle = "settle"
	// whether nothing runs and nothing goes on by itself, so that the program may end
	programIdle = "idle"
	// stops what runs, and answers once all it paid for is written
	programStop = "stop"
)

type programOpen struct {
	// of the page, whose Harness is what is measured
	Version   string        `json:"version"`
	WatchWait time.Duration `json:"watch_wait"`
}

// One file of the tunings, or the ones whose names start with Name.
type programFile struct {
	Name string `json:"name"`
	Data []byte `json:"data,omitempty"`
}

// HarnessTrialArgs without its functions and the folder, which is the page's.
type programTrialArgs struct {
	// the program's number of it
	Trial        uint64                       `json:"trial"`
	Model        string                       `json:"model"`
	Settings     sidecar.HarnessTunedSettings `json:"settings"`
	Prompt       string                       `json:"prompt"`
	Files        map[string][]byte            `json:"files"`
	ByteCount    int64                        `json:"byte_count"`
	MaxTurnCount int                          `json:"max_turns"`
	Timeout      time.Duration                `json:"timeout"`
}

// HarnessTrialResult. A file that is no regular one is null.
type programTrialResult struct {
	End     sidecar.HarnessTrialEnd   `json:"end"`
	Files   map[string][]byte         `json:"files"`
	Turns   int                       `json:"turns"`
	Elapsed time.Duration             `json:"elapsed"`
	Usage   sidecar.HarnessTrialUsage `json:"usage"`
	Failure *programFailure           `json:"failure,omitempty"`
}

type programAdmitArgs struct {
	Trial        uint64 `json:"trial"`
	WorstNanoUsd uint64 `json:"worst"`
}

type programSettleArgs struct {
	Admission uint64 `json:"admission"`
	// nil where none came
	Usage *sidecar.InferUsage `json:"usage"`
}

// Why the other program can't be asked now, for whoever has only its port's own word.
func ProgramGone(word string) error {
	switch word {
	case "offline":
		return ErrProgramOffline
	case "unverified":
		return ErrProgramOutdated
	}
	return fmt.Errorf("%w: %s", ErrProgramGone, word)
}
