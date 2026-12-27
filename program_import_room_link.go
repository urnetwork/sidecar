//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The runtime link of an import's room: the owner's device keeps one stream open to the enclave's daemon, over which
// the daemon asks what only the owner can answer (§43.11, §43.12, K-126): which run is the import's now, whether a
// branch is protected, whether anything leaves the enclave, the person's own yes to one exact write, and whether the
// month still pays for a turn. The enclave can open no such stream and is told nothing but these answers.
//
// While no link stands, because the owner's device is away or its process ended, every write through the container's
// socket is refused as one that needs the person (ProgramImportWritesHolder), and no turn starts. A new link takes the
// place of the last.
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
)

// What the enclave's daemon asks.
const (
	programImportAskRun       = "run"
	programImportAskProtected = "protected"
	programImportAskReaches   = "reaches"
	programImportAskConsume   = "consume"
	programImportAskPushed    = "pushed"
	programImportAskCheck     = "check"
)

// The installed import a link is for, which the enclave holds every answer against.
type programImportRuntimeArgs struct {
	Name      string `json:"name"`
	EntryId   Id     `json:"entry_id"`
	ProgramId Id     `json:"program_id"`
	NetworkId Id     `json:"network_id"`
	// The agent whose budget every model call of the enclave spends (§43.7).
	BillingAgentId Id `json:"billing_agent_id"`
}

// One question of the enclave's to its owner.
type programImportAsk struct {
	Id     uint64          `json:"id"`
	Method string          `json:"method,omitempty"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// Whether the enclave that asks knows the codes that name a refusal's reason.
func (self *programImportAsk) reasons() bool {
	args := &programImportCheckArgs{}
	return self.Method == programImportAskCheck && json.Unmarshal(self.Args, args) == nil && args.Reasons
}

// The owner's answer to the question of that id, or the code of its refusal.
type programImportReply struct {
	Id     uint64          `json:"id"`
	Code   string          `json:"code,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

// What a check says of the enclave that asks. A device of an older release reads none of it and answers a budget's refusal
// as the month being spent; so does this one for an enclave that says nothing here.
type programImportCheckArgs struct {
	// Whether the enclave knows the codes that name a refusal's reason.
	Reasons bool `json:"reasons,omitempty"`
}

// The branch a question is about, with the run that pushed it and its tip where the question has them.
type programImportBranchArgs struct {
	Run    *ProgramImportExecution `json:"run,omitempty"`
	RepoId Id                      `json:"repo_id"`
	Branch string                  `json:"branch"`
	Tip    string                  `json:"tip,omitempty"`
}

// The write whose approval is used, and the digest it was approved by.
type programImportConsumeArgs struct {
	Write  ProgramImportWrite `json:"write"`
	Digest ProgramSha256      `json:"digest"`
}

// The enclave's half of a link: the write host of every call through the import's container.
type programImportRoomHost struct {
	link *programImportRoomLink

	stateLock sync.Mutex
	last      uint64
	closed    bool
	// The questions open, each with where its waiting and its reply go.
	asks map[uint64]chan *programImportReply
}

var _ ProgramImportWriteHost = (*programImportRoomHost)(nil)
var _ ProgramImportBranchHost = (*programImportRoomHost)(nil)

// Asks one question and waits for its answer until ctx ends, which withdraws it. A person's wait stops the call's own
// limit as it does on the owner's device (WithProgramImportWait).
func (self *programImportRoomHost) ask(ctx context.Context, method string, args, result any) error {
	raw, err := json.Marshal(args)
	if err != nil {
		return ErrProgramImportHeld
	}
	replies := make(chan *programImportReply, 2)
	id := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.link.settings.AskMaxCount <= len(self.asks) {
			return 0
		}
		self.last++
		self.asks[self.last] = replies
		return self.last
	}()
	if id == 0 {
		return ErrProgramImportHeld
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.asks, id)
	}()
	if self.link.sendJson(programImportFrameAsk, &programImportAsk{Id: id, Method: method, Args: raw}) != nil {
		return ErrProgramImportHeld
	}
	resume := ctx.Err
	for {
		select {
		case <-ctx.Done():
			self.link.sendJson(programImportFrameCancel, &programImportAsk{Id: id})
			return ctx.Err()
		case reply := <-replies:
			if reply == nil {
				return ErrProgramImportHeld
			}
			if reply.Id == 0 {
				resume = programImportWait(ctx)
				continue
			}
			if err := resume(); err != nil {
				return err
			}
			if reply.Code != "" {
				return programImportRoomError(reply.Code)
			}
			if result == nil {
				return ctx.Err()
			}
			return errors.Join(programImportRoomDecode(reply.Result, result), ctx.Err())
		}
	}
}

// Hands the owner's frames to their questions until the link ends.
func (self *programImportRoomHost) receive() {
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		for id, replies := range self.asks {
			delete(self.asks, id)
			close(replies)
		}
	}()
	for {
		kind, payload, err := self.link.receive()
		reply := &programImportReply{}
		if err != nil || kind != programImportFrameReply && kind != programImportFrameWaiting || programImportRoomDecode(payload, reply) != nil {
			return
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			replies := self.asks[reply.Id]
			if replies == nil {
				return
			}
			if kind == programImportFrameWaiting {
				reply = &programImportReply{}
			}
			select {
			case replies <- reply:
			default:
				// a question has one wait and one reply
				delete(self.asks, reply.Id)
				close(replies)
			}
		}()
	}
}

// See ProgramImportWriteHost.
func (self *programImportRoomHost) CurrentImportRun(ctx context.Context) (*ProgramImportExecution, error) {
	run := &ProgramImportExecution{}
	if err := self.ask(ctx, programImportAskRun, struct{}{}, run); err != nil {
		return nil, err
	}
	return run, nil
}

// See ProgramImportWriteHost.
func (self *programImportRoomHost) ImportBranchProtected(ctx context.Context, repoId Id, branch string) (bool, error) {
	protected := true
	if err := self.ask(ctx, programImportAskProtected, &programImportBranchArgs{RepoId: repoId, Branch: branch}, &protected); err != nil {
		return true, err
	}
	return protected, nil
}

// See ProgramImportWriteHost. An owner that does not answer leaves it reaching out.
func (self *programImportRoomHost) ImportReachesOut(ctx context.Context) bool {
	reaches := true
	return self.ask(ctx, programImportAskReaches, struct{}{}, &reaches) != nil || reaches
}

// See ProgramImportWriteHost.
func (self *programImportRoomHost) ConsumeImportWrite(ctx context.Context, request ProgramImportWrite, digest ProgramSha256) (*ProgramImportWriteUse, error) {
	use := &ProgramImportWriteUse{}
	if err := self.ask(ctx, programImportAskConsume, &programImportConsumeArgs{Write: request, Digest: digest}, use); err != nil {
		return nil, err
	}
	return use, nil
}

// What the owner says of a branch the import's run pushed, for the run to read; empty where it says nothing.
func (self *programImportRoomHost) ImportBranchPushed(ctx context.Context, run ProgramImportExecution, repoId Id, branch string, tip EvsGitOid) string {
	said := ""
	if self.ask(ctx, programImportAskPushed, &programImportBranchArgs{Run: &run, RepoId: repoId, Branch: branch, Tip: tip.String()}, &said) != nil {
		return ""
	}
	return said
}

// Whether the owner says a turn may start now.
func (self *ProgramImportRoom) checkPayment(ctx context.Context) error {
	self.stateLock.Lock()
	host := self.host
	self.stateLock.Unlock()
	if host == nil {
		return ErrProgramImportUnavailable
	}
	if err := host.ask(ctx, programImportAskCheck, &programImportCheckArgs{Reasons: true}, nil); err != nil {
		return err
	}
	// a turn begins, however short: the idle time starts anew once it is over
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.busy = true
	return nil
}

// Binds the write scope to the owner's link for as long as the link stands.
func (self *ProgramImportRoom) serveRuntime(ctx context.Context, link *programImportRoomLink, raw json.RawMessage, authorized func(ctx context.Context) bool) error {
	args := &programImportRuntimeArgs{}
	if err := programImportRoomDecode(raw, args); err != nil {
		return err
	}
	if args.EntryId == (Id{}) || args.ProgramId == (Id{}) || args.NetworkId == (Id{}) || args.BillingAgentId == (Id{}) || !authorized(ctx) {
		return ErrProgramImportChanged
	}
	// before the link stands, since no turn starts without one
	if err := self.args.Billing(args.BillingAgentId); err != nil {
		return err
	}
	// asked before the room's state is held, since the answer may be waited for
	if !authorized(ctx) {
		return ErrProgramImportChanged
	}
	host := &programImportRoomHost{link: link, asks: map[uint64]chan *programImportReply{}}
	previous, err := func() (*programImportRoomHost, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.phase != programImportRoomReady || self.start == nil || self.start.Name != args.Name {
			return nil, ErrProgramImportChanged
		}
		previous := self.host
		self.host = host
		self.args.Writes.bind(args.Name, args.EntryId, args.ProgramId, self.args.EnclaveId, args.NetworkId, host, self.args.Authorize)
		return previous, nil
	}()
	if err != nil {
		return err
	}
	if previous != nil {
		previous.link.conn.Close()
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.host == host {
			self.host = nil
		}
		self.args.Writes.unbind(host)
	}()
	if link.sendJson(programImportFrameAnswer, struct{}{}) == nil {
		host.receive()
	}
	return nil
}

// The owner's half: answers the enclave's questions from the installed import's own runtime until the link or ctx ends.
type programImportRuntimeServer struct {
	link  *programImportRoomLink
	host  ProgramImportWriteHost
	check func(ctx context.Context) error

	running   sync.WaitGroup
	stateLock sync.Mutex
	cancels   map[uint64]context.CancelFunc
}

// Answers the enclave's questions, several at once, until the link or ctx ends; returns once none is under way.
func (self *programImportRuntimeServer) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer self.running.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { self.link.conn.Close() })
	defer stop()
	stopAlive := self.link.alive()
	defer stopAlive()
	for {
		kind, payload, err := self.link.receive()
		if err != nil {
			return err
		}
		ask := &programImportAsk{}
		if kind != programImportFrameAsk && kind != programImportFrameCancel {
			return ErrProgramImportUnavailable
		}
		if err := programImportRoomDecode(payload, ask); err != nil {
			return err
		}
		if kind == programImportFrameCancel {
			self.withdraw(ask.Id)
			continue
		}
		askCtx, cancelAsk := context.WithCancel(ctx)
		if !self.open(ask.Id, cancelAsk) {
			cancelAsk()
			return ErrProgramImportUnavailable
		}
		self.running.Go(func() {
			defer self.withdraw(ask.Id)
			reply := &programImportReply{Id: ask.Id}
			result, err := self.answer(askCtx, ask)
			if err == nil {
				reply.Result, err = json.Marshal(result)
			}
			if err != nil {
				reply.Code = programImportRoomCode(err, ask.reasons())
			}
			self.link.sendJson(programImportFrameReply, reply)
		})
	}
}

// Takes up question id, refusing one already open and one past AskMaxCount.
func (self *programImportRuntimeServer) open(id uint64, cancel context.CancelFunc) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if id == 0 || self.cancels[id] != nil || self.link.settings.AskMaxCount <= len(self.cancels) {
		return false
	}
	self.cancels[id] = cancel
	return true
}

// Ends the work on question id, if it is still open.
func (self *programImportRuntimeServer) withdraw(id uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if cancel := self.cancels[id]; cancel != nil {
		cancel()
		delete(self.cancels, id)
	}
}

// Answers one question.
func (self *programImportRuntimeServer) answer(ctx context.Context, ask *programImportAsk) (any, error) {
	ctx = WithProgramImportWait(ctx, func(ctx context.Context) func() error {
		self.link.sendJson(programImportFrameWaiting, &programImportReply{Id: ask.Id})
		return ctx.Err
	})
	switch ask.Method {
	case programImportAskRun:
		return self.host.CurrentImportRun(ctx)
	case programImportAskReaches:
		return self.host.ImportReachesOut(ctx), nil
	case programImportAskCheck:
		return struct{}{}, self.check(ctx)
	case programImportAskConsume:
		args := &programImportConsumeArgs{}
		if err := programImportRoomDecode(ask.Args, args); err != nil {
			return nil, err
		}
		return self.host.ConsumeImportWrite(ctx, args.Write, args.Digest)
	case programImportAskProtected, programImportAskPushed:
		args := &programImportBranchArgs{}
		if err := programImportRoomDecode(ask.Args, args); err != nil {
			return nil, err
		}
		if ask.Method == programImportAskProtected {
			return self.host.ImportBranchProtected(ctx, args.RepoId, args.Branch)
		}
		host, ok := self.host.(ProgramImportBranchHost)
		raw, err := hex.DecodeString(args.Tip)
		tip := EvsGitOid{}
		if !ok || err != nil || copy(tip[:], raw) != len(tip) || len(raw) != len(tip) || args.Run == nil {
			return "", nil
		}
		return host.ImportBranchPushed(ctx, *args.Run, args.RepoId, args.Branch, tip), nil
	}
	return nil, ErrProgramImportUnavailable
}
