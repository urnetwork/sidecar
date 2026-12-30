//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// ur daemon's agents methods (DESIGN-COMPUTE §15.1's ur agents rows, §15.3's Agents() in remote mode, §20.7's person in
// a thread, §20.8; SKILL-M11-08): what ur agents ls, send, broadcast, inbox, reply and revoke call, and a remote-mode app's
// Agents(), each over the network's agents client. The cli registers them with urDaemonMethodExtensions, giving them
// the caller's ancestry (Sidecar.HarnessAncestor) and its runs' taint (Sidecar.TaintAncestorRuns), read from the peer's
// pid, which the caller cannot set.
//
//	agents.list   the member's agents as the person's view shows them: with untrusted include, every agent's text,
//	              each run the caller's ancestry binds tainted first; with withhold, the default off a terminal, an
//	              untrusted writer's agent as its stub (§16.10's cli rule)
//	agents.send   a message, a broadcast, a reply or a close. The person's input path (§20.7's kind (a)): a call
//	              confirmed on /dev/tty or in an app's UI (D-CORE-13) from a caller with no harness process among its
//	              ancestors is written as the person's, bound to no run (AgentsClient.SendAsPerson). From under a harness
//	              it is that run's message, untrusted: written as the session's agent, its push's taint bit set, through
//	              agent_send's rules; a tainted ancestor's send kind 24 makes outward (to another member, or where
//	              another member's agents read) is filed as ur agents send, broadcast or reply through the Sidecar's gate,
//	              bound to that run (DaemonAgentsBackends.Authorize, SKILL-M13-01), the call answering the gate's pending
//	              approval until a person decides. A call neither confirmed nor under a harness is refused, never
//	              written down as an unknown run's: the person's input path is refused when no terminal answers
//	agents.revoke ends one agent of this device's for good, its key, its runs and its card (agents_end.go): the person's
//	              alone, confirmed on /dev/tty or in an app's UI, and refused to a caller with a harness process among
//	              its ancestors whatever answered it, so no agent ends another's registration, or its own to shed what
//	              readers know of it
//	agents.inbox  the person's threads, or one, with untrusted as agents.list's
//	agents.graph  the agent graph (agents_graph.go), with untrusted as agents.list's
//	agents.watch  a long poll of the person's view (agents_person.go): the messages after the caller's cursor, and
//	              whether the cards, statuses or summaries changed, waiting up to SkillSettings.DaemonWatchWait; one
//	              person's watch a network runs while any caller polls, closed once none has for twice that wait. A
//	              cursor of an earlier watch, as of the daemon before a restart, answers a gap at once
//	agents.working  whether an agent is at work on any of the member's devices (agents_working_daemon.go)
//
// A caller the daemon cannot read the ancestry of is under a harness, the closed reading. ur native-host relays none of
// these.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"
)

// The methods' names.
const (
	DaemonMethodAgentsList  = "agents.list"
	DaemonMethodAgentsSend  = "agents.send"
	DaemonMethodAgentsInbox = "agents.inbox"
	DaemonMethodAgentsGraph = "agents.graph"
	DaemonMethodAgentsWatch = "agents.watch"

	DaemonMethodAgentsRevoke = "agents.revoke"
)

var (
	// A call's params that do not decode, or break a method's rules; the text names nothing they held.
	ErrDaemonAgentsParams = errors.New("agents: the params do not fit the method")
	// The person's message was not confirmed on /dev/tty or in an app, and no harness is the caller's ancestor.
	ErrDaemonAgentsUnconfirmed = errors.New("agents: the person's message is confirmed on the terminal (/dev/tty) or in an app, " +
		"and none answered: nothing was sent")
	// A caller under a harness, or one whose ancestry the daemon cannot read, ends no agent.
	ErrDaemonAgentsRevokeHarness = errors.New("agents: only a person ends an agent's registration, from a terminal or an app of their own")
	// From under a harness, a message is its run's agent's, and the session names no agent.
	ErrDaemonAgentsNoAgent = errors.New("agents: under a harness, a message is its agent's: name the agent with --agent or " +
		"the project's .ur")
)

// agents.list's params.
type DaemonAgentsListParams struct {
	Network string `json:"network,omitempty"`
	Retired bool   `json:"retired,omitempty"`
	// withhold or include; "" reads withhold.
	Untrusted string `json:"untrusted,omitempty"`
}

// agents.send's params.
type DaemonAgentsSendParams struct {
	Network string `json:"network,omitempty"`
	// The recipient's name, "*" in a thread to all; "" for a broadcast or a reply to the thread's last sender.
	To      string `json:"to,omitempty"`
	Subject string `json:"subject,omitempty"`
	Body    string `json:"body,omitempty"`
	// The thread to continue or close.
	Thread string `json:"thread,omitempty"`
	// Opens a thread to every agent.
	Broadcast bool `json:"broadcast,omitempty"`
	// Scope of a new broadcast, mine or team.
	Scope string `json:"scope,omitempty"`
	// Writes kind close in Thread.
	Close bool `json:"close,omitempty"`
}

// agents.send's answer: what was written, and whether as the person's own words or as a run's.
type DaemonAgentsSendReply struct {
	*AgentSendToolResult
	// Written as the person's (§20.7's kind (a)); false for a harness run's message, which reads untrusted.
	Person bool `json:"person"`
}

// agents.revoke's params: an agent of this device by its name.
type DaemonAgentsRevokeParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
}

// agents.inbox's params.
type DaemonAgentsInboxParams struct {
	Network   string `json:"network,omitempty"`
	Thread    string `json:"thread,omitempty"`
	Untrusted string `json:"untrusted,omitempty"`
}

// agents.graph's params.
type DaemonAgentsGraphParams struct {
	Network   string `json:"network,omitempty"`
	Retired   bool   `json:"retired,omitempty"`
	Agent     string `json:"agent,omitempty"`
	Untrusted string `json:"untrusted,omitempty"`
}

// agents.watch's params: the cursor the last answer gave, "" for the first call, which answers the cursor alone.
type DaemonAgentsWatchParams struct {
	Network   string `json:"network,omitempty"`
	Cursor    string `json:"cursor,omitempty"`
	Untrusted string `json:"untrusted,omitempty"`
}

// One message of agents.watch's answer, with its notification where it gives one.
type DaemonAgentsWatchMessage struct {
	Message      *AgentThreadMessage `json:"message"`
	Notification *AgentNotification  `json:"notification,omitempty"`
}

// agents.watch's answer.
type DaemonAgentsWatchReply struct {
	Messages []*DaemonAgentsWatchMessage `json:"messages"`
	// The cursor to send next.
	Cursor string `json:"cursor"`
	// The cards, statuses or summaries changed since the cursor: read the list and the graph again.
	Changed bool `json:"changed,omitempty"`
	// Messages past the cursor that the daemon no longer holds, or a cursor of an earlier watch, as of the daemon before
	// a restart, past which nobody knows what came: read the inbox again. What the watch of now told follows whole.
	Gap bool `json:"gap,omitempty"`
	// Untrusted writers' messages whose text was withheld.
	Withheld int `json:"withheld,omitempty"`
}

// What the methods read of the caller and the network: the cli's, from the peer's pid.
type DaemonAgentsBackends struct {
	// Whether the caller has a harness process of the network's runs among its ancestors; true where it cannot say.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	// Taints each run the caller's ancestry binds, fsynced, before untrusted text returns to it.
	TaintAncestors func(ctx context.Context, call *DaemonCall) error
	// The network's agents client; nil reads the call's Sidecar's.
	Client func(sidecar *Sidecar) (*AgentsClient, error)
	// The run the caller's ancestry binds: whether it is tainted and why, which a send under a harness files kind 24
	// by (SKILL-M13-01). Nil reads every caller under a harness tainted, for no reason the daemon can name.
	AncestorRun func(ctx context.Context, call *DaemonCall) (*AgentsAncestorRun, error)
	// Files a kind-24 use for the caller's send through the Sidecar's gate, bound to its ancestor's run: its outcome,
	// or the gate's *ApprovalPendingError while a person decides. Nil refuses such a send (ErrAgentSendOutward).
	Authorize func(ctx context.Context, call *DaemonCall, run *AgentsAncestorRun, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)
}

// The params of call, strictly.
func decodeDaemonAgentsParams(call *DaemonCall, params any) error {
	if err := decodeDaemonSocketParams(call, params); err != nil {
		return fmt.Errorf("%w: %w", ErrDaemonAgentsParams, err)
	}
	return nil
}

// Whether untrusted asks for the text: "" and withhold keep stubs.
func daemonAgentsInclude(untrusted string) (bool, error) {
	include, err := agentToolInclude(untrusted)
	if err != nil {
		return false, ErrDaemonAgentsParams
	}
	return include, nil
}

// The methods over backends (see the file header).
func DaemonAgentsMethods(backends *DaemonAgentsBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonAgentsBackends{}
	}
	underHarness := backends.UnderHarness
	if underHarness == nil {
		underHarness = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	taintAncestors := backends.TaintAncestors
	if taintAncestors == nil {
		taintAncestors = func(ctx context.Context, call *DaemonCall) error {
			return errors.New("agents: this daemon cannot taint its caller's runs, so it returns no untrusted text")
		}
	}
	clientOf := backends.Client
	if clientOf == nil {
		clientOf = func(sidecar *Sidecar) (*AgentsClient, error) { return sidecar.AgentsClient() }
	}
	open := func(call *DaemonCall, params any) (*AgentsClient, error) {
		if err := decodeDaemonAgentsParams(call, params); err != nil {
			return nil, err
		}
		if call.Sidecar == nil {
			return nil, fmt.Errorf("%w: no network's sidecar", ErrDaemonAgentsParams)
		}
		return clientOf(call.Sidecar)
	}
	// the taint the include of untrusted text runs first, as the caller's ancestry binds it
	taintFirst := func(call *DaemonCall) func(ctx context.Context) error {
		return func(ctx context.Context) error { return taintAncestors(ctx, call) }
	}
	hub := newDaemonAgentsHub()
	return []*DaemonMethod{
		newDaemonAgentsWorkingHub().method(),
		{
			Name:    DaemonMethodAgentsList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAgentsListParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				include, err := daemonAgentsInclude(params.Untrusted)
				if err != nil {
					return nil, err
				}
				if include {
					// the person's view, every text, its readers' runs tainted first
					if err := taintAncestors(ctx, call); err != nil {
						return nil, fmt.Errorf("%w: %w", ErrAgentsTaintFirst, err)
					}
					return client.List(ctx, &AgentListArgs{IncludeRetired: params.Retired})
				}
				return client.List(ctx, &AgentListArgs{IncludeRetired: params.Retired, ForModel: true})
			},
		},
		{
			Name:    DaemonMethodAgentsSend,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAgentsSendParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				if err := agentsCheckBroadcastScope(params.Scope, params.Broadcast && params.Thread == "" && params.To == "" && !params.Close); err != nil {
					return nil, ErrDaemonAgentsParams
				}
				person := &AgentPersonSendArgs{To: params.To, Subject: params.Subject, Body: params.Body, Thread: params.Thread,
					Broadcast: params.Broadcast, Scope: params.Scope, Close: params.Close}
				switch {
				case underHarness(ctx, call):
					// that run's message, untrusted, never the person's
					if call.Agent == nil || call.Agent.Label == "" {
						return nil, ErrDaemonAgentsNoAgent
					}
					run := &AgentsAncestorRun{Bound: true, Tainted: true}
					if backends.AncestorRun != nil {
						if run, err = backends.AncestorRun(ctx, call); err != nil {
							return nil, err
						}
					}
					var authorize func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)
					if backends.Authorize != nil {
						authorize = func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
							return backends.Authorize(ctx, call, run, request)
						}
					}
					result, err := daemonAgentsRunSend(ctx, client, call.Sidecar, call.Agent.Label, person, run, authorize)
					if err != nil {
						return nil, err
					}
					return &DaemonAgentsSendReply{AgentSendToolResult: result}, nil
				case call.Confirmed:
					result, err := client.SendAsPerson(ctx, person)
					if err != nil {
						return nil, err
					}
					return &DaemonAgentsSendReply{AgentSendToolResult: result, Person: true}, nil
				}
				return nil, ErrDaemonAgentsUnconfirmed
			},
		},
		{
			Name:    DaemonMethodAgentsRevoke,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAgentsRevokeParams{}
				if err := decodeDaemonAgentsParams(call, params); err != nil {
					return nil, err
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", ErrDaemonAgentsParams)
				}
				if !call.Confirmed || underHarness(ctx, call) {
					return nil, ErrDaemonAgentsRevokeHarness
				}
				return call.Sidecar.EndAgent(ctx, params.Name)
			},
		},
		{
			Name:    DaemonMethodAgentsInbox,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAgentsInboxParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				include, err := daemonAgentsInclude(params.Untrusted)
				if err != nil {
					return nil, err
				}
				// the caller may feed a model: withheld, or its runs tainted first for the text
				return client.PersonInbox(ctx, &AgentPersonInboxArgs{Thread: params.Thread, ForModel: true, Include: include,
					TaintFirst: taintFirst(call)})
			},
		},
		{
			Name:    DaemonMethodAgentsGraph,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAgentsGraphParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				include, err := daemonAgentsInclude(params.Untrusted)
				if err != nil {
					return nil, err
				}
				if include {
					if err := taintAncestors(ctx, call); err != nil {
						return nil, fmt.Errorf("%w: %w", ErrAgentsTaintFirst, err)
					}
					return client.Graph(ctx, &AgentsGraphArgs{Retired: params.Retired, Agent: params.Agent})
				}
				return client.Graph(ctx, &AgentsGraphArgs{Retired: params.Retired, Agent: params.Agent, ForModel: true})
			},
		},
		{
			Name:    DaemonMethodAgentsWatch,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonAgentsWatchParams{}
				client, err := open(call, params)
				if err != nil {
					return nil, err
				}
				include, err := daemonAgentsInclude(params.Untrusted)
				if err != nil {
					return nil, err
				}
				if include {
					if err := taintAncestors(ctx, call); err != nil {
						return nil, fmt.Errorf("%w: %w", ErrAgentsTaintFirst, err)
					}
				}
				return hub.wait(ctx, client, call.SessionDone, params.Cursor, include)
			},
		},
	}
}

// A message from under a harness: the session agent's, through agent_send's rules, its push tainted, so every reader
// takes it as an unknown run's, untrusted (SKILL-M11-08); a send kind 24 makes outward (to another member, or where
// another member's agents read) filed through authorize as ur agents send, broadcast or reply, with the ancestor run's
// taint reasons (SKILL-M13-01), refused where authorize is nil. Since the push reads tainted whatever the run, so does
// kind 24's rule: an untainted run's such send asks too, the closed reading.
func daemonAgentsRunSend(ctx context.Context, client *AgentsClient, sidecar *Sidecar, agent string, args *AgentPersonSendArgs, run *AgentsAncestorRun,
	authorize func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)) (*AgentSendToolResult, error) {
	toolsArgs := &AgentsToolsArgs{Client: func() (*AgentsClient, error) { return client, nil }}
	if sidecar != nil {
		toolsArgs.EnclaveReach, toolsArgs.Secrets, toolsArgs.ScanSharedWrite = sidecar.agentsEnclaveReach, sidecar.safetySecrets, sidecar.ScanSharedWrite
	}
	tools, err := NewAgentsTools(toolsArgs)
	if err != nil {
		return nil, err
	}
	tool := AgentTaintedSendToolUrSend
	switch {
	case args.Broadcast:
		tool = AgentTaintedSendToolUrBroadcast
	case args.Thread != "":
		tool = AgentTaintedSendToolUrReply
	}
	caller := &AgentsToolCaller{Agent: agent, NameFixed: true, Tainted: func() bool { return true }, Authorize: authorize, Tool: tool}
	if run != nil {
		reasons := slices.Clone(run.TaintReasons)
		caller.TaintReasons = func() []RunTaintReason { return reasons }
	}
	var answer *AgentsToolAnswer
	switch {
	case args.Close:
		answer, err = tools.Close(ctx, caller, &AgentCloseToolArgs{Thread: args.Thread})
	case args.Broadcast:
		answer, err = tools.Broadcast(ctx, caller, &AgentBroadcastToolArgs{Subject: args.Subject, Body: args.Body, Scope: args.Scope})
	default:
		answer, err = tools.Send(ctx, caller, &AgentSendToolArgs{To: args.To, Subject: args.Subject, Body: args.Body, Thread: args.Thread})
	}
	if err != nil {
		return nil, err
	}
	return answer.Data.(*AgentSendToolResult), nil
}

// The person's watches agents.watch polls, one a network's client while any caller polls. Safe for concurrent use.
type daemonAgentsHub struct {
	stateLock sync.Mutex
	watches   map[*AgentsClient]*daemonAgentsHubWatch
}

// An empty hub.
func newDaemonAgentsHub() *daemonAgentsHub {
	return &daemonAgentsHub{watches: map[*AgentsClient]*daemonAgentsHubWatch{}}
}

// One network's person watch as the hub keeps it: its messages in order, each numbered, the last
// DaemonWatchMessageCount held, and a channel closed at each change.
type daemonAgentsHubWatch struct {
	client *AgentsClient
	ready  chan struct{}
	// The startup result is published by closing ready. startCancel is held while startup is pending.
	watch       *AgentPersonWatch
	startErr    error
	startCancel context.CancelFunc

	// the number this watch began at, past those of the network's earlier watches (daemonAgentsWatchStart)
	start uint64

	stateLock sync.Mutex
	// the number of the newest message told, and the held ones, oldest first
	seq      uint64
	messages []*daemonAgentsHubMessage
	// the number of the newest message held no longer, 0 for none
	droppedSeq uint64
	// the number the view last changed at
	changedSeq uint64
	updated    chan struct{}
	// callers waiting now, and when the last one left
	waiting  map[*daemonAgentsWatchPoll]struct{}
	lastUsed time.Time
}

// One caller waiting on a hub watch: its call's ctx and its session's end.
type daemonAgentsWatchPoll struct {
	ctx         context.Context
	sessionDone <-chan struct{}
}

// Whether the caller still waits: neither its call nor its session has ended.
func (self *daemonAgentsWatchPoll) active() bool {
	if self.ctx.Err() != nil {
		return false
	}
	select {
	case <-self.sessionDone:
		return false
	default:
		return true
	}
}

// One held message.
type daemonAgentsHubMessage struct {
	seq     uint64
	message *DaemonAgentsWatchMessage
	// whether its text taints a reader, withheld from a caller that did not include it
	taints bool
}

// One client's watch that has told nothing yet and is not ready, begun now.
func newDaemonAgentsHubWatch(client *AgentsClient) *daemonAgentsHubWatch {
	now := client.clock.Now()
	start := daemonAgentsWatchStart(now)
	return &daemonAgentsHubWatch{client: client, ready: make(chan struct{}), start: start, seq: start, changedSeq: start,
		updated: make(chan struct{}), waiting: map[*daemonAgentsWatchPoll]struct{}{}, lastUsed: now}
}

// The number a watch begun at now counts from: the time in microseconds, which no watch's messages outrun. A daemon that
// restarts and a watch that closed because nobody polled count on from there, so the cursor a caller still holds is
// known for an earlier watch's and does not hide as many of the new one's messages as the earlier one had told.
func daemonAgentsWatchStart(now time.Time) uint64 {
	return uint64(max(now.UnixMicro(), 0))
}

// Holds one startup or running watch per client. Registration only reserves the slot under the hub lock.
func (self *daemonAgentsHub) watchOf(client *AgentsClient, poll *daemonAgentsWatchPoll) *daemonAgentsHubWatch {
	self.stateLock.Lock()
	if watch := self.watches[client]; watch != nil {
		watch.stateLock.Lock()
		watch.waiting[poll] = struct{}{}
		watch.stateLock.Unlock()
		self.stateLock.Unlock()
		return watch
	}
	ctx, cancel := context.WithCancel(context.Background())
	watch := newDaemonAgentsHubWatch(client)
	watch.startCancel = cancel
	watch.waiting[poll] = struct{}{}
	self.watches[client] = watch
	self.stateLock.Unlock()
	go self.startWatch(ctx, cancel, watch)
	return watch
}

// Reads the starting snapshot outside the hub lock. The last departing caller can retire an unfinished startup.
func (self *daemonAgentsHub) startWatch(ctx context.Context, cancel context.CancelFunc, watch *daemonAgentsHubWatch) {
	defer cancel()
	_, err := watch.client.WatchPerson(ctx, &AgentPersonWatchArgs{
		Message: watch.told,
		Changed: watch.changed,
		Admit: func(personWatch *AgentPersonWatch) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			watch.stateLock.Lock()
			defer watch.stateLock.Unlock()
			if self.watches[watch.client] != watch {
				return context.Canceled
			}
			for poll := range watch.waiting {
				if poll.active() {
					watch.watch = personWatch
					watch.startCancel = nil
					close(watch.ready)
					return nil
				}
			}
			return context.Canceled
		},
	})
	if err == nil {
		return
	}
	self.stateLock.Lock()
	watch.stateLock.Lock()
	if self.watches[watch.client] == watch {
		delete(self.watches, watch.client)
	}
	watch.startErr = err
	watch.startCancel = nil
	close(watch.ready)
	watch.stateLock.Unlock()
	self.stateLock.Unlock()
}

// Takes one message the person's watch told.
func (self *daemonAgentsHubWatch) told(message *AgentThreadMessage, notification *AgentNotification) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.seq += 1
	self.messages = append(self.messages, &daemonAgentsHubMessage{seq: self.seq, taints: message.Trust != AgentMessageTrustPerson &&
		message.Trust != AgentMessageTrustMemberRun && message.Trust != AgentMessageTrustSupport,
		message: &DaemonAgentsWatchMessage{Message: message, Notification: notification}})
	if overflow := len(self.messages) - max(self.client.settings.DaemonWatchMessageCount, 1); 0 < overflow {
		self.droppedSeq = self.messages[overflow-1].seq
		self.messages = self.messages[overflow:]
	}
	close(self.updated)
	self.updated = make(chan struct{})
}

// Notes the view changed.
func (self *daemonAgentsHubWatch) changed() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.seq += 1
	self.changedSeq = self.seq
	close(self.updated)
	self.updated = make(chan struct{})
}

// A first call's answer: the cursor alone.
func (self *daemonAgentsHubWatch) begin() *DaemonAgentsWatchReply {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &DaemonAgentsWatchReply{Messages: []*DaemonAgentsWatchMessage{}, Cursor: strconv.FormatUint(self.seq, 10)}
}

// The answer for cursor now, and the channel the next change closes; empty where nothing is past the cursor.
func (self *daemonAgentsHubWatch) answer(cursor uint64, include bool) (*DaemonAgentsWatchReply, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reply := &DaemonAgentsWatchReply{Messages: []*DaemonAgentsWatchMessage{}, Cursor: strconv.FormatUint(self.seq, 10)}
	if cursor < self.start || self.seq < cursor {
		// an earlier watch's cursor: the view may have changed since, and all that this watch told is new to the caller
		cursor = self.start
		reply.Changed, reply.Gap = true, true
	}
	if cursor < self.changedSeq {
		reply.Changed = true
	}
	if cursor < self.droppedSeq {
		reply.Gap = true
	}
	for _, held := range self.messages {
		if held.seq <= cursor {
			continue
		}
		message := held.message
		if held.taints && !include {
			// the text of a message that taints reaches only a caller that tainted its runs for it
			withheld := *message.Message
			withheld.Subject, withheld.Body = "", ""
			message = &DaemonAgentsWatchMessage{Message: &withheld, Notification: message.Notification}
			if message.Notification != nil {
				notification := *message.Notification
				notification.Subject = ""
				message.Notification = &notification
			}
			reply.Withheld += 1
		}
		reply.Messages = append(reply.Messages, message)
	}
	return reply, self.updated
}

// Waits for what follows cursor: at once where something does, else until a change, SkillSettings.DaemonWatchWait,
// the caller leaving or ctx's end. A first call, with no cursor, answers the cursor alone.
func (self *daemonAgentsHub) wait(ctx context.Context, client *AgentsClient, sessionDone <-chan struct{}, cursorText string, include bool) (*DaemonAgentsWatchReply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-sessionDone:
		return nil, context.Canceled
	default:
	}
	var cursor uint64
	if cursorText != "" {
		var err error
		cursor, err = strconv.ParseUint(cursorText, 10, 64)
		if err != nil {
			return nil, ErrDaemonAgentsParams
		}
	}
	poll := &daemonAgentsWatchPoll{ctx: ctx, sessionDone: sessionDone}
	watch := self.watchOf(client, poll)
	defer self.leave(watch, poll)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-sessionDone:
		return nil, context.Canceled
	case <-watch.ready:
		if watch.startErr != nil {
			return nil, watch.startErr
		}
	}
	if cursorText == "" {
		return watch.begin(), nil
	}
	reply, updated := watch.answer(cursor, include)
	if 0 < len(reply.Messages) || reply.Changed || reply.Gap || client.settings.DaemonWatchWait <= 0 {
		return reply, nil
	}
	elapsed := make(chan struct{})
	stop := client.clock.AfterFunc(client.settings.DaemonWatchWait, func() { close(elapsed) })
	defer stop()
	select {
	case <-updated:
	case <-elapsed:
	case <-sessionDone:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	reply, _ = watch.answer(cursor, include)
	return reply, nil
}

// The last caller cancels an unfinished startup. A running watch closes after its ordinary idle interval.
func (self *daemonAgentsHub) leave(watch *daemonAgentsHubWatch, poll *daemonAgentsWatchPoll) {
	idle := 2 * max(watch.client.settings.DaemonWatchWait, watch.client.settings.WatchPassMinInterval)
	self.stateLock.Lock()
	watch.stateLock.Lock()
	delete(watch.waiting, poll)
	watch.lastUsed = watch.client.clock.Now()
	held := self.watches[watch.client] == watch
	var cancel context.CancelFunc
	if held && len(watch.waiting) == 0 && watch.startCancel != nil {
		delete(self.watches, watch.client)
		cancel = watch.startCancel
		held = false
	}
	watch.stateLock.Unlock()
	self.stateLock.Unlock()
	if cancel != nil {
		cancel()
	}
	if !held {
		return
	}
	watch.client.clock.AfterFunc(idle, func() {
		closing := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			watch.stateLock.Lock()
			defer watch.stateLock.Unlock()
			if len(watch.waiting) != 0 || watch.watch == nil || watch.client.clock.Now().Sub(watch.lastUsed) < idle || self.watches[watch.client] != watch {
				return false
			}
			delete(self.watches, watch.client)
			return true
		}()
		if closing {
			watch.watch.Close()
		}
	})
}
