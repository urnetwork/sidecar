//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.7's resume, continue and fork across the member's devices (CTXH-M11-05; R-CTXH-4, R-CTXH-7,
// D-CTXH-5, D-CTXH-9, D-CTXH-11, CF-18): a run read from the vault on any consented device of the member and started
// again there as a new run that hangs from it, by HARN's Harness.Continue.
//
//	resume    the same run on the device that ran it, its run id kept: Harness.Reopen (harness_reopen.go), from the
//	          daemon's journal and the vault; nothing here
//	continue  a new run whose first node's parent is the old run's tip, the newest node its writer journaled (a failed
//	          or aborted answer aside), on the old run's model unless the person picks another, the change journaled as
//	          the new run's model_change naming the old; refused while the old run is live, its agent running in this
//	          Harness or its status working, waiting or blocked (§20.6), and, failing closed, while that status cannot
//	          be read; refused while the tip's body is not held here (withheld past a cap, dropped or erased), so a run
//	          made past a cap continues only on its own device until its bodies leave it
//	fork      a new run from any node this device reads in the run, of its own runs or another agent's it reviews
//	          (CO-19), never refused for liveness; clone is a fork at the tip, Pi's clone
//	context   the path from that node to its root, into another run where a parent link crosses, cut above the first
//	          node whose body this device does not hold (erased, withheld, dropped), which a rebuild reads unverifiable;
//	          a node that failed the reader's checks refuses the whole continuation. A part not held reads as its marker
//	          (§24.10's after row) and makes the new run's calls inexact. The context is harness-3's of that path: the
//	          system messages on it, then the messages from its newest compaction on
//	taint     the new run starts tainted (reason inherited) if any node of that context is flagged, untrusted (a tagged
//	          sidecar other than the member's own enclave wrote it, D-CTXH-9) or holds the Harness's untrusted member;
//	          a move never clears taint (I-9). It takes the private and limited_use marks of every node of the context
//	bytes     the new run copies no byte of the old but its cache salt's line (below): its first node names the old run's
//	          node by a parent link alone, and the Harness's journal holds the path's nodes, as read, in memory to render
//	          from (§24.5, Q-CTXH-5)
//	salt      the new run's own system text starts with the salt of the one it takes over (§6.6), so its remote calls keep
//	          the old run's cache hits; where that text holds none, is cut away or is an untrusted writer's, the new run
//	          draws a salt of its own (harness_agent.go)
//	record    the new run's stage-2 context entry names continues_run_id and continues_entry_id, the old run and the
//	          session_entry of the node it continues (RECORD.md section 4.3 as Appendix D amends it), so an erasure
//	          finds the continuation
//	checked   it starts at a node whose writer's right was judged (record_unchecked.go), and over none that is unchecked;
//	          vouched ones may lie below it. Any other is refused, naming the last node a fork could start at: the start
//	          never moves by itself, and the person can still read and copy the text (owner decision 1125)
//	enclave   the person's confirmation binds an enclave and its incarnation to this plan (session_continue_enclave.go)
//	store     a run is read from this device's vault in the network's current store, and continues or forks only where
//	          that store is read (D-CTXH-5, D-HARN-17): on Community the network store or this device's island, so a run
//	          of a store this device does not read is not found here. A read of what this device's cache lacks while
//	          the store's holder is away answers EVS_HOLDER_OFFLINE naming the holder by its quoted device name and
//	          sidecar_id, as the Harness's evs and record tools do; nothing is planned or started from a partial read
//
// A continued run gets the context, not the workspace: temp files end with their run, and a web search's results stay
// stubs, so a continued run that needs them searches again (§24.7, §24.9). The run's bodies are fetched only now, as it
// is continued (SessionReader.Open), each held to its header's commitment. A node that a tagged writer alone makes
// untrusted is not fenced in the new run's requests, since a rebuild reads trust from the recorded item alone and must
// equal what was sent: its run starts tainted instead.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What a continuation does (§24.7's acts).
type SessionContinueAct string

const (
	// A new run from the old run's tip, refused while the old run is live.
	SessionContinueActContinue SessionContinueAct = "continue"
	// A new run from any node this device reads, never refused for liveness.
	SessionContinueActFork SessionContinueAct = "fork"
	// Pi's clone: a fork at the tip.
	SessionContinueActClone SessionContinueAct = "clone"
)

var (
	// The spec names no run, an act or a node a continuation does not take, or no model where the run names none.
	ErrSessionContinueInvalid = errors.New("session continue: not a continuation this device takes")
	// The run is live, its agent at work in this Harness or its status working, waiting or blocked, or its status could
	// not be read: a fork goes on where a continue is refused.
	ErrSessionContinueLive = errors.New("session continue: the run is live; fork it, or continue once it is idle")
	// Into an enclave: CTXH-M14-01's, with HARN-M14-04's harness_continue and the person's confirmation.
	ErrSessionContinueEnclave = errors.New("session continue: no admitted agents' enclave for this continuation")
	// The run's tip is not held on this device: its body is withheld past a cap, dropped or erased, so it continues
	// only on its own device, or as a fork of an earlier node.
	ErrSessionContinueUnheld = errors.New("session continue: the run's newest node is not held here")
	// The device that had the session went on with it after the plan was made.
	ErrSessionContinueChanged = errors.New("session continue: the session went on meanwhile, so look at it again")
	// A node of the context failed the reader's checks, or is no Harness entry: nothing is continued from it.
	ErrSessionContinueRefused = errors.New("session continue: a node of the context cannot be continued")
)

// What a person asks to continue (§24.7; the sdk's Continue takes it as JSON).
type SessionContinueSpec struct {
	RunId Id `json:"run"`
	// The node to fork at: its id, as hex or dashed, or a unique prefix of its hex of at least
	// SessionSettings.NodePrefixMinCount characters. Empty takes the run's tip.
	At string `json:"at,omitempty"`
	// continue (the default), fork or clone.
	Act SessionContinueAct `json:"act,omitempty"`
	// The model the new run takes; empty takes the old run's.
	Model string `json:"model,omitempty"`
	// The new agent's registered name; empty takes the harness config's default.
	Name string `json:"name,omitempty"`
	// The agents' enclave the person selected. A continuation there requires the exact preview they confirmed.
	Enclave   string               `json:"enclave,omitempty"`
	Confirmed *SessionContinuePlan `json:"confirmed_plan,omitempty"`
	// The Harness's entry a live run's own agent stands at, for the plan of its crossing alone: the run may hold newer
	// ones beside its path. Empty for every other plan.
	leaf string
}

// What a continuation would take before it starts: DESIGN-UI.md's T10, where it last ran, the model, and what carries
// over.
type SessionContinuePlan struct {
	// An enclave preview names the exact destination and a fresh decision id.
	Enclave *SessionEnclaveReview `json:"enclave,omitempty"`
	RunId   Id                    `json:"run"`
	Act     SessionContinueAct    `json:"act"`
	// The node the new run hangs from, and its session_entry, which the new run's stage-2 context entry names.
	NodeId  Id `json:"node"`
	EntryId Id `json:"entry"`
	// The run's writer: the device it last ran on, and the agent it was.
	WriterSidecarId Id `json:"writer"`
	AgentId         Id `json:"agent,omitempty"`
	// The model the new run takes, and the old run's where they differ.
	Model         string `json:"model"`
	PreviousModel string `json:"previous_model,omitempty"`
	// Whether this device's catalog names the old run's model: T10 offers another where it cannot run here.
	PreviousModelHere bool `json:"previous_model_here"`
	// The context's nodes, and of them the flagged and the untrusted (D-CTXH-9).
	NodeCount      int `json:"node_count"`
	FlaggedCount   int `json:"flagged_count"`
	UntrustedCount int `json:"untrusted_count"`
	// The new run starts tainted, and with these marks (§7.8, §25.10).
	Tainted    bool `json:"tainted"`
	Private    bool `json:"private"`
	LimitedUse bool `json:"limited_use"`
	// The path was cut above a node this device does not hold (erased, withheld, dropped), and its parts not held, each
	// reading as its marker: the new run's calls read unverifiable there.
	Cut             bool `json:"cut,omitempty"`
	PrunedPartCount int  `json:"pruned_part_count,omitempty"`
	// A continue's liveness: the run is live, its agent's state, or why it could not be read, each refusing a continue.
	Live        bool       `json:"live,omitempty"`
	LiveState   AgentState `json:"live_state,omitempty"`
	LiveUnknown string     `json:"live_unknown,omitempty"`
	// The device that holds the run's claim (QD-1759), as device:<id>, as the run's row in the session list names it.
	HeldBy string `json:"held_by,omitempty"`
}

// A continuation started.
type SessionContinued struct {
	Plan *SessionContinuePlan `json:"plan"`
	// The new agent, its registered name and its run.
	AgentId  Id     `json:"agent"`
	Name     string `json:"name"`
	NewRunId Id     `json:"new_run"`
}

// Whether a run is live (§24.7's refusal): SKILL's agent status on a Sidecar (§20.6), or a test's. The state of the
// run's agent, empty where none stands or its status is of another run, and an error where it cannot be read, which
// refuses a continue.
type SessionRunLiveness interface {
	RunState(ctx context.Context, agentId Id, runId Id) (AgentState, error)
}

// Whether a state shows its run live: working, waiting or blocked, never idle, an open run waiting for its inbox
// (§20.7), nor offline.
func SessionAgentStateLive(state AgentState) bool {
	return state == AgentStateWorking || state == AgentStateWaiting || state == AgentStateBlocked
}

// What a SessionContinue runs on.
type SessionContinueArgs struct {
	// The record's session reader of this device's vault.
	Reader *SessionReader
	// The Harness the new run starts in; nil plans only.
	Harness *Harness
	// SKILL's agent status; nil refuses every continue, failing closed, and forks go on.
	Live     SessionRunLiveness
	Settings *SessionSettings
}

// Continues and forks runs on this device. See the file header.
type SessionContinue struct {
	reader    *SessionReader
	harness   *Harness
	live      SessionRunLiveness
	settings  *SessionSettings
	available harnessSessionAvailable
	// takes a run's session for as long as a new run starts from it (harness_session_switch.go); nil where no claim is read
	takeOver func(ctx context.Context, runId Id) (*harnessSessionLease, error)
}

// A continuer over args.
func NewSessionContinue(args *SessionContinueArgs) (*SessionContinue, error) {
	if args == nil || args.Reader == nil {
		return nil, fmt.Errorf("%w: no session reader", ErrSessionContinueInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSessionSettings()
	}
	continues := &SessionContinue{reader: args.Reader, harness: args.Harness, live: args.Live, settings: settings}
	if args.Harness != nil {
		continues.available = args.Harness.sessionAvailable()
	}
	if args.Harness != nil && args.Harness.sessionClaims != nil {
		continues.takeOver = args.Harness.sessionClaims.acquire
	}
	return continues, nil
}

// The current plan and one page of earlier goals from the member's vault.
type SessionWorkHistory struct {
	Current *HarnessWorkUpdate   `json:"current,omitempty"`
	Earlier []*AgentWorkSnapshot `json:"earlier"`
}

// Reads work from the person's existing record, with its normal read admission.
// Before is the previous page's last goal revision, or zero for the first page.
func (self *SessionContinue) WorkHistory(ctx context.Context, runId Id, before uint64) (*SessionWorkHistory, error) {
	run, now, settings, err := self.readWork(ctx, runId, 0)
	if err != nil {
		return nil, err
	}
	return &SessionWorkHistory{Current: run.workUpdate(now, settings), Earlier: run.work.history(before, settings)}, nil
}

// Reads one item page from a native run in the member's vault. A goal revision
// selects that goal just before it closed, or zero selects the current goal.
func (self *SessionContinue) WorkItems(ctx context.Context, runId Id, goalRevision uint64, query HarnessWorkItemQuery) (*HarnessWorkItemPage, error) {
	run, now, settings, err := self.readWork(ctx, runId, goalRevision)
	if err != nil {
		return nil, err
	}
	return run.workItemPage(query, now, settings)
}

// Replays only the device's admitted vault and only native, verified session
// entries of this run. Callers cannot choose another log.
func (self *SessionContinue) readWork(ctx context.Context, runId Id, goalRevision uint64) (*HarnessRun, time.Time, *AgentWorkSettings, error) {
	if runId == (Id{}) {
		return nil, time.Time{}, nil, ErrSessionRunUnknown
	}
	vaultId, err := self.reader.VaultId()
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	view, err := self.reader.Open(ctx, vaultId, runId)
	if err != nil {
		return nil, time.Time{}, nil, sessionContinueReadError(err)
	}
	nodes := make([]*HarnessJournalNode, 0, len(view.Nodes))
	for _, read := range view.Nodes {
		if read.Source != RecordSourceObserved {
			continue
		}
		held, ok := view.itemOf(read)
		if !ok || read.Invalid != nil {
			return nil, time.Time{}, nil, ErrHarnessWorkHistory
		}
		item, err := SessionItemRestore(held.Body.GetItem(), held.Body.GetParts(), held.PartBytes)
		if err != nil {
			return nil, time.Time{}, nil, ErrHarnessWorkHistory
		}
		entry := sessionContinueEntryOf(item)
		if entry == nil {
			return nil, time.Time{}, nil, ErrHarnessWorkHistory
		}
		nodes = append(nodes, &HarnessJournalNode{RunId: runId, Entry: entry})
	}
	clock := Clock(RealClock{})
	settings := DefaultAgentWorkSettings()
	if self.harness != nil {
		clock, settings = self.harness.clock, self.harness.workSettings()
	}
	run := &HarnessRun{runId: runId}
	closedAt, err := run.replayWork(ctx, nodes, goalRevision, settings)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if closedAt.IsZero() {
		closedAt = clock.Now()
	}
	return run, closedAt, settings, nil
}

// A read of a run for its work or a continuation, as the caller gets it: the store's holder away answers its offline
// error naming the holder (the file header's store row; D-HARN-17), any other error as it is.
func sessionContinueReadError(err error) error {
	if answer, ok := harnessHolderOfflineOf(err); ok {
		return answer
	}
	return err
}

// One node of a continuation's path, as it is adopted into the Harness's journal.
type sessionContinueNode struct {
	runId Id
	// the vault the node was read in
	logId Id
	read  *SessionReadNode
	// the node whose item and parts read for this one: itself, or the node its same_as names
	itemNode *SessionReadNode
	// the entry as the Harness journal holds it: parts put back, each one not held as its marker, the trust member
	// taken out, its parent the path's node before it
	entry *HarnessPiEntry
	key   string
	// the recorded item's own trust, which the renderer reads
	untrusted bool
	sender    string
	// parts not held here, kept as their markers
	pruned []*protocol.SessionPart
}

// What planning a continuation found.
type sessionContinueWork struct {
	// Only set by the successor after consuming the predecessor's claim.
	reopen *sessionEnclaveTransfer
	// Populated only after an admitted kind 24 continuation consumes the key.
	effect []byte
	plan   *SessionContinuePlan
	// The program on the selected run's own verified root, never an earlier run or an argument.
	program *Id
	// root first
	path    []*sessionContinueNode
	context []*sessionContinueNode
	tip     *sessionContinueNode
	liveErr error
	// the outward acts that may already have been done, which the new run may repeat (harness_act_mark.go)
	acts []*harnessOpenAct
	// the searches that were paid and whose answers are lost, which the run's agent wasn't told of (harness_paid_search.go)
	paidSearches []*harnessPaidSearch
	// whether the device that wrote the run never gave the session up, so that it may have done more than the record holds
	isAway bool
	// whether the run's last entry says that the session went on elsewhere, so that the record holds all that its device did
	isOver bool
	// how many nodes the run had when it was read, and its writer's last seq
	nodeCount int
	lastSeq   uint64

	// the device whose claim holds the run, zero for none
	holder Id
}

// Why a continue of this plan does not start, nil where it may: its run is live, or nobody can tell. The device that
// holds the run is named, so that the person knows where it goes on.
func (self *sessionContinueWork) refused() error {
	switch {
	case self.plan.Act != SessionContinueActContinue:
		return nil
	case self.liveErr != nil:
		return fmt.Errorf("%w: its agent's status could not be read: %v", ErrSessionContinueLive, self.liveErr)
	case self.holder != (Id{}):
		return fmt.Errorf("%w: %w", ErrSessionContinueLive, &SessionClaimHeldError{Holder: self.holder})
	case self.plan.Live:
		return fmt.Errorf("%w: its agent is %s", ErrSessionContinueLive, self.plan.LiveState)
	}
	return nil
}

// The act a spec asks, continue where it names none.
func (self *SessionContinueSpec) act() (SessionContinueAct, error) {
	switch self.Act {
	case "", SessionContinueActContinue:
		return SessionContinueActContinue, nil
	case SessionContinueActFork, SessionContinueActClone:
		return self.Act, nil
	}
	return "", fmt.Errorf("%w: act %q", ErrSessionContinueInvalid, self.Act)
}

// The node of view that text names: its id in either form, or a unique prefix of its hex.
func (self *SessionContinue) nodeNamed(view *SessionRunView, text string) (*SessionReadNode, error) {
	if nodeId, err := ParseId(text); err == nil {
		node, ok := view.Node(nodeId)
		if !ok {
			return nil, fmt.Errorf("%w: node %s is not held in the run", ErrSessionContinueInvalid, nodeId)
		}
		return node, nil
	}
	prefix := strings.ToLower(strings.ReplaceAll(text, "-", ""))
	if len(prefix) < self.settings.NodePrefixMinCount {
		return nil, fmt.Errorf("%w: a node is named by at least %d hex characters of its id", ErrSessionContinueInvalid, self.settings.NodePrefixMinCount)
	}
	if _, err := hex.DecodeString(prefix[:len(prefix)/2*2]); err != nil {
		return nil, fmt.Errorf("%w: a node is named by its id's hex", ErrSessionContinueInvalid)
	}
	var found *SessionReadNode
	for _, node := range view.Nodes {
		nodeId, ok := node.NodeId()
		if !ok || node.Invalid != nil || !strings.HasPrefix(hex.EncodeToString(nodeId[:]), prefix) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: %q names more than one node", ErrSessionContinueInvalid, text)
		}
		found = node
	}
	if found == nil {
		return nil, fmt.Errorf("%w: no node held in the run starts %q", ErrSessionContinueInvalid, text)
	}
	return found, nil
}

// A held node's Pi entry as recorded, nil for an item that is no Pi entry.
func sessionContinueEntryOf(item []byte) *HarnessPiEntry {
	entry := &HarnessPiEntry{}
	if json.Unmarshal(item, entry) != nil || entry.Id() == "" {
		return nil
	}
	return entry
}

// The held node of the run whose Harness entry is leaf, or nil.
func sessionContinueLeaf(view *SessionRunView, leaf string) *SessionReadNode {
	for _, node := range view.Nodes {
		if node.Body == nil || node.Invalid != nil {
			continue
		}
		if itemNode, ok := view.itemOf(node); ok {
			if entry := sessionContinueEntryOf(itemNode.Body.GetItem()); entry != nil && entry.Id() == leaf {
				return node
			}
		}
	}
	return nil
}

// The newest held node by its writer's seq, skipping failed answers and detached compaction branches like Reopen.
// ErrSessionContinueUnheld where the run's newest node is not held here.
func sessionContinueTip(view *SessionRunView) (*SessionReadNode, error) {
	nodes := slices.Clone(view.Nodes)
	slices.SortStableFunc(nodes, func(a *SessionReadNode, b *SessionReadNode) int {
		switch {
		case a.Seq < b.Seq:
			return -1
		case b.Seq < a.Seq:
			return 1
		}
		return 0
	})
	for i := len(nodes) - 1; 0 <= i; i -= 1 {
		node := nodes[i]
		if node.Body == nil {
			// the newest node is away: withheld past a cap, dropped or erased
			return nil, fmt.Errorf("%w: its body is %s", ErrSessionContinueUnheld, node.State)
		}
		if node.Invalid != nil {
			continue
		}
		itemNode, ok := view.itemOf(node)
		if !ok {
			return nil, fmt.Errorf("%w: its same_as node is not held", ErrSessionContinueUnheld)
		}
		entry := sessionContinueEntryOf(itemNode.Body.GetItem())
		if entry == nil {
			return nil, fmt.Errorf("%w: a node that is no Harness entry", ErrSessionContinueRefused)
		}
		if harnessIsMarkEntry(entry) {
			// beside the path, as Reopen has it
			continue
		}
		if harnessIsCompactionBranch(entry, func() *HarnessPiEntry {
			if len(node.Body.GetParentRunId()) != 0 {
				return nil
			}
			if parent, ok := view.Node(recordIdOf(node.Body.GetParentNodeId())); ok {
				if held, ok := view.itemOf(parent); ok {
					return sessionContinueEntryOf(held.Body.GetItem())
				}
			}
			return nil
		}) {
			continue
		}
		if message := entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant &&
			(message.StopReason() == HarnessPiStopError || message.StopReason() == HarnessPiStopAborted) {
			continue
		}
		return node, nil
	}
	return nil, fmt.Errorf("%w: the run holds no node here", ErrSessionContinueUnheld)
}

// The path from start to its root, root first, crossing into another run where a parent link does (each read once
// through open), cut above the first node not held; whether it was cut.
func (self *SessionContinue) walk(ctx context.Context, view *SessionRunView, start *SessionReadNode, open func(runId Id) (*SessionRunView, error)) ([]*sessionContinueNode, bool, error) {
	type visit struct {
		runId  Id
		nodeId Id
	}
	visited := map[visit]bool{}
	path := []*sessionContinueNode{}
	cut := false
	node := start
	for {
		nodeId, _ := node.NodeId()
		if visited[visit{runId: view.RunId, nodeId: nodeId}] {
			return nil, false, fmt.Errorf("%w: the path comes back on itself", ErrSessionContinueRefused)
		}
		visited[visit{runId: view.RunId, nodeId: nodeId}] = true
		if node.Invalid != nil {
			return nil, false, fmt.Errorf("%w: %v", ErrSessionContinueRefused, node.Invalid)
		}
		itemNode, ok := view.itemOf(node)
		if !ok {
			// a same_as node whose item is not held: the path is cut here
			cut = true
			break
		}
		path = append(path, &sessionContinueNode{runId: view.RunId, logId: view.LogId, read: node, itemNode: itemNode})
		parentId := node.Body.GetParentNodeId()
		if len(parentId) == 0 {
			break
		}
		if parentRunId := node.Body.GetParentRunId(); len(parentRunId) != 0 {
			other, err := open(recordIdOf(parentRunId))
			if err != nil {
				if errors.Is(err, ErrSessionRunUnknown) {
					cut = true
					break
				}
				return nil, false, err
			}
			view = other
		}
		parent, ok := view.Node(recordIdOf(parentId))
		if !ok {
			if slices.ContainsFunc(view.Nodes, func(read *SessionReadNode) bool {
				readId, held := read.NodeId()
				return held && read.Invalid != nil && readId == recordIdOf(parentId)
			}) {
				// a parent that failed the reader's checks, alarmed already: nothing continues from it
				return nil, false, fmt.Errorf("%w: a node of the path failed its checks", ErrSessionContinueRefused)
			}
			// erased, withheld or dropped: unverifiable from here up
			cut = true
			break
		}
		node = parent
	}
	slices.Reverse(path)
	return path, cut, ctx.Err()
}

// Whether the path may be continued: its start judged, with no unchecked node above it, items read through a same_as
// node included. The refusal names the node, its writer and the newest node of the path a fork can start at.
func sessionContinueJudged(path []*sessionContinueNode) error {
	judged := func(node *sessionContinueNode) bool {
		return node.read.Right == RecordEntryRightJudged && node.itemNode.Right == RecordEntryRightJudged
	}
	refusedIndex := slices.IndexFunc(path, func(node *sessionContinueNode) bool {
		return node.read.Right == RecordEntryRightUnchecked || node.itemNode.Right == RecordEntryRightUnchecked
	})
	if refusedIndex < 0 {
		if refusedIndex = len(path) - 1; judged(path[refusedIndex]) {
			return nil
		}
	}
	node := path[refusedIndex]
	refused := &SessionUncheckedError{RunId: node.runId, WriterSidecarId: node.read.WriterSidecarId, TimeMillis: node.read.TimeMillis,
		Vouched: node.read.Right != RecordEntryRightUnchecked && node.itemNode.Right != RecordEntryRightUnchecked}
	refused.NodeId, _ = node.read.NodeId()
	for _, before := range slices.Backward(path[:refusedIndex]) {
		if judged(before) {
			refused.Last = &SessionCheckedNode{RunId: before.runId, TimeMillis: before.read.TimeMillis}
			refused.Last.NodeId, _ = before.read.NodeId()
			break
		}
	}
	return refused
}

// Each path node's entry: its item with its parts put back, a part not held as its marker; its trust read and taken
// out of the entry, which the renderer stamps again from the node; its parent the node before it on the path, none at
// the top.
func sessionContinueEntries(path []*sessionContinueNode) error {
	for i, node := range path {
		body := node.itemNode.Body
		for _, part := range body.GetParts() {
			if _, held := node.itemNode.PartBytes[part.GetPointer()]; !held && !part.GetOmitted() {
				node.pruned = append(node.pruned, part)
			}
		}
		item, err := sessionItemRestore(body.GetItem(), body.GetParts(), node.itemNode.PartBytes, sessionPartRestoreDisplay)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrSessionContinueRefused, err)
		}
		entry := sessionContinueEntryOf(item)
		if entry == nil {
			return fmt.Errorf("%w: a node that is no Harness entry (a gateway's tree continues from CTXH-M12-01)", ErrSessionContinueRefused)
		}
		node.untrusted, node.sender = sessionHarnessEntryTrust(entry)
		entry.object.remove(sessionHarnessUntrustedMember)
		if i == 0 {
			entry.object.setRaw("parentId", json.RawMessage("null"))
		} else {
			entry.object.set("parentId", path[i-1].key)
		}
		node.entry = entry
		node.key = entry.Id()
	}
	return nil
}

// The context the new run takes: harness-3's of the path, its system messages and the messages from its newest
// compaction on, by the nodes they are.
func sessionContinueContext(path []*sessionContinueNode) ([]*sessionContinueNode, []*sessionContinueNode, error) {
	renderer, err := SessionRendererOf(SessionRendererHarness3)
	if err != nil {
		return nil, nil, err
	}
	renderPath := []*SessionRenderNode{}
	byId := map[Id]*sessionContinueNode{}
	for _, node := range path {
		nodeId, _ := node.read.NodeId()
		renderPath = append(renderPath, &SessionRenderNode{NodeId: nodeId, Type: SessionNodeType(node.read.Body.GetType()),
			Item: node.itemNode.Body.GetItem(), Parts: node.itemNode.Body.GetParts()})
		byId[nodeId] = node
	}
	input, err := renderer.Context(renderPath, nil, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrSessionContinueRefused, err)
	}
	system := []*sessionContinueNode{}
	for _, node := range input.System {
		system = append(system, byId[node.NodeId])
	}
	messages := []*sessionContinueNode{}
	for _, node := range input.Nodes {
		messages = append(messages, byId[node.NodeId])
	}
	return system, messages, nil
}

// The model a path runs on at its end: its newest model_change's, else its last call's params' model, else "".
func sessionContinueModel(view *SessionRunView, path []*sessionContinueNode) string {
	for i := len(path) - 1; 0 <= i; i -= 1 {
		entry := path[i].entry
		if entry.Type() != HarnessPiEntryModelChange {
			continue
		}
		model := ""
		if entry.object.decode("modelId", &model) && model != "" {
			return model
		}
	}
	for i := len(view.Calls) - 1; 0 <= i; i -= 1 {
		call := view.Calls[i]
		if call.Body == nil || call.Body.GetContext() == nil {
			continue
		}
		params := struct {
			Model string `json:"model"`
		}{}
		if json.Unmarshal(call.Body.GetContext().GetParams(), &params) == nil && params.Model != "" {
			return params.Model
		}
	}
	return ""
}

// The run's agent, from its session entries' headers: the agent its writer filed them under.
func (self *SessionContinue) agentOf(view *SessionRunView, writerId Id) Id {
	for _, node := range view.Nodes {
		if node.WriterSidecarId != writerId {
			continue
		}
		if agentId, ok := self.reader.record.reader.sessionEntryAgent(view.LogId, node.EntryId); ok {
			return agentId
		}
	}
	return Id{}
}

// Use Entry's first match for this node, copying only the agent ID in its verified header.
// An absent or malformed ID advances to the next node, even on a duplicate.
func (self *RecordReader) sessionEntryAgent(logId Id, entryId Id) (Id, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return Id{}, false
	}
	for _, entry := range log.ordered {
		if entry.EntryId != entryId {
			continue
		}
		agentId := entry.Header.Header.GetAgentId()
		if len(agentId) != len(Id{}) {
			break
		}
		return recordIdOf(agentId), true
	}
	return Id{}, false
}

// Whether the run is live, and its state: held by a device's claim, which is named, its agent running in this Harness,
// else its status (SessionRunLiveness). And whether the device that wrote it, another one than this, never gave the
// session up.
func (self *SessionContinue) liveness(ctx context.Context, plan *SessionContinuePlan) (AgentState, Id, bool, error) {
	runId, isAway := plan.RunId, false
	if self.available != nil {
		var free bool
		var err error
		if free, isAway, err = self.available(ctx, runId, plan.WriterSidecarId); err != nil {
			return "", Id{}, false, err
		}
		if !free {
			// who holds it is named, unless it was given up since: then it only counts as live
			holder := Id{}
			if self.harness != nil && self.harness.sessionClaims != nil {
				if holder, err = self.harness.sessionClaims.holder(ctx, runId); err != nil {
					return "", Id{}, false, err
				}
			}
			return AgentStateWorking, holder, false, nil
		}
	}
	if self.harness != nil {
		for _, agent := range self.harness.Agents() {
			if agent.Run().Id() == runId && agent.Running() {
				return AgentStateWorking, Id{}, isAway, nil
			}
		}
	}
	if self.live == nil {
		return "", Id{}, isAway, errors.New("no agent status is read on this device")
	}
	if plan.AgentId == (Id{}) {
		// a run filed under no agent has no status to show it live
		return "", Id{}, isAway, nil
	}
	state, err := self.live.RunState(ctx, plan.AgentId, runId)
	return state, Id{}, isAway, err
}

// What a child of the run left open. One that is open here says so itself, and nothing says what it did to a run that goes on.
func (self *SessionContinue) childActs(ctx context.Context, child *harnessOpenAct, isSent func(runId Id) bool,
	open func(runId Id) (*SessionRunView, error)) *harnessChildActs {
	if self.harness != nil && self.harness.hasRun(child.id) {
		return &harnessChildActs{isHere: true, mayDoMore: true}
	}
	// the claim first: a device that gave the session up has written all of it
	known := &harnessChildActs{mayDoMore: self.available.mayAct(ctx, child.id, child.deviceId)}
	known.isUnread = !isSent(child.id)
	view, err := open(child.id)
	if err != nil {
		known.isUnread = known.isUnread || !harnessRecordGone(err)
		return known
	}
	openActs, left, isHeld := sessionOpenActs(view, child)
	switch {
	case isHeld && openActs.isMarked:
		known.acts, known.isRead = left, true
	case !isHeld && !sessionRunPartGone(view):
		known.isUnread = true
	}
	return known
}

// Plans spec: see the file header. Nothing is started.
func (self *SessionContinue) plan(ctx context.Context, spec *SessionContinueSpec) (*sessionContinueWork, error) {
	if spec == nil || spec.RunId == (Id{}) {
		return nil, fmt.Errorf("%w: no run", ErrSessionContinueInvalid)
	}
	if spec.Enclave != "" || spec.Confirmed != nil {
		return nil, ErrSessionContinueEnclave
	}
	act, err := spec.act()
	if err != nil {
		return nil, err
	}
	if act == SessionContinueActFork && spec.At == "" {
		return nil, fmt.Errorf("%w: a fork names the node it forks at", ErrSessionContinueInvalid)
	}
	vaultId, err := self.reader.VaultId()
	if err != nil {
		return nil, err
	}
	// The record leaves this device in batches, so it is sent first: a run that ended here a moment ago is continued
	// from its last turn. What cannot be sent now is no reason to refuse a run the vault holds.
	sent := self.reader.record.Flush(ctx)
	views := map[Id]*SessionRunView{}
	open := func(runId Id) (*SessionRunView, error) {
		if view, ok := views[runId]; ok {
			return view, nil
		}
		view, err := self.reader.openShown(ctx, vaultId, runId, nil)
		if errors.Is(err, ErrSessionRunUnknown) && sent != nil {
			err = errors.Join(err, sent)
		}
		if err != nil {
			return nil, sessionContinueReadError(err)
		}
		views[runId] = view
		return view, nil
	}
	view, err := open(spec.RunId)
	if err != nil {
		return nil, err
	}
	tip, tipErr := sessionContinueTip(view)
	var start *SessionReadNode
	switch {
	case spec.leaf != "":
		if start = sessionContinueLeaf(view, spec.leaf); start == nil {
			return nil, fmt.Errorf("%w: its agent's entry is not in the record", ErrSessionContinueUnheld)
		}
	case spec.At != "":
		if start, err = self.nodeNamed(view, spec.At); err != nil {
			return nil, err
		}
		if act != SessionContinueActFork {
			if tipErr != nil {
				return nil, tipErr
			}
			if start != tip {
				return nil, fmt.Errorf("%w: %s takes the run's tip; fork any other node", ErrSessionContinueInvalid, act)
			}
		}
	case tipErr != nil:
		return nil, tipErr
	default:
		start = tip
	}
	path, cut, err := self.walk(ctx, view, start, open)
	if err != nil {
		return nil, err
	}
	if len(path) == 0 {
		return nil, fmt.Errorf("%w: the node's item is not held", ErrSessionContinueUnheld)
	}
	if err := sessionContinueJudged(path); err != nil {
		return nil, err
	}
	if err := sessionContinueEntries(path); err != nil {
		return nil, err
	}
	system, messages, err := sessionContinueContext(path)
	if err != nil {
		return nil, err
	}
	startNodeId, _ := start.NodeId()
	writerId := sessionRunWriter(view)
	plan := &SessionContinuePlan{
		RunId: spec.RunId, Act: act, NodeId: startNodeId, EntryId: start.EntryId, WriterSidecarId: writerId,
		AgentId: self.agentOf(view, writerId), Cut: cut,
	}
	work := &sessionContinueWork{plan: plan, path: path, tip: path[len(path)-1], nodeCount: len(view.Nodes)}
	for _, node := range path {
		if node.runId != spec.RunId {
			continue
		}
		body := node.read.Body
		if program := body.GetProgramId(); len(program) != 0 {
			id, err := IdFromBytes(program)
			if err != nil || id == (Id{}) || node.read.Source != RecordSourceObserved || node.read.Right != RecordEntryRightJudged ||
				len(body.GetSameAs()) != 0 || !nativeProgramRunRoot(spec.RunId, body) {
				return nil, ErrSessionContinueRefused
			}
			work.program = &id
		}
		break
	}
	marks := uint32(0)
	for _, node := range append(slices.Clone(system), messages...) {
		if node == nil {
			continue
		}
		work.context = append(work.context, node)
		plan.NodeCount += 1
		if node.read.Flagged {
			plan.FlaggedCount += 1
		}
		if node.read.Untrusted || node.untrusted {
			plan.UntrustedCount += 1
		}
		marks |= node.read.Body.GetMarks() | node.itemNode.Body.GetMarks()
		plan.PrunedPartCount += len(node.pruned)
	}
	plan.Tainted = 0 < plan.FlaggedCount || 0 < plan.UntrustedCount
	plan.Private = marks&uint32(HarnessMarkPrivate) != 0
	plan.LimitedUse = marks&uint32(HarnessMarkLimitedUse) != 0
	previous := sessionContinueModel(view, path)
	plan.Model = spec.Model
	if plan.Model == "" {
		plan.Model = previous
	}
	if plan.Model == "" {
		return nil, fmt.Errorf("%w: the run names no model, so name one", ErrSessionContinueInvalid)
	}
	if previous != "" && previous != plan.Model {
		plan.PreviousModel = previous
	}
	if self.harness != nil && previous != "" {
		if catalog, err := self.harness.router.Catalog(ctx); err == nil {
			_, err := catalog.Resolve(previous, "")
			plan.PreviousModelHere = err == nil
		}
	}
	isSent := func(runId Id) bool { return true }
	if self.harness != nil {
		isSent = self.harness.sending(ctx)
	}
	openActs := sessionTreeOpenActs(view, func(child *harnessOpenAct) *harnessChildActs { return self.childActs(ctx, child, isSent, open) })
	work.acts, work.isOver = openActs.all(), openActs.over()
	work.paidSearches = sessionLostSearches(view)
	for _, node := range view.Nodes {
		if node.WriterSidecarId == writerId {
			work.lastSeq = max(work.lastSeq, node.Seq)
		}
	}
	if act != SessionContinueActContinue {
		// the agent of a fork, or of a clone, knows as little of what that device did since
		work.isAway = !work.isOver && self.available.mayAct(ctx, plan.RunId, plan.WriterSidecarId)
	}
	if act == SessionContinueActContinue {
		state, holder, isAway, err := self.liveness(ctx, plan)
		work.isAway = isAway && !work.isOver
		switch {
		case err != nil:
			work.liveErr = err
			plan.LiveUnknown = err.Error()
		case SessionAgentStateLive(state):
			plan.Live = true
			plan.LiveState = state
			if holder != (Id{}) {
				work.holder = holder
				plan.HeldBy = "device:" + holder.String()
			}
		}
	}
	return work, nil
}

// What continuing spec would take: T10's preview. Nothing is started or sent.
func (self *SessionContinue) Plan(ctx context.Context, spec *SessionContinueSpec) (*SessionContinuePlan, error) {
	if spec != nil && spec.Enclave != "" {
		plan, _, err := self.previewEnclave(ctx, spec)
		return plan, err
	}
	work, err := self.plan(ctx, spec)
	if err != nil {
		return nil, err
	}
	return work.plan, nil
}

// Continues or forks spec's run in this device's Harness (see the file header), answering the new agent and its run.
func (self *SessionContinue) Continue(ctx context.Context, spec *SessionContinueSpec) (*SessionContinued, error) {
	if self.harness == nil {
		return nil, ErrHarnessJournalUnavailable
	}
	for isFirst := true; ; isFirst = false {
		work, err := self.plan(ctx, spec)
		if err != nil {
			return nil, err
		}
		if err := work.refused(); err != nil {
			return nil, err
		}
		continued, err := self.start(ctx, spec, work)
		if !isFirst || !errors.Is(err, ErrSessionContinueChanged) {
			return continued, err
		}
	}
}

// The same verified journal path, marks and program start the run on either host.
func (self *SessionContinue) start(ctx context.Context, spec *SessionContinueSpec, work *sessionContinueWork) (*SessionContinued, error) {
	plan := work.plan
	stands := false
	held, err := self.takeSession(ctx, work)
	if err != nil {
		return nil, err
	}
	defer func() { held.passOn(stands) }()
	if work.isAway {
		work.acts = append(work.acts, &harnessOpenAct{id: NewId(), deviceId: plan.WriterSidecarId, runId: plan.RunId, after: work.lastSeq,
			evidence: protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY})
	}
	adopter, ok := self.harness.journal.(harnessJournalAdopter)
	if !ok {
		return nil, fmt.Errorf("%w: this Harness's journal renders no other run's nodes", ErrHarnessJournalUnwired)
	}
	if err := adopter.adopt(work.path); err != nil {
		return nil, err
	}
	// the new run holds the path itself from its first node
	defer adopter.releaseAdopted(work.path)
	continuation := &HarnessContinuation{
		effect: work.effect, acts: work.acts, paidSearches: work.paidSearches,
		ParentRunId: work.tip.runId, ParentNodeId: work.tip.key, PreviousModel: plan.PreviousModel,
	}
	for _, node := range work.context {
		if message := node.entry.Message(); message != nil && message.Role() == HarnessPiRoleSystem {
			// the salt of the system text taken over, which the newest message that sets its start gives (§6.6); never
			// one an untrusted writer recorded, who knows it and could test guesses of this run's prompts with it
			if text, ok := harnessSystemSkillText(message); ok {
				line, _ := InferCacheSaltCut(text)
				if node.read.Untrusted || node.untrusted {
					line = ""
				}
				continuation.CacheSaltLine = line
			}
			continuation.Systems = append(continuation.Systems, node.entry.Clone())
			continue
		}
		continuation.Nodes = append(continuation.Nodes, node.entry.Clone())
	}
	if plan.Tainted {
		continuation.TaintReasons = []RunTaintReason{RunTaintInherited}
	}
	if plan.Private {
		continuation.Marks |= HarnessMarkPrivate
	}
	if plan.LimitedUse {
		continuation.Marks |= HarnessMarkLimitedUse
	}
	continuation.AutoFlagged = self.autoFlagged(work)
	agentSpec := &HarnessAgentSpec{Name: spec.Name, Model: plan.Model, Profile: HarnessProfileLocal, Program: work.program}
	if work.reopen != nil {
		continuation.reopen = work.reopen
		agentSpec = work.reopen.held.spec()
		agentSpec.Model = plan.Model
	} else if plan.Enclave != nil {
		agentSpec.Profile = HarnessProfileEnclave
		parent := plan.AgentId
		agentSpec.Parent = &parent
	} else if sessions, ok := self.harness.programs.(harnessPromptSessions); ok && work.program != nil {
		continuation.attended = sessions.promptSession(ctx, *work.program)
	}
	agent, err := self.harness.Continue(ctx, agentSpec, continuation)
	if err != nil {
		return nil, err
	}
	stands = true
	if recorder := adopter.continuationRecorder(); recorder != nil {
		recorder.continued(ctx, agent.Run().Id(), agent.Id(), plan.Model, plan.RunId, plan.EntryId)
	}
	return &SessionContinued{Plan: plan, AgentId: agent.Id(), Name: agent.Name(), NewRunId: agent.Run().Id()}, nil
}

// A Harness journal that renders another run's nodes once it holds them: the session journal's.
type harnessJournalAdopter interface {
	adopt(path []*sessionContinueNode) error
	releaseAdopted(path []*sessionContinueNode)
	continuationRecorder() *harnessRecorder
}

var _ harnessJournalAdopter = (*harnessSessionJournal)(nil)

// Takes a continuation's path into the journal, so the new run's renders cross into it: each node as read, its entry
// and its recorded item, parts and chain, held until releaseAdopted. A node the journal holds already stays as it is. A
// part not held is held as omitted, so a call that carries its marker reads inexact, its reference in request_sha256
// unchanged.
func (self *harnessSessionJournal) adopt(path []*sessionContinueNode) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, runId := range sessionContinueRunIds(path) {
			self.runWithLock(runId).adoptionCount += 1
		}
	}()
	if err := self.adoptNodes(path); err != nil {
		self.releaseAdopted(path)
		return err
	}
	return nil
}

// Puts the path's nodes in their runs, each run inheriting the path before it.
func (self *harnessSessionJournal) adoptNodes(path []*sessionContinueNode) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	adopted := make([]*harnessSessionNode, 0, len(path))
	for i, node := range path {
		nodeId, ok := node.read.NodeId()
		if !ok {
			return fmt.Errorf("%w: a node not held", ErrSessionContinueRefused)
		}
		sessionRun := self.runs[node.runId]
		if 0 < i && path[i-1].runId != node.runId && sessionRun.inherited == nil {
			sessionRun.inherited = harnessInheritedNodes(adopted)
		}
		untrustedAccounting := node.read.untrustedAccounting || node.itemNode.untrustedAccounting
		// a node a redaction rewrote is taken as it reads now, over what this journal recorded of its first words
		rewritten := node.read.State == RecordEntryRedacted || node.itemNode.State == RecordEntryRedacted
		if held, exists := sessionRun.keyNodes[node.key]; exists && (!rewritten || held.journaled.NodeId != nodeId) {
			if held.journaled.NodeId != nodeId || !bytes.Equal(held.journaled.ChainSha256[:], node.read.Body.GetChainSha256()) {
				return fmt.Errorf("%w: a held node disagrees with the verified record", ErrSessionContinueRefused)
			}
			judges := held.node.untrustedAccounting != untrustedAccounting
			if judges || held.continuedLogId != node.logId {
				replaced := &harnessSessionNode{node: held.node, journaled: held.journaled, native: held.native,
					textSha256: held.textSha256, continuedLogId: node.logId}
				replaced.shape.Store(held.shape.Load())
				if judges {
					// its authorship is the reader's to judge now, so it is no longer this journal's own
					judged := *held.node
					judged.untrustedAccounting = untrustedAccounting
					replaced.node, replaced.native = &judged, nil
				}
				sessionRun.keyNodes[node.key], sessionRun.replaced = replaced, true
				for _, heir := range self.runs {
					if heir.inherited[node.key] == held {
						heir.inherited[node.key], heir.replaced = replaced, true
					}
				}
			}
			adopted = append(adopted, sessionRun.keyNodes[node.key])
			continue
		}
		body := node.read.Body
		parts := []*protocol.SessionPart{}
		for _, part := range node.itemNode.Body.GetParts() {
			if slices.Contains(node.pruned, part) {
				part = &protocol.SessionPart{Pointer: part.GetPointer(), Sha256: part.GetSha256(), Size: part.GetSize(),
					MediaType: part.GetMediaType(), Omitted: true}
			}
			parts = append(parts, part)
		}
		journaled := &SessionJournaled{
			links: sessionFileLinks(body),
			Key:   node.key, NodeId: nodeId, Item: node.itemNode.Body.GetItem(), Parts: parts,
			Redactions: int(body.GetRedactions()), Stubs: int(body.GetStubs()),
		}
		copy(journaled.ItemSha256[:], body.GetItemSha256())
		copy(journaled.ChainSha256[:], body.GetChainSha256())
		sessionRun.keyNodes[node.key] = &harnessSessionNode{
			node: &HarnessJournalNode{RunId: node.runId, Entry: node.entry, Tainted: node.read.Flagged, Marks: HarnessMark(body.GetMarks()),
				Untrusted: node.untrusted, Sender: node.sender,
				untrustedAccounting: untrustedAccounting},
			journaled:      journaled,
			continuedLogId: node.logId,
		}
		adopted = append(adopted, sessionRun.keyNodes[node.key])
	}
	return nil
}

// The node of key in run as this journal holds it, its own or adopted.
func (self *harnessSessionJournal) heldNode(runId Id, key string) (*harnessSessionNode, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if sessionRun, ok := self.runs[runId]; ok {
		node, ok := sessionRun.keyNodes[key]
		return node, ok
	}
	return nil, false
}

// The recorder that writes the continuation's stage-2 context, nil for none.
func (self *harnessSessionJournal) continuationRecorder() *harnessRecorder {
	return self.recorder
}

// Writes a continuation's stage-2 context entry: the run it continues and the session_entry of the node it hangs from
// (RECORD.md section 4.3 as Appendix D amends it), at its start, so an erasure of that run finds it.
func (self *harnessRecorder) continued(ctx context.Context, runId Id, agentId Id, model string, continuesRunId Id, continuesEntryId Id) {
	label, _, helperOf := self.agentOf(agentId)
	self.enqueue(runId, agentId, func(run *harnessRecordRun) {
		run.helperOf = helperOf
		if run.model == "" {
			run.model = model
		}
		self.append(ctx, runId, run, &RecordDraft{Kind: RecordKindContext, Body: &protocol.ContextBody{
			Stage: 2, Harness: harnessRecordHarness, HarnessVersion: self.args.Version, AgentLabel: label, Model: run.contextModel(),
			ContinuesRunId: continuesRunId.Bytes(), ContinuesEntryId: continuesEntryId.Bytes(), HelperOfRunId: run.helperOfRunId(),
		}})
	})
	self.wait(ctx, runId)
}

// What a host that builds its own Harness over a session journal wires (an app's test host, a test): the Harness's
// context journal over the session journal and harness-3, as a Sidecar's Harness has it (harness_record.go), its
// recorder writing the run's own entries, the observer the Harness hands its events to, and Bind, called with the
// Harness once it is built.
type SessionHarnessSources struct {
	Journal  HarnessContextJournal
	Observer func(agentId Id, event *HarnessEvent)
	Bind     func(harness *Harness)
}

// What NewSessionHarnessSources builds on.
type SessionHarnessSourcesArgs struct {
	Journal *SessionJournal
	// The record the recorder writes the run's context, tool_call, model_call, coverage and cost entries to; nil writes
	// none.
	Writer RecordWriter
	// The capture redactor the recorder's prompts pass; nil leaves them as they are.
	Redactor *Redactor
	Runs     HarnessRunStore
	Version  string
	Clock    Clock
	// The catalog a model_call's entry is read from; nil records no model call.
	Catalog func(ctx context.Context) (*InferCatalog, error)
}

// The Harness sources over args.
func NewSessionHarnessSources(args *SessionHarnessSourcesArgs) *SessionHarnessSources {
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) {
		if args.Journal == nil {
			return nil, ErrHarnessJournalUnwired
		}
		return args.Journal, nil
	})
	recorderArgs := &harnessRecorderArgs{Runs: args.Runs, Version: args.Version, Clock: args.Clock, Catalog: args.Catalog}
	if args.Writer != nil {
		recorderArgs.Writer = func() (RecordWriter, error) {
			return args.Writer, nil
		}
	}
	if args.Redactor != nil {
		recorderArgs.Redactor = func() (*Redactor, error) {
			return args.Redactor, nil
		}
	}
	newHarnessRecorder(recorderArgs, journal)
	return &SessionHarnessSources{Journal: journal, Observer: journal.observe, Bind: journal.bind}
}

// A Sidecar's agent status as liveness reads it: the run's agent's card in the member's agents repo and its status.
type sidecarSessionLiveness struct {
	sidecar *Sidecar
}

// The state of agentId's status where it is of runId; empty where the agent holds no card or no status, or its status
// is of another run.
func (self *sidecarSessionLiveness) RunState(ctx context.Context, agentId Id, runId Id) (AgentState, error) {
	client, err := self.sidecar.AgentsClient()
	if err != nil {
		return "", err
	}
	return client.runState(ctx, agentId, runId)
}

// RunState of the member's agent agentId, its card's own error where it may be one that was not given. A retired card is
// read too: it says that its agent holds none any more, which a card not given beside it leaves true.
func (self *AgentsClient) runState(ctx context.Context, agentId Id, runId Id) (AgentState, error) {
	cards, left, err := self.cardsLeaving(ctx, true)
	if err != nil {
		return "", err
	}
	for _, card := range cards {
		if card == nil || card.AgentCardRead == nil || card.Card == nil || card.Card.AgentId != agentId {
			continue
		}
		if card.Card.IsRetired() {
			return "", nil
		}
		status, err := self.Status(ctx, card.Card.Name)
		if err != nil {
			return "", err
		}
		if status.Status == nil || (status.Status.RunId != (Id{}) && status.Status.RunId != runId) {
			return "", nil
		}
		return status.State, nil
	}
	return "", left.unread()
}

// This Sidecar's continuer: its record's session reader, its Harness, and its agents' status. An error where the
// record or the Harness is not there yet.
func (self *Sidecar) SessionContinue() (*SessionContinue, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	harness, err := self.Harness()
	if err != nil {
		return nil, err
	}
	return NewSessionContinue(&SessionContinueArgs{
		Reader: record.SessionReader(), Harness: harness, Live: &sidecarSessionLiveness{sidecar: self}, Settings: self.settings.Session,
	})
}
